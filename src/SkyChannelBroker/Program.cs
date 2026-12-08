using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Text.Json;

namespace SkyChannelBroker;

internal sealed class TicketPayload
{
    public string SkyExePath { get; set; } = "";
    public string LoginChannel { get; set; } = "huawei";
    public string Ticket { get; set; } = "";
    public long ExpiresAtUnix { get; set; }
    public string Nonce { get; set; } = "";
}

/// <summary>
/// 运行在目标沙箱内（无 UAC）的极简发烧平台 IPC 应答程序。
/// 负责在沙箱内创建 LHMW_FG_Main 窗口、拉起 Sky.exe --start_from_launcher=1、
/// 应答 op13 -> op14 票据后自动退出。
/// </summary>
internal static class Program
{
    private const uint WM_CLOSE = 0x0010;
    private const uint WM_COPYDATA = 0x004A;
    private const uint WM_NCDESTROY = 0x0082;
    private const uint MSGFLT_ALLOW = 1;
    private const uint SMTO_ABORTIFHUNG = 0x0002;
    private const int ERROR_CLASS_ALREADY_EXISTS = 1410;
    private static readonly IntPtr HWND_MESSAGE = new(-3);

    private static readonly HashSet<string> AllowedLauncherProcessNames = new(StringComparer.OrdinalIgnoreCase)
    {
        "fevergamesinstaller",
        "fevergameslauncher",
        "fevergamesweb",
        "fevergamesupdate",
    };

    private static TicketPayload? _payload;
    private static IntPtr _hostHwnd;
    private static int _targetPid;
    private static int _replyCount;
    private static long _firstReplyTickMs;
    private static WndProcDelegate? _pinnedWndProc;

    [STAThread]
    private static int Main(string[] args)
    {
        var ticketFile = ParseArg(args, "--ticket-file");
        if (string.IsNullOrWhiteSpace(ticketFile) || !File.Exists(ticketFile))
        {
            return 2;
        }

        try
        {
            var json = File.ReadAllText(ticketFile);
            _payload = JsonSerializer.Deserialize<TicketPayload>(json, new JsonSerializerOptions
            {
                PropertyNameCaseInsensitive = true,
            });
        }
        catch
        {
            return 3;
        }

        if (_payload == null
            || string.IsNullOrWhiteSpace(_payload.SkyExePath)
            || !File.Exists(_payload.SkyExePath)
            || string.IsNullOrWhiteSpace(_payload.Ticket))
        {
            return 4;
        }

        if (_payload.ExpiresAtUnix > 0 && DateTimeOffset.UtcNow.ToUnixTimeSeconds() > _payload.ExpiresAtUnix)
        {
            return 5;
        }

        // 若本沙箱内有残留发烧平台占着 LHMW_FG_Main，先清理（Sandboxie 隔离确保只影响本沙箱）
        ClearConflictingLauncherWindow();

        if (!CreateMessageWindow())
        {
            return 6;
        }

        // 启动 Sky.exe --start_from_launcher=1（同在当前沙箱内）
        // Sky.exe 清单带 requireAdministrator，普通 CreateProcess 会报 740，需自动回退 ShellExecute
        Process? gameProcess;
        try
        {
            gameProcess = StartSkyAuto(_payload.SkyExePath);
            _targetPid = gameProcess?.Id ?? 0;
            WriteLog($"Sky.exe started (pid={_targetPid})");
        }
        catch (Exception ex)
        {
            WriteLog($"StartSkyAuto failed: {ex.GetType().Name}");
            DestroyHostWindow();
            return 7;
        }

        // 守护定时器线程：应答后宽限 8 秒（处理偶发重发），最长等待 90 秒或游戏提前退出
        var startTick = Environment.TickCount64;
        var watchdog = new Thread(() =>
        {
            while (true)
            {
                Thread.Sleep(250);
                var now = Environment.TickCount64;
                var repliedAt = Interlocked.Read(ref _firstReplyTickMs);
                if (repliedAt > 0 && now - repliedAt >= 8000)
                {
                    WriteLog($"Reply completed (count={Interlocked.CompareExchange(ref _replyCount, 0, 0)}), closing broker.");
                    PostMessageW(_hostHwnd, WM_CLOSE, IntPtr.Zero, IntPtr.Zero);
                    return;
                }

                if (now - startTick >= 90_000)
                {
                    WriteLog("Timed out waiting for Sky.exe op13 ticket request (90s).");
                    PostMessageW(_hostHwnd, WM_CLOSE, IntPtr.Zero, IntPtr.Zero);
                    return;
                }

                try
                {
                    if (gameProcess is { HasExited: true })
                    {
                        WriteLog("Sky.exe exited before grace window elapsed.");
                        PostMessageW(_hostHwnd, WM_CLOSE, IntPtr.Zero, IntPtr.Zero);
                        return;
                    }
                }
                catch
                {
                }
            }
        })
        { IsBackground = true };
        watchdog.Start();

        // Win32 消息循环
        while (GetMessageW(out var msg, IntPtr.Zero, 0, 0) > 0)
        {
            TranslateMessage(ref msg);
            DispatchMessageW(ref msg);
        }

        return Interlocked.CompareExchange(ref _replyCount, 0, 0) > 0 ? 0 : 8;
    }

    private static Process? StartSkyAuto(string skyExePath)
    {
        var dir = Path.GetDirectoryName(skyExePath) ?? "";

        // 1. 优先尝试直接 CreateProcess（沙箱外已提权时最直接且可拿 PID）
        try
        {
            return Process.Start(new ProcessStartInfo
            {
                FileName = skyExePath,
                Arguments = "--start_from_launcher=1",
                WorkingDirectory = dir,
                UseShellExecute = false,
                CreateNoWindow = false,
            });
        }
        catch (Exception ex)
        {
            WriteLog($"Direct CreateProcess failed ({ex.GetType().Name}), falling back to ShellExecute...");
        }

        // 2. 回退 ShellExecute (runas)：兼容 Sky.exe 的 requireAdministrator 清单（Sandboxie 内会被安全接管）
        try
        {
            return Process.Start(new ProcessStartInfo
            {
                FileName = skyExePath,
                Arguments = "--start_from_launcher=1",
                WorkingDirectory = dir,
                UseShellExecute = true,
                Verb = "runas",
            });
        }
        catch (Exception ex)
        {
            WriteLog($"ShellExecute(runas) failed ({ex.GetType().Name}), trying default ShellExecute...");
        }

        // 3. 最后尝试不带 Verb 的 ShellExecute
        return Process.Start(new ProcessStartInfo
        {
            FileName = skyExePath,
            Arguments = "--start_from_launcher=1",
            WorkingDirectory = dir,
            UseShellExecute = true,
        });
    }

    private static void WriteLog(string message)
    {
        try
        {
            var dir = Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
                "sky-channel-login",
                "logs");
            Directory.CreateDirectory(dir);
            var path = Path.Combine(dir, "broker.log");
            File.AppendAllText(path, $"[{DateTime.Now:HH:mm:ss.fff}] [pid={Environment.ProcessId}] {message}{Environment.NewLine}");
        }
        catch
        {
        }
    }

    private static string? ParseArg(string[] args, string flag)
    {
        for (var i = 0; i < args.Length - 1; i++)
        {
            if (string.Equals(args[i], flag, StringComparison.OrdinalIgnoreCase))
            {
                return args[i + 1];
            }
        }

        return null;
    }

    private static void ClearConflictingLauncherWindow()
    {
        var existing = FindWindowExW(HWND_MESSAGE, IntPtr.Zero, FeverIpcProtocol.HostWindowClass, FeverIpcProtocol.HostWindowClass);
        if (existing == IntPtr.Zero) return;

        GetWindowThreadProcessId(existing, out var pid);
        if (pid > 0)
        {
            try
            {
                using var proc = Process.GetProcessById((int)pid);
                if (AllowedLauncherProcessNames.Contains(proc.ProcessName))
                {
                    proc.Kill(entireProcessTree: false);
                }
            }
            catch
            {
            }
        }

        for (var i = 0; i < 40; i++)
        {
            if (FindWindowExW(HWND_MESSAGE, IntPtr.Zero, FeverIpcProtocol.HostWindowClass, FeverIpcProtocol.HostWindowClass) == IntPtr.Zero)
            {
                break;
            }
            Thread.Sleep(100);
        }
    }

    private static bool CreateMessageWindow()
    {
        var hInstance = GetModuleHandleW(null);
        _pinnedWndProc = WndProc;

        var wc = new WNDCLASSEXW
        {
            cbSize = (uint)Marshal.SizeOf<WNDCLASSEXW>(),
            lpfnWndProc = Marshal.GetFunctionPointerForDelegate(_pinnedWndProc),
            hInstance = hInstance,
            lpszClassName = FeverIpcProtocol.HostWindowClass,
        };

        var atom = RegisterClassExW(ref wc);
        if (atom == 0 && Marshal.GetLastWin32Error() != ERROR_CLASS_ALREADY_EXISTS)
        {
            return false;
        }

        _hostHwnd = CreateWindowExW(
            0,
            FeverIpcProtocol.HostWindowClass,
            FeverIpcProtocol.HostWindowClass,
            0, 0, 0, 0, 0,
            HWND_MESSAGE,
            IntPtr.Zero,
            hInstance,
            IntPtr.Zero);

        if (_hostHwnd == IntPtr.Zero)
        {
            return false;
        }

        ChangeWindowMessageFilterEx(_hostHwnd, WM_COPYDATA, MSGFLT_ALLOW, IntPtr.Zero);
        return true;
    }

    private static void DestroyHostWindow()
    {
        if (_hostHwnd != IntPtr.Zero)
        {
            DestroyWindow(_hostHwnd);
            _hostHwnd = IntPtr.Zero;
        }
    }

    private static IntPtr WndProc(IntPtr hwnd, uint msg, IntPtr wParam, IntPtr lParam)
    {
        if (msg == WM_COPYDATA)
        {
            HandleCopyData(wParam, lParam);
            return new IntPtr(1);
        }

        if (msg == WM_CLOSE)
        {
            DestroyWindow(hwnd);
            return IntPtr.Zero;
        }

        if (msg == WM_NCDESTROY)
        {
            _hostHwnd = IntPtr.Zero;
            PostQuitMessage(0);
            return IntPtr.Zero;
        }

        return DefWindowProcW(hwnd, msg, wParam, lParam);
    }

    private static unsafe void HandleCopyData(IntPtr senderHwnd, IntPtr lParam)
    {
        if (_payload == null || senderHwnd == IntPtr.Zero || lParam == IntPtr.Zero)
        {
            return;
        }

        var cds = Marshal.PtrToStructure<COPYDATASTRUCT>(lParam);
        if (cds.cbData < 12 || cds.lpData == IntPtr.Zero || cds.cbData > 65536)
        {
            return;
        }

        var raw = new byte[cds.cbData];
        Marshal.Copy(cds.lpData, raw, 0, (int)cds.cbData);

        if (!FeverIpcProtocol.TryParseOp13Packet(raw, out var req) || req == null)
        {
            return;
        }

        // 验证客户端窗口类名格式与实例号
        var classBuf = new char[256];
        var len = GetClassNameW(senderHwnd, classBuf, classBuf.Length);
        var className = len > 0 ? new string(classBuf, 0, len) : "";
        if (!FeverIpcProtocol.TryParseClientClassName(className, out _, out var inst) || inst != req.Instance)
        {
            return;
        }

        // 若已知目标 PID，校验发送方 PID 归属
        if (_targetPid > 0)
        {
            GetWindowThreadProcessId(senderHwnd, out var senderPid);
            if (senderPid > 0 && (int)senderPid != _targetPid)
            {
                return;
            }
        }

        if (Interlocked.Increment(ref _replyCount) > 3)
        {
            return;
        }

        var op14 = FeverIpcProtocol.BuildOp14Packet(_payload.LoginChannel, _payload.Ticket);
        fixed (byte* pData = op14)
        {
            var replyCds = new COPYDATASTRUCT
            {
                dwData = new IntPtr(FeverIpcProtocol.OpCodeTicketResponse),
                cbData = (uint)op14.Length,
                lpData = (IntPtr)pData,
            };

            var sent = SendMessageTimeoutW(
                senderHwnd,
                WM_COPYDATA,
                _hostHwnd,
                ref replyCds,
                SMTO_ABORTIFHUNG,
                5000,
                out _);
            WriteLog($"Replied op14 to {className} (inst={inst}, channel={_payload.LoginChannel}, sent={sent != IntPtr.Zero})");
        }

        Interlocked.CompareExchange(ref _firstReplyTickMs, Environment.TickCount64, 0);
    }

    private delegate IntPtr WndProcDelegate(IntPtr hwnd, uint msg, IntPtr wParam, IntPtr lParam);

    [StructLayout(LayoutKind.Sequential)]
    private struct COPYDATASTRUCT
    {
        public IntPtr dwData;
        public uint cbData;
        public IntPtr lpData;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct WNDCLASSEXW
    {
        public uint cbSize;
        public uint style;
        public IntPtr lpfnWndProc;
        public int cbClsExtra;
        public int cbWndExtra;
        public IntPtr hInstance;
        public IntPtr hIcon;
        public IntPtr hCursor;
        public IntPtr hbrBackground;
        public string? lpszMenuName;
        public string lpszClassName;
        public IntPtr hIconSm;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct MSG
    {
        public IntPtr hwnd;
        public uint message;
        public IntPtr wParam;
        public IntPtr lParam;
        public uint time;
        public int ptX;
        public int ptY;
    }

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern IntPtr GetModuleHandleW(string? lpModuleName);

    [DllImport("user32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern ushort RegisterClassExW(ref WNDCLASSEXW lpwcx);

    [DllImport("user32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern IntPtr CreateWindowExW(
        uint dwExStyle, string lpClassName, string lpWindowName, uint dwStyle,
        int x, int y, int nWidth, int nHeight,
        IntPtr hWndParent, IntPtr hMenu, IntPtr hInstance, IntPtr lpParam);

    [DllImport("user32.dll", CharSet = CharSet.Unicode)]
    private static extern IntPtr FindWindowExW(IntPtr hwndParent, IntPtr hwndChildAfter, string lpszClass, string lpszWindow);

    [DllImport("user32.dll", SetLastError = true)]
    private static extern bool ChangeWindowMessageFilterEx(IntPtr hwnd, uint message, uint action, IntPtr pChangeFilterStruct);

    [DllImport("user32.dll")]
    private static extern uint GetWindowThreadProcessId(IntPtr hWnd, out uint lpdwProcessId);

    [DllImport("user32.dll", CharSet = CharSet.Unicode)]
    private static extern int GetClassNameW(IntPtr hWnd, [Out] char[] lpClassName, int nMaxCount);

    [DllImport("user32.dll", SetLastError = true)]
    private static extern IntPtr SendMessageTimeoutW(
        IntPtr hWnd, uint Msg, IntPtr wParam, ref COPYDATASTRUCT lParam,
        uint fuFlags, uint uTimeout, out IntPtr lpdwResult);

    [DllImport("user32.dll")]
    private static extern bool PostMessageW(IntPtr hWnd, uint Msg, IntPtr wParam, IntPtr lParam);

    [DllImport("user32.dll")]
    private static extern bool DestroyWindow(IntPtr hWnd);

    [DllImport("user32.dll")]
    private static extern void PostQuitMessage(int nExitCode);

    [DllImport("user32.dll", CharSet = CharSet.Unicode)]
    private static extern IntPtr DefWindowProcW(IntPtr hWnd, uint Msg, IntPtr wParam, IntPtr lParam);

    [DllImport("user32.dll")]
    private static extern int GetMessageW(out MSG lpMsg, IntPtr hWnd, uint wMsgFilterMin, uint wMsgFilterMax);

    [DllImport("user32.dll")]
    private static extern bool TranslateMessage(ref MSG lpMsg);

    [DllImport("user32.dll")]
    private static extern IntPtr DispatchMessageW(ref MSG lpMsg);
}
