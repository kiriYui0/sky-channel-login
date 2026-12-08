using System.Reflection;
using System.Text;
using System.Text.Json;
using SkyChannelLogin.Models;
using SkyChannelLogin.Providers;
using static SkyChannelLogin.ChannelProviderProtocol;

namespace SkyChannelLogin;

internal static class Program
{
    private const string Help = """
        sky-channel-login — 光·遇渠道服登录
          version [--json]
          accounts list|delete|import [--id <id>] [--source <path> --source-entropy <text>]
          login qr --channel <huawei|myapp-wechat|myapp-qq|honor>
          login uc
          login web|web-config|web-complete --channel <bilibili|m4399|vivo> [--account-id <id>]
          verify --id <id>
          prepare-ticket --id <id> --sky-exe <path> --ticket-out <path>
          launch --id <id> --sky-exe <path> [--sandbox <name> --sandboxie-start <path>]
        支持 --vault <path>。自动化接口使用 --json。
        """;

    public static async Task<int> Main(string[] args)
    {
        Console.InputEncoding = new UTF8Encoding(false);
        Console.OutputEncoding = new UTF8Encoding(false);
        if (args.Length == 0 || args is ["--help"] or ["help"]) { Console.WriteLine(Help); return 0; }
        var json = args.Contains("--json", StringComparer.Ordinal);
        CliArguments? parsed = null;
        using var cancel = new CancellationTokenSource();
        Console.CancelKeyPress += (_, e) => { e.Cancel = true; cancel.Cancel(); };
        try
        {
            parsed = new CliArguments(args);
            return await RunAsync(parsed, json, cancel);
        }
        catch (Exception error)
        {
            var canceled = cancel.IsCancellationRequested;
            var code = canceled ? "canceled" : error is CliException failure ? failure.Code : "failed";
            var message = canceled ? "已取消。" : ChannelEngine.ErrorMessage(error);
            if (parsed?.Command is "login qr" or "login uc" or "login web-complete")
                Emit(json, new { @event = "error", code, message }, message);
            else
                Emit(json, new { ok = false, message, code, credentialExpired = false, account = (PublicAccount?)null }, message);
            return canceled ? 130 : error is CliException { Code: "invalid_arguments" } ? 2 : 1;
        }
    }

    private static async Task<int> RunAsync(CliArguments args, bool json, CancellationTokenSource cancel)
    {
        if (args.Command == "version")
        {
            var version = typeof(Program).Assembly.GetCustomAttribute<AssemblyInformationalVersionAttribute>()!
                .InformationalVersion.Split('+')[0];
            Emit(json, new { ok = true, version, protocolVersion = 1, license = "GPL-3.0-or-later",
                channels = ChannelNames.Ids.Values, brokerAvailable = File.Exists(ChannelEngine.BrokerPath) },
                $"sky-channel-login {version} (GPLv3)");
            return 0;
        }

        var ct = cancel.Token;
        var vault = new ChannelVaultService(args.Optional("--vault"));
        var engine = new ChannelEngine(vault);
        switch (args.Command)
        {
            case "accounts list":
                var accounts = (await vault.GetAccountsAsync(ct)).Select(PublicAccount.From).ToArray();
                Emit(json, new { ok = true, accounts },
                    accounts.Length == 0 ? "暂无渠道账号。" :
                    string.Join(Environment.NewLine, accounts.Select(x => $"{x.Id}  [{x.ChannelLabel}] {x.DisplayName} ({x.MaskedUserId})")));
                return 0;
            case "accounts delete":
                if (!await vault.DeleteAccountAsync(args.Required("--id"), ct))
                    throw new CliException("not_found", "找不到渠道账号。");
                Emit(json, new { ok = true, message = "已删除渠道账号。" }, "已删除渠道账号。");
                return 0;
            case "accounts import":
                var imported = await vault.ImportAsync(args.Required("--source"), args.Required("--source-entropy"), ct);
                Emit(json, new { ok = true, imported }, $"已导入 {imported} 个账号。");
                return 0;
            case "login qr":
                if (json && Console.IsInputRedirected) _ = Task.Run(() => WatchForCancel(cancel));
                return await RunQrAsync(engine, ChannelNames.Parse(args.Required("--channel")), json, ct);
            case "login uc":
                return await RunUcAsync(engine, json, ct);
            case "login web-config":
                if (!json) throw new CliException("invalid_arguments", "请使用 login web 进行网页登录，或为本机应用指定 --json。");
                var config = await engine.WebConfigAsync(ChannelNames.Parse(args.Required("--channel")), args.Optional("--account-id"), ct);
                Emit(true, config, "");
                return 0;
            case "login web-complete":
                if (!json || !Console.IsInputRedirected)
                    throw new CliException("invalid_arguments", "请通过重定向的 stdin 管道提交网页登录结果。");
                using (var doc = JsonDocument.Parse(await Console.In.ReadLineAsync(ct) ?? "{}"))
                {
                    var completion = await engine.WebCompleteAsync(ChannelNames.Parse(args.Required("--channel")),
                        args.Optional("--account-id"), doc.RootElement, ct);
                    Emit(true, new { @event = "done", completion.Account, completion.Warning, completion.ProfileKey }, "");
                }
                return 0;
            case "login web":
                if (json) throw new CliException("invalid_arguments", "请使用 web-config 与 web-complete 接入网页宿主。");
                var channel = ChannelNames.Parse(args.Required("--channel"));
                var accountId = args.Optional("--account-id");
                var settings = await engine.WebConfigAsync(channel, accountId, ct);
                var result = await DesktopLogin.RunAsync(settings,
                    payload => engine.WebCompleteAsync(channel, accountId, payload, ct), ct);
                if (result == null) throw new CliException("canceled", "已取消。");
                Console.WriteLine(result.Warning ?? "账号已保存。");
                return 0;
            case "verify":
                return PrintResult(await engine.VerifyAsync(args.Required("--id"), ct));
            case "prepare-ticket":
                return PrintResult(await engine.PrepareTicketAsync(args.Required("--id"), args.Required("--sky-exe"),
                    args.Required("--ticket-out"), ct));
            case "launch":
                return PrintResult(await engine.LaunchAsync(args.Required("--id"), args.Required("--sky-exe"),
                    args.Optional("--sandbox"), args.Optional("--sandboxie-start"), ct));
            default:
                throw new CliException("invalid_arguments", "未知命令。请运行 sky-channel-login --help。");
        }

        int PrintResult(OperationResult result)
        {
            Emit(json, result, result.Message);
            return result.Ok ? 0 : 1;
        }
    }

    private static void WatchForCancel(CancellationTokenSource cancel)
    {
        try
        {
            while (!cancel.IsCancellationRequested)
            {
                var line = Console.In.ReadLine();
                if (line == null) return;
                if (string.IsNullOrWhiteSpace(line)) continue;
                using var doc = JsonDocument.Parse(line);
                if (doc.RootElement.Text("cmd") == "cancel")
                {
                    cancel.Cancel();
                    return;
                }
            }
        }
        catch (Exception ex) when (ex is IOException or OperationCanceledException or JsonException or ObjectDisposedException) { }
    }

    private static async Task<int> RunQrAsync(ChannelEngine engine, ChannelType channel, bool json, CancellationToken ct)
    {
        QrLoginSession? session = null;
        string? png = null;
        try
        {
            session = await engine.StartQrAsync(channel, ct);
            const string prompt = "请使用对应账号客户端扫码并确认。";
            if (json)
                Emit(true, new { @event = "qr", qrPngBase64 = Convert.ToBase64String(session.QrPngBytes), session.ExpiresAt, message = prompt }, "");
            else
            {
                png = Path.Combine(Path.GetTempPath(), "sky-channel-login-" + Guid.NewGuid().ToString("N") + ".png");
                await File.WriteAllBytesAsync(png, session.QrPngBytes, ct);
                Console.WriteLine(prompt + Environment.NewLine + png);
            }
            QrPollState? last = null;
            var delay = channel is ChannelType.Huawei or ChannelType.Honor ? 700 : 2000;
            while (DateTimeOffset.UtcNow < session.ExpiresAt)
            {
                var poll = await engine.PollQrAsync(session, ct);
                if (poll.State == QrPollState.Confirmed && poll.Account != null)
                {
                    var account = await engine.SaveLoginAsync(poll.Account, ct);
                    Emit(json, new { @event = "done", account, message = "账号已保存。" }, "账号已保存。");
                    return 0;
                }
                if (poll.State is QrPollState.Expired or QrPollState.Canceled)
                {
                    if (poll.State == QrPollState.Canceled) throw new CliException("canceled", "已取消扫码登录。");
                    break;
                }
                if (last != poll.State)
                {
                    var state = poll.State == QrPollState.Scanned ? "scanned" : "waiting";
                    var message = state == "scanned" ? "已扫码，请在手机上确认。" : "等待扫码…";
                    Emit(json, new { @event = "status", state, message }, message);
                    last = poll.State;
                }
                await Task.Delay(delay, ct);
            }
            throw new CliException("expired", "二维码已过期，请重新扫码。");
        }
        catch (ChannelProtocolFailure ex) when (ex.Message == "ChannelHonorQrExpired")
        {
            throw new CliException("expired", Messages.Get(ex.Message));
        }
        finally
        {
            ChannelEngine.ReleaseQr(session);
            if (png != null)
            {
                try { File.Delete(png); }
                catch (IOException) { }
                catch (UnauthorizedAccessException) { }
            }
        }
    }

    private static async Task<int> RunUcAsync(ChannelEngine engine, bool json, CancellationToken ct)
    {
        UcLoginSession? session = null;
        UcLoginResult? pending = null;
        var phone = "";
        var entered = "";
        var password = false;
        while (!ct.IsCancellationRequested)
        {
            try
            {
                JsonElement command;
                if (json)
                {
                    var line = await Console.In.ReadLineAsync(ct);
                    if (line == null) return 0;
                    using var doc = JsonDocument.Parse(line);
                    command = doc.RootElement.Clone();
                }
                else
                {
                    var human = ReadUcCommand(pending, phone);
                    if (human == null) return 0;
                    command = human.Value;
                }
                var action = command.Text("cmd");
                if (action == "cancel") return 0;
                if (action is "send_sms" or "login")
                {
                    var nextPhone = command.Text("phone").Trim();
                    if (session == null || nextPhone != phone)
                    {
                        session = await engine.StartUcAsync(nextPhone, ct);
                        phone = nextPhone;
                    }
                    pending = null;
                    entered = "";
                }
                if (action == "send_sms")
                {
                    await session!.SendSmsAsync(ct);
                    Emit(json, new { @event = "sms_sent", message = "验证码已发送。" }, "验证码已发送。");
                    continue;
                }
                UcLoginResult login;
                if (action == "choose" && pending != null && session != null)
                {
                    var id = command.Text("accountId");
                    if (!pending.Choices.Any(x => x.Id == id))
                        throw new CliException("invalid_arguments", "请选择列表中的游戏账号。");
                    login = await session.LoginAsync(password, entered, pending.ServiceTicket, id, ct);
                }
                else if (action == "login" && session != null && command.Text("mode") is "sms" or "password")
                {
                    password = command.Text("mode") == "password";
                    entered = command.Text("input");
                    login = await session.LoginAsync(password, entered, "", "", ct);
                }
                else
                {
                    throw new CliException("invalid_arguments", "无效的九游登录指令。");
                }
                if (login.Account != null)
                {
                    entered = "";
                    var account = await engine.SaveLoginAsync(login.Account, ct);
                    Emit(json, new { @event = "done", account }, "账号已保存。");
                    return 0;
                }
                pending = login;
                if (json) Emit(true, new { @event = "choices", accounts = login.Choices }, "");
            }
            catch (Exception error) when (!ct.IsCancellationRequested)
            {
                if (pending == null) entered = "";
                var message = ChannelEngine.ErrorMessage(error);
                Emit(json, new { @event = "error", message }, message);
            }
        }
        return 130;
    }

    private static JsonElement? ReadUcCommand(UcLoginResult? pending, string phone)
    {
        if (pending != null)
        {
            for (var i = 0; i < pending.Choices.Count; i++) Console.WriteLine($"{i + 1}. {pending.Choices[i].Name}");
            Console.Write("选择游戏账号编号，直接回车取消：");
            var line = Console.ReadLine();
            if (string.IsNullOrWhiteSpace(line)) return null;
            var id = int.TryParse(line, out var number) && number > 0 && number <= pending.Choices.Count
                ? pending.Choices[number - 1].Id : "";
            return JsonSerializer.SerializeToElement(new { cmd = "choose", accountId = id }, CliJson.Options);
        }
        Console.Write("1 发送短信 / 2 验证码登录 / 3 密码登录，直接回车取消：");
        var mode = Console.ReadLine();
        if (mode is not ("1" or "2" or "3")) return null;
        Console.Write(phone.Length == 0 ? "手机号：" : "手机号，回车沿用上一号码：");
        var nextPhone = Console.ReadLine()?.Trim();
        if (!string.IsNullOrEmpty(nextPhone)) phone = nextPhone;
        if (mode == "1") return JsonSerializer.SerializeToElement(new { cmd = "send_sms", phone }, CliJson.Options);
        Console.Write(mode == "3" ? "密码（输入不显示）：" : "验证码：");
        var input = mode == "3" ? ReadPassword() : Console.ReadLine() ?? "";
        return JsonSerializer.SerializeToElement(new { cmd = "login", phone, mode = mode == "3" ? "password" : "sms", input },
            CliJson.Options);
    }

    private static string ReadPassword()
    {
        if (Console.IsInputRedirected) return Console.ReadLine() ?? "";
        var buffer = new char[128];
        var length = 0;
        try
        {
            while (true)
            {
                var key = Console.ReadKey(intercept: true);
                if (key.Key == ConsoleKey.Enter) break;
                if (key.Key == ConsoleKey.Backspace && length > 0) buffer[--length] = '\0';
                else if (!char.IsControl(key.KeyChar) && length < buffer.Length) buffer[length++] = key.KeyChar;
            }
            Console.WriteLine();
            return new string(buffer, 0, length);
        }
        finally { Array.Clear(buffer); }
    }

    private static void Emit(bool json, object value, string human)
    {
        Console.WriteLine(json ? JsonSerializer.Serialize(value, CliJson.Options) : human);
        Console.Out.Flush();
    }
}

internal sealed class CliArguments
{
    private readonly Dictionary<string, string> _options = new(StringComparer.Ordinal);
    internal string Command { get; }

    internal CliArguments(string[] args)
    {
        var words = new List<string>();
        var seenJson = false;
        for (var i = 0; i < args.Length; i++)
        {
            var word = args[i];
            if (word == "--json" && !seenJson) { seenJson = true; continue; }
            if (!word.StartsWith("--", StringComparison.Ordinal)) { words.Add(word); continue; }
            if (i + 1 >= args.Length || args[i + 1].StartsWith("--", StringComparison.Ordinal) ||
                !_options.TryAdd(word, args[++i]))
                throw new CliException("invalid_arguments", "命令选项缺少值或重复。");
        }
        Command = string.Join(' ', words);
        string[] allowed = Command switch
        {
            "version" or "accounts list" or "login uc" => [],
            "accounts delete" or "verify" => ["--id"],
            "accounts import" => ["--source", "--source-entropy"],
            "login qr" => ["--channel"],
            "login web" or "login web-config" or "login web-complete" => ["--channel", "--account-id"],
            "prepare-ticket" => ["--id", "--sky-exe", "--ticket-out"],
            "launch" => ["--id", "--sky-exe", "--sandbox", "--sandboxie-start"],
            _ => throw new CliException("invalid_arguments", "未知命令。请运行 sky-channel-login --help。"),
        };
        if (_options.Keys.Any(key => key != "--vault" && !allowed.Contains(key, StringComparer.Ordinal)))
            throw new CliException("invalid_arguments", "命令包含不支持的选项。");
    }

    internal string? Optional(string key) => _options.GetValueOrDefault(key);
    internal string Required(string key) => Optional(key) is { Length: > 0 } value
        ? value : throw new CliException("invalid_arguments", "缺少必填命令参数 " + key + "。");
}
