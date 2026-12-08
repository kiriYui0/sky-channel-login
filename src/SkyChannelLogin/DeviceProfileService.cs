using System.Diagnostics;
using System.Net.NetworkInformation;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using Microsoft.Win32;
using SkyChannelLogin.Models;

namespace SkyChannelLogin;

/// <summary>
/// 生成并持久化渠道协议所需的虚拟 Android 设备指纹与本机 MPay 特征。
/// </summary>
public sealed class DeviceProfileService
{
    private static readonly (string Model, string Vendor, string OsRelease)[] HuaweiCatalog =
    [
        ("ALN-AL00", "HUAWEI", "14"),
        ("PGT-AN20", "HUAWEI", "13"),
        ("NOH-AN00", "HUAWEI", "12"),
        ("ELP-AN00", "HUAWEI", "13"),
        ("RKY-AN10", "HONOR", "14"),
        ("BVL-N49", "HONOR", "13"),
    ];

    private readonly ChannelVaultService _vault;

    public DeviceProfileService(ChannelVaultService vault)
    {
        _vault = vault;
    }

    public Task<SdkDeviceProfile> GetOrCreateSdkDeviceAsync(CancellationToken ct = default) =>
        _vault.UpdateAsync(data =>
        {
            if (data.SdkDevice is { Udid.Length: > 0 } saved) return (saved, false);
            data.SdkDevice = new SdkDeviceProfile { Udid = RandomHexLower(8), Imei = RandomDigits(15) };
            return (data.SdkDevice, true);
        }, ct);

    public Task<HuaweiDeviceProfile> GetOrCreateHuaweiDeviceAsync(CancellationToken ct = default) =>
        _vault.UpdateAsync(data =>
        {
            if (data.HuaweiDevice is { DeviceId.Length: > 0 } saved) return (saved, false);
            var row = HuaweiCatalog[RandomNumberGenerator.GetInt32(HuaweiCatalog.Length)];
            data.HuaweiDevice = new HuaweiDeviceProfile
            {
                DeviceId = RandomHexLower(32), DeviceUuid = Guid.NewGuid().ToString("D"),
                Brand = row.Vendor, Manufacturer = row.Vendor, AndroidVersion = row.OsRelease, PhoneType = row.Model,
            };
            return (data.HuaweiDevice, true);
        }, ct);

    public Task<M4399DeviceProfile> GetOrCreateM4399DeviceAsync(CancellationToken ct = default) =>
        _vault.UpdateAsync(data =>
        {
            if (data.M4399Device is { Udid.Length: > 0 } saved) return (saved, false);
            data.M4399Device = CreateM4399DeviceProfile();
            return (data.M4399Device, true);
        }, ct);

    internal Task<FileStream> LockMpayRegistrationAsync(CancellationToken ct) => _vault.AcquireLeaseAsync("mpay-registration", ct);

    public static M4399DeviceProfile CreateM4399DeviceProfile()
    {
        var prefix = DateTime.Now.ToString("yyyyMMddHHmmss") + RandomHexLower(16) + "00";
        var hash = Convert.ToHexString(MD5.HashData(Encoding.UTF8.GetBytes("cn.m4399.uuid" + prefix))).ToLowerInvariant();
        return new M4399DeviceProfile
        {
            DeviceIdentifier = "pc-skylogin",
            Udid = prefix + hash[..14],
        };
    }

    public async Task<MpayDeviceRegistration?> GetMpayDeviceAsync(CancellationToken ct = default)
    {
        var data = await _vault.LoadAsync(ct);
        return data.MpayDevice is { DeviceId.Length: > 0 } ? data.MpayDevice : null;
    }

    public async Task SaveMpayDeviceAsync(MpayDeviceRegistration registration, CancellationToken ct = default)
    {
        await _vault.UpdateAsync(data => { data.MpayDevice = registration; return (true, true); }, ct);
    }

    /// <summary>
    /// 读取 Sky.exe 同目录下 mpay.dll 的文件版本，拼装为 "cMajor.Minor.Build"。
    /// </summary>
    public static string ResolveClientCv(string? skyExePath)
    {
        if (!string.IsNullOrWhiteSpace(skyExePath))
        {
            try
            {
                var dir = Path.GetDirectoryName(skyExePath);
                if (!string.IsNullOrEmpty(dir))
                {
                    var mpayDll = Path.Combine(dir, "mpay.dll");
                    if (File.Exists(mpayDll))
                    {
                        var info = FileVersionInfo.GetVersionInfo(mpayDll);
                        if (info.FileMajorPart > 0)
                        {
                            return $"c{info.FileMajorPart}.{info.FileMinorPart}.{info.FileBuildPart}";
                        }
                    }
                }
            }
            catch
            {
            }
        }

        return ChannelProtocolConstants.FallbackClientCv;
    }

    public static string GetWindowsSystemVersion()
    {
        try
        {
            RtlGetNtVersionNumbers(out var major, out var minor, out var build);
            if (major > 0)
            {
                return $"{major}.{minor}.{build & 0xFFFF}";
            }
        }
        catch
        {
        }

        return ChannelProtocolConstants.FallbackSystemVersion;
    }

    public static string ComputeMachineUniqueId()
    {
        var machineGuid = ReadMachineGuid();
        var macColon = GetFirstMacAddress(colonSeparated: true);
        var host = Environment.MachineName;
        var cpu = $"{Environment.GetEnvironmentVariable("PROCESSOR_IDENTIFIER")}|{Environment.GetEnvironmentVariable("NUMBER_OF_PROCESSORS")}";
        var raw = string.Join("||", "", machineGuid, macColon, host, cpu);
        var hash = SHA256.HashData(Encoding.UTF8.GetBytes(raw));
        return Convert.ToHexString(hash.AsSpan(0, 16)).ToLowerInvariant();
    }

    public static string GetFirstMacHyphen()
        => GetFirstMacAddress(colonSeparated: false);

    public static string GetPrimaryScreenResolution()
    {
        try
        {
            var w = GetSystemMetrics(0);
            var h = GetSystemMetrics(1);
            if (w > 0 && h > 0)
            {
                return $"{w}*{h}";
            }
        }
        catch
        {
        }

        return "1920*1080";
    }

    public static string RandomHexLower(int byteCount)
    {
        var bytes = new byte[byteCount];
        RandomNumberGenerator.Fill(bytes);
        return Convert.ToHexString(bytes).ToLowerInvariant();
    }

    public static string RandomDigits(int length)
    {
        var chars = new char[length];
        for (var i = 0; i < length; i++)
        {
            chars[i] = (char)('0' + RandomNumberGenerator.GetInt32(10));
        }

        return new string(chars);
    }

    public static string RandomFromCharset(string charset, int length)
    {
        var chars = new char[length];
        for (var i = 0; i < length; i++)
        {
            chars[i] = charset[RandomNumberGenerator.GetInt32(charset.Length)];
        }

        return new string(chars);
    }

    private static string ReadMachineGuid()
    {
        try
        {
            using var view = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64);
            using var key = view.OpenSubKey(@"SOFTWARE\Microsoft\Cryptography");
            return key?.GetValue("MachineGuid")?.ToString() ?? "";
        }
        catch
        {
            return "";
        }
    }

    private static string GetFirstMacAddress(bool colonSeparated)
    {
        try
        {
            foreach (var nic in NetworkInterface.GetAllNetworkInterfaces())
            {
                if (nic.NetworkInterfaceType == NetworkInterfaceType.Loopback) continue;
                var bytes = nic.GetPhysicalAddress().GetAddressBytes();
                if (bytes.Length >= 6)
                {
                    var sep = colonSeparated ? ":" : "-";
                    return string.Join(sep, bytes.Take(6).Select(b => b.ToString("X2")));
                }
            }
        }
        catch
        {
        }

        return colonSeparated ? "00:00:00:00:00:00" : "00-00-00-00-00-00";
    }

    [DllImport("ntdll.dll")]
    private static extern void RtlGetNtVersionNumbers(out uint major, out uint minor, out uint build);

    [DllImport("user32.dll")]
    private static extern int GetSystemMetrics(int nIndex);
}
