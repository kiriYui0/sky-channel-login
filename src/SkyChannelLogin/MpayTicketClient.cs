using System.Text.Json;
using SkyChannelLogin.Models;

namespace SkyChannelLogin;

/// <summary>
/// 网易 MPay 设备注册与一次性游戏登录 Ticket 交换客户端。
/// </summary>
public sealed class MpayTicketClient
{
    private readonly HttpClient _http;
    private readonly DeviceProfileService _deviceProfiles;

    public MpayTicketClient(DeviceProfileService deviceProfiles, HttpClient? httpClient = null)
    {
        _deviceProfiles = deviceProfiles;
        _http = httpClient ?? new HttpClient { Timeout = TimeSpan.FromSeconds(25) };
    }

    public async Task<MpayDeviceRegistration> EnsureDeviceRegisteredAsync(CancellationToken ct = default)
    {
        using var registration = await _deviceProfiles.LockMpayRegistrationAsync(ct);
        var existing = await _deviceProfiles.GetMpayDeviceAsync(ct);
        if (existing != null)
        {
            return existing;
        }

        var uniqueId = DeviceProfileService.ComputeMachineUniqueId();
        var sysVer = DeviceProfileService.GetWindowsSystemVersion();
        var form = new Dictionary<string, string>
        {
            ["app_channel"] = ChannelProtocolConstants.DefaultAppChannel,
            ["app_mode"] = "2",
            ["app_type"] = "games",
            ["brand"] = "Microsoft",
            ["cv"] = ChannelProtocolConstants.MpayAppCv,
            ["device_model"] = "pc_mode",
            ["device_name"] = Environment.MachineName,
            ["device_type"] = "Computer",
            ["game_id"] = ChannelProtocolConstants.LongGameId,
            ["gv"] = ChannelProtocolConstants.GameGv,
            ["init_urs_device"] = "0",
            ["jf_game_id"] = ChannelProtocolConstants.ShortGameId,
            ["mac"] = DeviceProfileService.GetFirstMacHyphen(),
            ["mcount_app_key"] = ChannelProtocolConstants.McountAppKey,
            ["mcount_transaction_id"] = "1",
            ["process_id"] = Environment.ProcessId.ToString(),
            ["resolution"] = DeviceProfileService.GetPrimaryScreenResolution(),
            ["sv"] = sysVer,
            ["system_name"] = "windows",
            ["system_version"] = sysVer,
            ["transid"] = "",
            ["udid"] = "",
            ["uni_transaction_id"] = "",
            ["unique_id"] = uniqueId,
            ["updater_cv"] = "c1.0.0",
        };

        var url = $"{ChannelProtocolConstants.MpayBaseUrl}/mpay/games/{ChannelProtocolConstants.LongGameId}/devices";
        using var resp = await _http.PostAsync(url, new FormUrlEncodedContent(form), ct);
        var body = await resp.Content.ReadAsStringAsync(ct);
        if (!resp.IsSuccessStatusCode)
        {
            throw new InvalidOperationException($"MPay 设备注册失败 (HTTP {(int)resp.StatusCode})");
        }

        using var doc = JsonDocument.Parse(body);
        if (!doc.RootElement.TryGetProperty("device", out var devEl))
        {
            throw new InvalidOperationException("MPay 设备注册响应缺少 device 字段");
        }

        var deviceId = devEl.TryGetProperty("id", out var idEl) ? idEl.GetString() ?? "" : "";
        var deviceKey = devEl.TryGetProperty("key", out var keyEl) ? keyEl.GetString() ?? "" : "";
        if (string.IsNullOrWhiteSpace(deviceId))
        {
            throw new InvalidOperationException("MPay 设备注册未返回有效 device.id");
        }

        var reg = new MpayDeviceRegistration
        {
            DeviceId = deviceId,
            DeviceKey = deviceKey,
            UniqueId = uniqueId,
        };
        await _deviceProfiles.SaveMpayDeviceAsync(reg, ct);
        return reg;
    }

    /// <summary>
    /// 走 create_login -> scan -> confirm_login -> query 换取一次性游戏登录 Ticket。
    /// </summary>
    public async Task<string> ExchangeChannelTicketAsync(
        IReadOnlyDictionary<string, string> confirmPayload,
        string? skyExePath,
        CancellationToken ct = default)
    {
        var device = await EnsureDeviceRegisteredAsync(ct);
        var appCv = DeviceProfileService.ResolveClientCv(skyExePath);
        var sysVer = DeviceProfileService.GetWindowsSystemVersion();
        var pid = Environment.ProcessId.ToString();

        // 1. create_login
        var createUrl = BuildUrl("/mpay/api/qrcode/create_login", new Dictionary<string, string>
        {
            ["app_channel"] = ChannelProtocolConstants.DefaultAppChannel,
            ["app_mode"] = "2",
            ["app_type"] = "games",
            ["arch"] = ChannelProtocolConstants.GameArch,
            ["cv"] = appCv,
            ["device_id"] = device.DeviceId,
            ["game_id"] = ChannelProtocolConstants.LongGameId,
            ["gv"] = ChannelProtocolConstants.GameGv,
            ["is_remember"] = "2",
            ["jf_game_id"] = ChannelProtocolConstants.ShortGameId,
            ["mcount_app_key"] = ChannelProtocolConstants.McountAppKey,
            ["mcount_transaction_id"] = "1",
            ["process_id"] = pid,
            ["qrcode_channel_type"] = "2",
            ["sv"] = sysVer,
            ["updater_cv"] = "c1.0.0",
        });

        var createJson = await _http.GetStringAsync(createUrl, ct);
        string uuid;
        using (var doc = JsonDocument.Parse(createJson))
        {
            uuid = doc.RootElement.TryGetProperty("uuid", out var u) ? u.GetString() ?? "" : "";
        }

        if (string.IsNullOrWhiteSpace(uuid))
        {
            throw new InvalidOperationException("MPay create_login 未返回 uuid");
        }

        // 2. scan (channel 默认固定为 huawei)
        var scanUrl = BuildUrl("/mpay/api/qrcode/scan", new Dictionary<string, string>
        {
            ["uuid"] = uuid,
            ["login_channel"] = ChannelProtocolConstants.Op14ChannelForThirdParty,
            ["app_channel"] = ChannelProtocolConstants.Op14ChannelForThirdParty,
            ["pay_channel"] = ChannelProtocolConstants.Op14ChannelForThirdParty,
            ["game_id"] = ChannelProtocolConstants.LongGameId,
            ["gv"] = ChannelProtocolConstants.MpayGv,
            ["gvn"] = ChannelProtocolConstants.MpayGvn,
            ["cv"] = ChannelProtocolConstants.MpayCv,
        });
        using (var scanResp = await _http.GetAsync(scanUrl, ct))
        {
            scanResp.EnsureSuccessStatusCode();
        }

        // 3. confirm_login
        var confirmForm = new Dictionary<string, string>(confirmPayload)
        {
            ["uuid"] = uuid,
            ["game_id"] = ChannelProtocolConstants.LongGameId,
        };
        var confirmUrl = $"{ChannelProtocolConstants.MpayBaseUrl}/mpay/api/qrcode/confirm_login";
        using (var confirmResp = await _http.PostAsync(confirmUrl, new FormUrlEncodedContent(confirmForm), ct))
        {
            var confirmBody = await confirmResp.Content.ReadAsStringAsync(ct);
            if (!confirmResp.IsSuccessStatusCode)
            {
                throw new InvalidOperationException($"MPay confirm_login 失败 (HTTP {(int)confirmResp.StatusCode})");
            }

            using var doc = JsonDocument.Parse(confirmBody);
            if (doc.RootElement.TryGetProperty("code", out var codeEl)
                && codeEl.ValueKind == JsonValueKind.Number
                && codeEl.GetInt32() != 0)
            {
                string? reason = null;
                throw new InvalidOperationException($"MPay 确认登录被拒绝 (code={codeEl.GetInt32()}{(string.IsNullOrWhiteSpace(reason) ? "" : $", {reason}")})");
            }
        }

        // 4. query (轮询最长 30 秒，每 600ms 一次)
        var queryUrl = BuildUrl("/mpay/api/qrcode/query", new Dictionary<string, string>
        {
            ["uuid"] = uuid,
            ["game_id"] = ChannelProtocolConstants.LongGameId,
            ["process_id"] = pid,
            ["cv"] = ChannelProtocolConstants.MpayAppCv,
        });

        var deadline = DateTimeOffset.UtcNow.AddSeconds(30);
        while (DateTimeOffset.UtcNow < deadline)
        {
            ct.ThrowIfCancellationRequested();
            var queryJson = await _http.GetStringAsync(queryUrl, ct);
            using var doc = JsonDocument.Parse(queryJson);
            var root = doc.RootElement;

            if (root.TryGetProperty("qrcode", out var qrEl)
                && qrEl.TryGetProperty("status", out var statusEl)
                && statusEl.ValueKind == JsonValueKind.Number
                && statusEl.GetInt32() == 2
                && root.TryGetProperty("login_info", out var infoEl)
                && infoEl.TryGetProperty("code", out var ticketEl)
                && ticketEl.ValueKind == JsonValueKind.String)
            {
                var ticket = ticketEl.GetString() ?? "";
                if (!string.IsNullOrWhiteSpace(ticket))
                {
                    return ticket;
                }
            }

            if (root.TryGetProperty("code", out var topCodeEl) && topCodeEl.ValueKind == JsonValueKind.Number)
            {
                var c = topCodeEl.GetInt32();
                if (c != 0 && c != -1)
                {
                    string? reason = null;
                    throw new InvalidOperationException($"MPay 获取登录票据失败 (code={c}{(string.IsNullOrWhiteSpace(reason) ? "" : $", {reason}")})");
                }
            }

            await Task.Delay(600, ct);
        }

        throw new TimeoutException("等待 MPay 签发登录票据超时，请重试");
    }

    private static string BuildUrl(string path, IReadOnlyDictionary<string, string> query)
    {
        var qs = string.Join("&", query.Select(kv =>
            $"{Uri.EscapeDataString(kv.Key)}={Uri.EscapeDataString(kv.Value)}"));
        return $"{ChannelProtocolConstants.MpayBaseUrl}{path}?{qs}";
    }
}
