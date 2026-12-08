using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Text;
using System.Text.Encodings.Web;
using System.Text.Json;
using SkyChannelLogin.Models;

namespace SkyChannelLogin;

public sealed record SauthExchangeInput(
    ChannelType Channel,
    string Uid,
    string SauthSession,
    string PayloadToken,
    string ExtraData = "",
    string Timestamp = "",
    string? Realname = null);

public sealed record UniSauthResult(
    string UserName,
    string RawUnisdkLoginJson,
    IReadOnlyDictionary<string, object>? SentFields = null);

/// <summary>
/// 网易 uni_sauth 签名交换与 confirm_login extra_unisdk_data 组装客户端。
/// </summary>
public sealed class NetEaseSauthClient
{
    private const string LoginSnCharset = "0123456789abcdefABCDEF";

    private static readonly JsonSerializerOptions CompactJsonOptions = new()
    {
        Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping,
        WriteIndented = false,
    };

    private readonly HttpClient _http;

    public NetEaseSauthClient(HttpClient? httpClient = null)
    {
        _http = httpClient ?? new HttpClient { Timeout = TimeSpan.FromSeconds(20) };
    }

    /// <summary>
    /// 计算 X-Client-Sign: HMAC-SHA256(LogKey, "POST" + pathAndQuery + rawJsonBody)。
    /// </summary>
    public static string ComputeClientSign(string method, string pathAndQuery, string rawJsonBody)
    {
        var keyBytes = Encoding.UTF8.GetBytes(ChannelProtocolConstants.LogKey);
        var canonical = $"{method.ToUpperInvariant()}{pathAndQuery}{rawJsonBody}";
        var mac = HMACSHA256.HashData(keyBytes, Encoding.UTF8.GetBytes(canonical));
        return Convert.ToHexString(mac).ToLowerInvariant();
    }

    public async Task<string> GetOutboundIpAsync(CancellationToken ct = default)
    {
        try
        {
            using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            cts.CancelAfter(TimeSpan.FromSeconds(6));
            var json = await _http.GetStringAsync(ChannelProtocolConstants.OutboundIpUrl, cts.Token);
            using var doc = JsonDocument.Parse(json);
            if (doc.RootElement.TryGetProperty("ip", out var ipProp) && ipProp.ValueKind == JsonValueKind.String)
            {
                return ipProp.GetString() ?? "";
            }
        }
        catch
        {
        }

        return "";
    }

    public static Dictionary<string, object> BuildSauthMap(
        SauthExchangeInput input,
        SdkDeviceProfile device,
        string outboundIp)
    {
        var desc = ChannelProtocolConstants.GetDescriptor(input.Channel);
        var aimInfo = JsonSerializer.Serialize(new Dictionary<string, string>
        {
            ["tz"] = "+0800",
            ["tzid"] = "Asia/Shanghai",
            ["aim"] = outboundIp,
            ["country"] = "CN",
        }, CompactJsonOptions);

        var sdkLog = JsonSerializer.Serialize(device, CompactJsonOptions);

        var fields = new Dictionary<string, object>
        {
            ["gameid"] = ChannelProtocolConstants.ShortGameId,
            ["login_channel"] = desc.LoginChannel,
            ["app_channel"] = desc.LoginChannel,
            ["platform"] = "ad",
            ["sdkuid"] = input.Uid,
            ["udid"] = device.Udid,
            ["sessionid"] = input.SauthSession,
            ["sdk_version"] = desc.SdkVersion,
            ["is_unisdk_guest"] = 0,
            ["ip"] = outboundIp,
            ["aim_info"] = aimInfo,
            ["source_app_channel"] = desc.LoginChannel,
            ["source_platform"] = "ad",
            ["client_login_sn"] = DeviceProfileService.RandomFromCharset(LoginSnCharset, 16),
            ["step"] = DeviceProfileService.RandomDigits(10),
            ["step2"] = DeviceProfileService.RandomDigits(9),
            ["hostid"] = 0,
            ["sdklog"] = sdkLog,
            ["anonymous"] = "",
            ["get_access_token"] = desc.GetAccessToken,
            ["extra_data"] = input.ExtraData,
            ["timestamp"] = input.Timestamp,
            ["realname"] = input.Realname ?? desc.RealnameJson,
        };
        if (ChannelProtocolConstants.IsPhase2(input.Channel))
        {
            fields.Remove("anonymous");
            fields.Remove("timestamp");
            if (input.Channel == ChannelType.Honor)
                fields.Remove("get_access_token");
            fields.Remove("extra_data");
        }
        return fields;
    }

    public async Task<UniSauthResult> RequestUniSauthAsync(
        SauthExchangeInput input,
        SdkDeviceProfile device,
        string outboundIp,
        CancellationToken ct = default)
    {
        var sauthMap = BuildSauthMap(input, device, outboundIp);
        var rawJson = JsonSerializer.Serialize(sauthMap, CompactJsonOptions);
        // These Android handlers sign the JSON after escaping forward slashes.
        if (input.Channel is ChannelType.Vivo or ChannelType.Uc)
            rawJson = rawJson.Replace("/", @"\/", StringComparison.Ordinal);
        var sign = ComputeClientSign("POST", ChannelProtocolConstants.UniSauthPath, rawJson);

        using var req = new HttpRequestMessage(
            HttpMethod.Post,
            ChannelProtocolConstants.UniSdkBaseUrl + ChannelProtocolConstants.UniSauthPath);
        req.Content = new StringContent(rawJson, Encoding.UTF8, "application/json");
        req.Headers.UserAgent.Clear();
        req.Headers.TryAddWithoutValidation("User-Agent", ChannelProtocolConstants.DalvikUserAgent);
        req.Headers.TryAddWithoutValidation("X-Client-Sign", sign);

        using var resp = await _http.SendAsync(req, ct);
        var respBody = await resp.Content.ReadAsStringAsync(ct);
        if (!resp.IsSuccessStatusCode)
        {
            throw new InvalidOperationException($"uni_sauth 请求失败 (HTTP {(int)resp.StatusCode})");
        }

        using var doc = JsonDocument.Parse(respBody);
        if (!doc.RootElement.TryGetProperty("unisdk_login_json", out var loginJsonEl)
            || loginJsonEl.ValueKind != JsonValueKind.String)
        {
            var detail = ExtractNonSecretErrorSummary(doc.RootElement);
            throw new InvalidOperationException(FormatRejectionMessage(detail));
        }

        var encodedLoginJson = loginJsonEl.GetString() ?? "";
        if (string.IsNullOrWhiteSpace(encodedLoginJson))
        {
            throw new InvalidOperationException("uni_sauth 未返回有效的 unisdk_login_json");
        }

        var decodedBytes = Convert.FromBase64String(encodedLoginJson);
        var decodedJson = Encoding.UTF8.GetString(decodedBytes);
        using var innerDoc = JsonDocument.Parse(decodedJson);
        var userName = innerDoc.RootElement.TryGetProperty("username", out var userProp)
            ? userProp.GetString() ?? ""
            : "";

        if (string.IsNullOrWhiteSpace(userName))
        {
            throw new InvalidOperationException("uni_sauth 返回的 unisdk_login_json 缺少 username");
        }

        return new UniSauthResult(userName, decodedJson, sauthMap);
    }

    /// <summary>
    /// 组装 MPay confirm_login 所需的 13 个表单字段（含 extra_unisdk_data）。
    /// </summary>
    public static Dictionary<string, string> BuildConfirmLoginPayload(
        SauthExchangeInput input,
        SdkDeviceProfile device,
        string outboundIp,
        string uniSauthUserName,
        IReadOnlyDictionary<string, object>? sentFields = null)
    {
        var desc = ChannelProtocolConstants.GetDescriptor(input.Channel);
        var phase2 = ChannelProtocolConstants.IsPhase2(input.Channel);
        var freshSauth = phase2 && sentFields != null ? sentFields : BuildSauthMap(input, device, outboundIp);

        var fields = new Dictionary<string, object?>();
        if (input.Channel != ChannelType.Honor)
        {
            fields["extra_data"] = input.Channel is ChannelType.Vivo or ChannelType.Uc ? null : input.ExtraData;
            fields["get_access_token"] = desc.GetAccessToken;
        }
        fields["sdk_udid"] = device.Udid;
        fields["realname"] = input.Realname ?? desc.RealnameJson;

        foreach (var kv in freshSauth)
        {
            fields[kv.Key] = kv.Value;
        }

        if (!phase2)
            fields["username"] = uniSauthUserName;

        var sauthJson = ToBase64(JsonSerializer.Serialize(fields, CompactJsonOptions));
        fields["username"] = uniSauthUserName;
        var encodeValues = !phase2 || input.Channel == ChannelType.Honor;
        var pairs = fields.Select(kv =>
        {
            var value = Convert.ToString(kv.Value, System.Globalization.CultureInfo.InvariantCulture)
                ?? "";
            if (kv.Value == null && phase2)
                value = "None";
            return $"{kv.Key}={(encodeValues ? UrlQueryEscape(value) : value)}";
        });
        var extraFields = new Dictionary<string, string>
        {
            ["SAUTH_STR"] = ToBase64(string.Join("&", pairs)),
            ["SAUTH_JSON"] = sauthJson,
        };
        if (!phase2)
        {
            extraFields["anonymous"] = "";
            extraFields["get_access_token"] = "0";
            extraFields["extra_data"] = input.ExtraData;
            extraFields["timestamp"] = input.Timestamp;
            extraFields["realname"] = ChannelProtocolConstants.HonorRealname;
        }
        else
        {
            extraFields["realname"] = desc.RealnameJson;
        }

        var tokenBase64 = Convert.ToBase64String(Encoding.UTF8.GetBytes(input.PayloadToken));

        return new Dictionary<string, string>
        {
            ["user_id"] = input.Uid,
            ["token"] = tokenBase64,
            ["login_channel"] = desc.LoginChannel,
            ["udid"] = device.Udid,
            ["app_channel"] = desc.LoginChannel,
            ["sdk_version"] = desc.SdkVersion,
            ["jf_game_id"] = ChannelProtocolConstants.ShortGameId,
            ["pay_channel"] = desc.LoginChannel,
            ["extra_data"] = "",
            ["extra_unisdk_data"] = JsonSerializer.Serialize(extraFields, CompactJsonOptions),
            ["gv"] = ChannelProtocolConstants.MpayGv,
            ["gvn"] = ChannelProtocolConstants.MpayGvn,
            ["cv"] = ChannelProtocolConstants.MpayCv,
        };
    }

    private static string ToBase64(string value) => Convert.ToBase64String(Encoding.UTF8.GetBytes(value));

    private static string UrlQueryEscape(string value)
        => Uri.EscapeDataString(value).Replace("%20", "+", StringComparison.Ordinal);

    public static string FormatRejectionMessage(string detail)
    {
        if (string.IsNullOrWhiteSpace(detail))
        {
            return "渠道凭证未被网易服务器接受";
        }

        if (detail.Contains("未实名", StringComparison.Ordinal)
            || detail.Contains("code=500055", StringComparison.Ordinal))
        {
            return $"该渠道账号尚未完成实名认证，无法进入游戏，请先在对应渠道完成实名后再试（{detail}）";
        }

        return $"渠道凭证未被网易服务器接受（{detail}）";
    }

    public static string ExtractNonSecretErrorSummary(JsonElement root)
    {
        if (root.ValueKind != JsonValueKind.Object) return "";
        string[] safeKeys = ["code", "subcode", "status", "msg", "message", "errmsg", "reason", "error"];
        var parts = new List<string>();

        if (TryExtractDebugMessageSummary(root, out var debugSummary))
        {
            parts.Add(debugSummary);
        }

        foreach (var k in safeKeys)
        {
            if (!root.TryGetProperty(k, out var el)) continue;
            var v = ReadSafeScalar(el);
            if (!string.IsNullOrWhiteSpace(v))
            {
                parts.Add($"{k}={v}");
            }
        }
        return string.Join(", ", parts);
    }

    private static bool TryExtractDebugMessageSummary(JsonElement root, out string summary)
    {
        summary = "";
        if (!root.TryGetProperty("debug_message", out var dbgEl)
            || dbgEl.ValueKind != JsonValueKind.String)
        {
            return false;
        }

        var raw = dbgEl.GetString()?.Trim();
        if (string.IsNullOrWhiteSpace(raw)) return false;

        try
        {
            var decoded = Encoding.UTF8.GetString(Convert.FromBase64String(raw));
            using var doc = JsonDocument.Parse(decoded);
            if (doc.RootElement.ValueKind != JsonValueKind.Object) return false;

            var msg = FirstSafeScalar(doc.RootElement, "message", "msg", "errmsg", "reason");
            var code = FirstSafeScalar(doc.RootElement, "code", "errcode");

            if (!string.IsNullOrWhiteSpace(msg) && !string.IsNullOrWhiteSpace(code))
            {
                summary = $"{msg}, code={code}";
                return true;
            }

            if (!string.IsNullOrWhiteSpace(msg))
            {
                summary = msg;
                return true;
            }

            if (!string.IsNullOrWhiteSpace(code))
            {
                summary = $"channel_code={code}";
                return true;
            }
        }
        catch
        {
        }

        return false;
    }

    private static string? FirstSafeScalar(JsonElement obj, params string[] keys)
    {
        foreach (var k in keys)
        {
            if (!obj.TryGetProperty(k, out var el)) continue;
            var v = ReadSafeScalar(el);
            if (!string.IsNullOrWhiteSpace(v)) return v;
        }
        return null;
    }

    private static string? ReadSafeScalar(JsonElement el) => el.ValueKind switch
    {
        JsonValueKind.String => SafeErrorText(el.GetString()),
        JsonValueKind.Number => el.GetRawText(),
        JsonValueKind.True => "true",
        JsonValueKind.False => "false",
        _ => null,
    };

    private static string? SafeErrorText(string? text)
    {
        if (int.TryParse(text, out var code)) return code.ToString(System.Globalization.CultureInfo.InvariantCulture);
        if (text?.Contains("不支持未实名账户", StringComparison.Ordinal) == true) return "不支持未实名账户";
        if (text?.Contains("未实名", StringComparison.Ordinal) == true) return "未实名";
        return null;
    }
}
