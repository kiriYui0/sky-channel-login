using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using QRCoder;
using SkyChannelLogin.Models;

namespace SkyChannelLogin.Providers;

public sealed record QrLoginSession(
    ChannelType Channel,
    byte[] QrPngBytes,
    DateTimeOffset ExpiresAt,
    object State);

public enum QrPollState
{
    Waiting,
    Scanned,
    Confirmed,
    Canceled,
    Expired,
}

public sealed record QrPollResult(
    QrPollState State,
    ChannelAccount? Account = null,
    string? Message = null);

public sealed record HuaweiGameSession(
    string PlayerId,
    string GameAuthSign,
    string Timestamp,
    string PlayerLevel,
    string OpenId);

/// <summary>
/// 华为 HMS 渠道纯 HTTP 扫码登录与静默换票客户端。
/// </summary>
public sealed partial class HuaweiChannelProvider
{
    private const string QrHost = "https://id1.cloud.huawei.com";
    private const string AsHost = "https://setting1.hicloud.com";
    private const string HuaweiUa = "com.huawei.hwid/5.3.0.312 (Linux; Android 12; SM-G9910) RestClient/5.3.0.312";

    private sealed class HuaweiQrState
    {
        public required HttpClient SessionHttp { get; init; }
        public required string QrCode { get; set; }
        public required string QrToken { get; init; }
        public required DateTimeOffset ExpiresAt { get; init; }
    }

    private readonly DeviceProfileService _deviceProfiles;
    private readonly HttpClient _tokenHttp;

    public HuaweiChannelProvider(DeviceProfileService deviceProfiles, HttpClient? tokenHttp = null)
    {
        _deviceProfiles = deviceProfiles;
        _tokenHttp = tokenHttp ?? new HttpClient { Timeout = TimeSpan.FromSeconds(20) };
    }

    public static string BindServiceToken(string serviceToken, string packageName)
    {
        var head = serviceToken.Length > 20 ? serviceToken[..20] : serviceToken;
        var digest = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes($"{serviceToken}:{packageName}"))).ToLowerInvariant();
        return head + digest;
    }

    public static byte[] RenderQrPng(string content)
    {
        using var gen = new QRCodeGenerator();
        using var data = gen.CreateQrCode(content, QRCodeGenerator.ECCLevel.M);
        var png = new PngByteQRCode(data);
        return png.GetGraphic(8);
    }

    public async Task<QrLoginSession> StartQrLoginAsync(CancellationToken ct = default)
    {
        var handler = new HttpClientHandler
        {
            UseCookies = true,
            CookieContainer = new CookieContainer(),
        };
        var sessionHttp = new HttpClient(handler) { Timeout = TimeSpan.FromSeconds(30) };

        const string body = "version=53000&appID=com.huawei.hwid&loginChannel=7000700&reqClientType=701&confirmFlag=1&lang=zh_CN";
        var respText = await SendHuaweiPostAsync(
            sessionHttp,
            $"{QrHost}/DimensionalCode/getqrInfo?Version=53000&cVersion=HwID_5.3.0.312&blackScreen=0&appBrand=HUAWEI",
            body,
            "application/x-www-form-urlencoded; charset=UTF-8",
            ct);

        using var doc = JsonDocument.Parse(respText);
        var root = doc.RootElement;
        var content = GetStringCaseInsensitive(root, "content");
        var qrCode = GetStringCaseInsensitive(root, "qrCode");
        var qrToken = GetStringCaseInsensitive(root, "qrToken");

        if (string.IsNullOrWhiteSpace(content) || string.IsNullOrWhiteSpace(qrToken))
        {
            throw new InvalidOperationException("获取华为登录二维码失败");
        }

        var now = DateTimeOffset.UtcNow;
        var expiresAt = now.AddSeconds(180);
        if (TryGetLongCaseInsensitive(root, "expiredTime", out var expRaw) && expRaw > 0)
        {
            var parsed = expRaw > 1_000_000_000_000L
                ? DateTimeOffset.FromUnixTimeMilliseconds(expRaw)
                : DateTimeOffset.FromUnixTimeSeconds(expRaw);
            parsed = parsed.AddSeconds(-5);
            if (parsed > now && parsed < expiresAt)
            {
                expiresAt = parsed;
            }
        }

        var state = new HuaweiQrState
        {
            SessionHttp = sessionHttp,
            QrCode = qrCode,
            QrToken = qrToken,
            ExpiresAt = expiresAt,
        };

        return new QrLoginSession(ChannelType.Huawei, RenderQrPng(content), expiresAt, state);
    }

    public async Task<QrPollResult> PollQrLoginAsync(QrLoginSession session, CancellationToken ct = default)
    {
        var st = (HuaweiQrState)session.State;
        if (DateTimeOffset.UtcNow >= st.ExpiresAt)
        {
            return new QrPollResult(QrPollState.Expired, Message: "二维码已过期，请刷新");
        }

        var respText = await SendHuaweiPostAsync(
            st.SessionHttp,
            $"{QrHost}/DimensionalCode/async?Version=53000&cVersion=HwID_5.3.0.312&blackScreen=0&appBrand=HUAWEI",
            $"qrToken={Uri.EscapeDataString(st.QrToken)}",
            "application/x-www-form-urlencoded; charset=UTF-8",
            ct);

        using var doc = JsonDocument.Parse(respText);
        var root = doc.RootElement;

        var userId = GetStringCaseInsensitive(root, "userID", "user_id");
        if (string.IsNullOrWhiteSpace(userId))
        {
            return new QrPollResult(QrPollState.Waiting, Message: "请使用华为手机扫码并确认登录");
        }

        var userAccount = GetStringCaseInsensitive(root, "userAccount", "user_account", "account");
        var code = GetStringCaseInsensitive(root, "code");
        var siteId = GetStringCaseInsensitive(root, "siteID", "site_id");
        if (string.IsNullOrWhiteSpace(siteId)) siteId = "1";
        var accountType = GetStringCaseInsensitive(root, "accountType", "account_type");
        if (string.IsNullOrWhiteSpace(accountType)) accountType = "0";
        var updatedQrCode = GetStringCaseInsensitive(root, "qrCode", "qr_code");
        if (!string.IsNullOrWhiteSpace(updatedQrCode))
        {
            st.QrCode = updatedQrCode;
        }

        var dev = await _deviceProfiles.GetOrCreateHuaweiDeviceAsync(ct);
        var (serviceToken, nickName) = await ExchangeServiceTokenWithFallbackAsync(
            st.SessionHttp,
            dev,
            userId,
            userAccount,
            code,
            st.QrCode,
            siteId,
            accountType,
            ct);

        // 立刻验证一次游戏会话确保 ST 可用
        var cred = new HuaweiCredential
        {
            ServiceToken = serviceToken,
            UserId = userId,
            UserAccount = userAccount,
            NickName = nickName,
        };

        var gameSession = await RefreshGameSessionAsync(cred, ct);
        var displayName = !string.IsNullOrWhiteSpace(nickName)
            ? nickName
            : (!string.IsNullOrWhiteSpace(userAccount) ? userAccount : $"华为用户 {userId[^Math.Min(4, userId.Length)..]}");

        var account = new ChannelAccount
        {
            Channel = ChannelType.Huawei,
            DisplayName = displayName,
            UserId = string.IsNullOrWhiteSpace(gameSession.PlayerId) ? userId : gameSession.PlayerId,
            CredentialJson = ChannelVaultService.SerializeCredential(cred),
            Status = ChannelAccountStatus.Valid,
            StatusNote = "华为长期凭证有效",
            LastVerifiedAt = DateTimeOffset.UtcNow,
        };

        return new QrPollResult(QrPollState.Confirmed, account, "华为扫码登录成功");
    }

    public static void DisposeSession(QrLoginSession? session)
    {
        if (session?.State is HuaweiQrState st)
        {
            st.SessionHttp.Dispose();
        }
    }

    /// <summary>
    /// 每次启动前执行 ST -> access_token -> getGameAuthSign（ts 仅 10 分钟有效，带 3 次重试）。
    /// </summary>
    public async Task<HuaweiGameSession> RefreshGameSessionAsync(HuaweiCredential cred, CancellationToken ct = default)
    {
        if (string.IsNullOrWhiteSpace(cred.ServiceToken))
        {
            throw new InvalidOperationException("华为凭证缺少 serviceToken，请重新扫码登录");
        }

        var dev = await _deviceProfiles.GetOrCreateHuaweiDeviceAsync(ct);
        Exception? lastErr = null;

        for (var attempt = 0; attempt < 3; attempt++)
        {
            try
            {
                var accessToken = await GetAccessTokenAsync(cred.ServiceToken, dev, ct);
                return await GetGameAuthSignAsync(accessToken, dev, ct);
            }
            catch (Exception ex) when (attempt < 2)
            {
                lastErr = ex;
                await Task.Delay(800, ct);
            }
        }

        throw lastErr ?? new InvalidOperationException("刷新华为游戏会话失败");
    }

    private async Task<(string ServiceToken, string NickName)> ExchangeServiceTokenWithFallbackAsync(
        HttpClient sessionHttp,
        HuaweiDeviceProfile dev,
        string userId,
        string userAccount,
        string code,
        string qrCode,
        string siteId,
        string accountType,
        CancellationToken ct)
    {
        string[] candidates = [userAccount, "", userId];
        string lastRaw = "";

        foreach (var candidateAccount in candidates)
        {
            var xml =
                "<?xml version=\"1.0\" encoding=\"UTF-8\"?>" +
                $"<LoginByQrCodeReq><version>53000</version><accountType>{XmlEscape(accountType)}</accountType>" +
                $"<userAccount>{XmlEscape(candidateAccount)}</userAccount><userID>{XmlEscape(userId)}</userID>" +
                $"<qrCode>{XmlEscape(qrCode)}</qrCode><qrSiteID>{XmlEscape(siteId)}</qrSiteID>" +
                $"<code>{XmlEscape(code)}</code><appID>com.huawei.hwid</appID><reqClientType>7</reqClientType>" +
                "<loginChannel>7000000</loginChannel><osVersion>12</osVersion><plmn></plmn>" +
                $"<uuid>{XmlEscape(dev.DeviceUuid)}</uuid><languageCode>zh_CN</languageCode>" +
                "<deviceSecure>0</deviceSecure><mainAcctLogin>1</mainAcctLogin><clientID></clientID><riskToken></riskToken>" +
                $"<deviceInfo><deviceID>{XmlEscape(dev.DeviceUuid)}</deviceID><deviceType>6</deviceType><terminalType>Android</terminalType></deviceInfo>" +
                "<loginType>1</loginType></LoginByQrCodeReq>";

            lastRaw = await SendHuaweiPostAsync(
                sessionHttp,
                $"{AsHost}/AccountServer/IDM/loginByQrCode?Version=53000&cVersion=HwID_5.3.0.312&blackScreen=0&appBrand=HUAWEI",
                xml,
                "text/html; charset=UTF-8",
                ct);

            var st = ExtractXmlTag(lastRaw, "serviceToken");
            if (!string.IsNullOrWhiteSpace(st))
            {
                var nick = ExtractXmlTag(lastRaw, "nickName");
                return (st, nick);
            }

            if (!lastRaw.Contains("70002014", StringComparison.Ordinal))
            {
                break;
            }
        }

        throw new InvalidOperationException("华为扫码换取 serviceToken 失败，请重试");
    }

    private async Task<string> GetAccessTokenAsync(string serviceToken, HuaweiDeviceProfile dev, CancellationToken ct)
    {
        var boundSt = BindServiceToken(serviceToken, ChannelProtocolConstants.HuaweiPackage);
        var url = $"https://oauth-login.platform.hicloud.com/oauth2/v3/silent_token?client_id={ChannelProtocolConstants.HuaweiAppId}&sdkVersion=61400300&ctrID={NewTraceId()}";

        var form = new Dictionary<string, string>
        {
            ["grant_type"] = "service_token",
            ["service_token"] = boundSt,
            ["scope"] = "openid",
            ["device_type"] = "6",
            ["package_name"] = ChannelProtocolConstants.HuaweiPackage,
            ["siteId"] = "1",
            ["device_id"] = dev.Udid16,
            ["need_code"] = "true",
            ["client_id"] = ChannelProtocolConstants.HuaweiAppId,
        };

        using var req = new HttpRequestMessage(HttpMethod.Post, url);
        req.Content = new FormUrlEncodedContent(form);
        req.Headers.TryAddWithoutValidation("Connection", "Keep-Alive");
        req.Headers.TryAddWithoutValidation("Authorization", DateTimeOffset.UtcNow.ToUnixTimeMilliseconds().ToString());
        req.Headers.TryAddWithoutValidation("User-Agent", HuaweiUa);

        using var resp = await _tokenHttp.SendAsync(req, ct);
        var body = await resp.Content.ReadAsStringAsync(ct);
        if (!resp.IsSuccessStatusCode)
        {
            throw new InvalidOperationException($"华为 silent_token 换取失败 (HTTP {(int)resp.StatusCode})");
        }

        using var doc = JsonDocument.Parse(body);
        var accessToken = GetStringCaseInsensitive(doc.RootElement, "access_token");
        if (string.IsNullOrWhiteSpace(accessToken))
        {
            throw new InvalidOperationException("华为登录凭证已失效，请重新扫码");
        }

        return accessToken;
    }

    private async Task<HuaweiGameSession> GetGameAuthSignAsync(string accessToken, HuaweiDeviceProfile dev, CancellationToken ct)
    {
        const string url = "https://jgw-drcn.jos.dbankcloud.cn/gameservice/api/gbClientApi";
        var form = new Dictionary<string, string>
        {
            ["gamePopTime"] = "0",
            ["idType"] = "2",
            ["hmsSdkVersionCode"] = "60100302",
            ["hmsSdkVersionName"] = "6.1.0.302",
            ["hmsApkVersionName"] = "6.14.0.302",
            ["hmsApkVersionCode"] = "61400302",
            ["kitver"] = "61400300",
            ["thirdAppVersion"] = "1.5.99",
            ["clientPackage"] = "com.huawei.gamebox",
            ["locale"] = "zh_CN",
            ["timeZone"] = "Asia/Shanghai",
            ["serviceType"] = "47",
            ["odm"] = "0",
            ["countryCode"] = "CN",
            ["deviceIdType"] = "4",
            ["deviceId"] = dev.DeviceId,
            ["brand"] = dev.Brand,
            ["romVersion"] = dev.RomVersion,
            ["androidVersion"] = dev.AndroidVersion,
            ["manufacturer"] = dev.Manufacturer,
            ["phoneType"] = dev.PhoneType,
            ["method"] = "client.hms.gs.getGameAuthSign",
            ["extraBody"] = $"json={{\"appId\":\"{ChannelProtocolConstants.HuaweiAppId}\"}}",
            ["accessToken"] = accessToken,
        };

        using var req = new HttpRequestMessage(HttpMethod.Post, url);
        req.Content = new FormUrlEncodedContent(form);
        req.Headers.TryAddWithoutValidation(
            "User-Agent",
            $"com.huawei.hms.game/6.14.0.300 (Linux; Android 12; {dev.PhoneType}) RestClient/7.0.6.300");

        using var resp = await _tokenHttp.SendAsync(req, ct);
        var body = await resp.Content.ReadAsStringAsync(ct);
        if (!resp.IsSuccessStatusCode)
        {
            throw new InvalidOperationException($"华为 getGameAuthSign 失败 (HTTP {(int)resp.StatusCode})");
        }

        using var doc = JsonDocument.Parse(body);
        var root = doc.RootElement;
        var playerId = GetStringCaseInsensitive(root, "playerId");
        var gameAuthSign = GetStringCaseInsensitive(root, "gameAuthSign");
        var ts = GetStringCaseInsensitive(root, "ts");
        var playerLevel = GetStringCaseInsensitive(root, "playerLevel");
        var openId = GetStringCaseInsensitive(root, "openId");

        if (string.IsNullOrWhiteSpace(playerId) || string.IsNullOrWhiteSpace(gameAuthSign))
        {
            throw new InvalidOperationException("华为游戏签名获取失败，请检查账号或重新扫码");
        }

        return new HuaweiGameSession(playerId, gameAuthSign, ts, playerLevel, openId);
    }

    private static async Task<string> SendHuaweiPostAsync(
        HttpClient client,
        string baseUrl,
        string body,
        string contentType,
        CancellationToken ct)
    {
        var sep = baseUrl.Contains('?') ? '&' : '?';
        var fullUrl = $"{baseUrl}{sep}ctrID={NewTraceId()}";

        using var req = new HttpRequestMessage(HttpMethod.Post, fullUrl);
        var content = new ByteArrayContent(Encoding.UTF8.GetBytes(body));
        content.Headers.TryAddWithoutValidation("Content-Type", contentType);
        req.Content = content;
        req.Headers.TryAddWithoutValidation("Connection", "Keep-Alive");
        req.Headers.TryAddWithoutValidation("Authorization", DateTimeOffset.UtcNow.ToUnixTimeMilliseconds().ToString());
        req.Headers.TryAddWithoutValidation("User-Agent", HuaweiUa);

        using var resp = await client.SendAsync(req, ct);
        return await resp.Content.ReadAsStringAsync(ct);
    }

    private static string NewTraceId()
        => DateTimeOffset.UtcNow.ToUnixTimeMilliseconds().ToString() + DeviceProfileService.RandomDigits(19);

    private static string ExtractXmlTag(string xml, string tagName)
    {
        var startTag = $"<{tagName}>";
        var endTag = $"</{tagName}>";
        var start = xml.IndexOf(startTag, StringComparison.Ordinal);
        if (start < 0) return "";
        start += startTag.Length;
        var end = xml.IndexOf(endTag, start, StringComparison.Ordinal);
        if (end < 0) return "";
        return xml[start..end].Trim();
    }

    private static string XmlEscape(string value)
        => value
            .Replace("&", "&amp;", StringComparison.Ordinal)
            .Replace("<", "&lt;", StringComparison.Ordinal)
            .Replace(">", "&gt;", StringComparison.Ordinal)
            .Replace("\"", "&quot;", StringComparison.Ordinal)
            .Replace("'", "&apos;", StringComparison.Ordinal);

    private static string GetStringCaseInsensitive(JsonElement el, params string[] names)
    {
        if (el.ValueKind != JsonValueKind.Object) return "";
        foreach (var prop in el.EnumerateObject())
        {
            foreach (var target in names)
            {
                if (prop.Name.Equals(target, StringComparison.OrdinalIgnoreCase))
                {
                    return prop.Value.ValueKind switch
                    {
                        JsonValueKind.String => prop.Value.GetString() ?? "",
                        JsonValueKind.Number => prop.Value.TryGetInt64(out var l) ? l.ToString() : prop.Value.GetRawText(),
                        JsonValueKind.True => "true",
                        JsonValueKind.False => "false",
                        _ => "",
                    };
                }
            }
        }

        return "";
    }

    private static bool TryGetLongCaseInsensitive(JsonElement el, string name, out long value)
    {
        value = 0;
        var str = GetStringCaseInsensitive(el, name);
        return long.TryParse(str, out value);
    }
}
