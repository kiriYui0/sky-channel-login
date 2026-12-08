using System.Globalization;
using System.Net;
using System.Text;
using System.Text.Json;
using System.Xml;
using System.Xml.Linq;
using SkyChannelLogin.Models;
using static SkyChannelLogin.ChannelProviderProtocol;

namespace SkyChannelLogin.Providers;

internal sealed record HonorQrSession(string Content, string Code, string SiteId, string QrToken, string DeviceId, CookieContainer Cookies);

internal sealed class HonorChannelProvider(HttpClient? http = null, TimeProvider? clock = null)
{
    private const string AccountPackage = "com.hihonor.id";
    private const string AccountVersion = "9.0.2.351";
    private const string InterfaceVersion = "60101";
    private const string GameCenter = "https://gamecenter-api-drcn.hispace.hihonorcloud.com/game/union/sdk/v1/aggregate/";
    private const string AmsPackage = "com.hihonor.gameassistant.gameservice";
    private const int ApkVersion = 20014303;
    private const int CoreVersion = 80014303;
    private const int GameVersionCode = 0; // No app_version_code in the ma75 Honor configuration.
    private static readonly HttpClient SharedHttp = CreateClient();
    private static readonly Dictionary<string, string[]> AccountHosts = new()
    {
        ["1"] = ["hnid-drcn.cloud.hihonor.com", "hnid-drcn.platform.hihonorcloud.com", "login.platform.hihonorcloud.com"],
        ["5"] = ["hnid-dra.cloud.hihonor.com", "hnid-dra.platform.hihonorcloud.com", "hnoauth-login-dra.cloud.hihonor.com"],
        ["7"] = ["hnid-dre.cloud.hihonor.com", "hnid-dre.platform.hihonorcloud.com", "hnoauth-login-dre.cloud.hihonor.com"],
        ["8"] = ["hnid-drru.cloud.hihonor.com", "hnid-drru.platform.hihonorcloud.com", "hnoauth-login-drru.cloud.hihonor.com"],
    };
    private readonly HttpClient _http = http ?? SharedHttp;
    private readonly TimeProvider _clock = clock ?? TimeProvider.System;

    internal async Task<QrLoginSession> StartQrLoginAsync(CancellationToken ct)
    {
        var qr = await StartAsync(ct);
        return new QrLoginSession(ChannelType.Honor, HuaweiChannelProvider.RenderQrPng(qr.Content),
            _clock.GetUtcNow().AddMinutes(3), qr);
    }

    internal async Task<QrPollResult> PollQrLoginAsync(QrLoginSession session, CancellationToken ct)
    {
        if (_clock.GetUtcNow() >= session.ExpiresAt)
            return new QrPollResult(QrPollState.Expired, Message: Messages.Get("ChannelHonorQrExpired"));
        var account = await PollAsync((HonorQrSession)session.State, ct);
        return account == null ? new QrPollResult(QrPollState.Waiting) : new QrPollResult(QrPollState.Confirmed, account);
    }

    internal async Task<HonorQrSession> StartAsync(CancellationToken ct)
    {
        var deviceId = Guid.NewGuid().ToString();
        var cookies = new CookieContainer();
        using var response = await AccountPostAsync("1", 0, "/DimensionalCode/getqrInfo", deviceId, Form(new()
        {
            ["version"] = InterfaceVersion, ["appID"] = AccountPackage,
            ["loginChannel"] = "7000700", ["reqClientType"] = "701", ["confirmFlag"] = "1", ["lang"] = "zh_CN",
        }), ct, cookies: cookies);
        var json = await ReadJsonAsync(response, ct);
        var content = json.Text("content");
        if (!Uri.TryCreate(content, UriKind.Absolute, out var url) || json.Text("qrToken").Length == 0)
            throw new ChannelProtocolFailure("ChannelInvalidResponse");
        var query = System.Web.HttpUtility.ParseQueryString(url.Query);
        var code = query["qRCode"];
        var site = query["qrSiteID"] ?? "1";
        if (string.IsNullOrEmpty(code) || !AccountHosts.ContainsKey(site))
            throw new ChannelProtocolFailure("ChannelInvalidResponse");
        return new HonorQrSession(content, code, site, json.Text("qrToken"), deviceId, cookies);
    }

    internal async Task<ChannelAccount?> PollAsync(HonorQrSession qr, CancellationToken ct)
    {
        using var response = await AccountPostAsync(qr.SiteId, 0, "/DimensionalCode/async", qr.DeviceId,
            Form(new() { ["qrToken"] = qr.QrToken }), ct, cookies: qr.Cookies);
        var scan = await ReadJsonAsync(response, ct);
        var code = scan.Text("resultCode");
        if (code == "103000201") throw new ChannelProtocolFailure("ChannelHonorQrExpired");
        if (code is "103000200" or "103000202") return null;
        if (code is not ("0" or "")) throw new ChannelProtocolFailure("ChannelHonorRejected");
        if (scan.Text("userID").Length == 0 || scan.Text("code").Length == 0) return null;

        var site = First(scan.Text("siteID"), qr.SiteId);
        var request = new XElement("LoginByQrCodeReq",
            new XElement("version", InterfaceVersion),
            new XElement("accountType", First(scan.Text("accountType"), "0")),
            new XElement("userAccount", scan.Text("userAccount")),
            new XElement("userID", scan.Text("userID")),
            new XElement("qrCode", qr.Code),
            new XElement("qrSiteID", qr.SiteId),
            new XElement("code", scan.Text("code")),
            new XElement("appID", AccountPackage),
            new XElement("reqClientType", "7"),
            new XElement("loginChannel", "7000000"),
            new XElement("osVersion", "12"),
            new XElement("plmn", ""),
            new XElement("uuid", qr.DeviceId),
            new XElement("languageCode", "zh_CN"),
            new XElement("deviceSecure", "0"),
            new XElement("mainAcctLogin", "1"),
            new XElement("clientID", ""),
            new XElement("riskToken", scan.Text("riskToken")),
            new XElement("deviceInfo", new XElement("deviceID", qr.DeviceId), new XElement("deviceType", "6"),
                new XElement("terminalType", "Android")),
            new XElement("loginType", "1"));
        using var exchange = await AccountPostAsync(site, 1, "/AccountServer/IDM/loginByQrCode", qr.DeviceId,
            new StringContent("<?xml version=\"1.0\" encoding=\"utf-8\"?>" + request.ToString(SaveOptions.DisableFormatting),
                Encoding.UTF8, "text/html"), ct, cookies: qr.Cookies);
        exchange.EnsureSuccessStatusCode();
        using var reader = XmlReader.Create(await exchange.Content.ReadAsStreamAsync(ct),
            new XmlReaderSettings { DtdProcessing = DtdProcessing.Prohibit, MaxCharactersInDocument = 128 * 1024 });
        var result = XElement.Load(reader);
        string Read(string field) => result.Descendants().FirstOrDefault(node => node.Name.LocalName == field)?.Value ?? "";
        var serviceToken = Read("serviceToken");
        if ((string?)result.Attribute("resultCode") is not (null or "0") || serviceToken.Length == 0)
            throw new ChannelProtocolFailure("ChannelHonorRejected");
        var credential = new HonorCredential
        {
            ServiceToken = serviceToken,
            RefreshToken = Read("refreshToken"),
            AccountDeviceId = qr.DeviceId,
            DeviceId = DeviceProfileService.RandomHexLower(32),
            SiteId = site,
            UserId = First(Read("userID"), scan.Text("userID")),
        };
        var displayName = await SignInAsync(credential, ct);
        return Account(ChannelType.Honor, credential.OpenId, First(displayName, Read("nickName")), credential, credential.ExpiresAt);
    }

    internal async Task<SauthExchangeInput> RefreshAsync(ChannelAccount account, CancellationToken ct)
    {
        var credential = ChannelVaultService.DeserializeCredential<HonorCredential>(account);
        if (credential == null || credential.OpenId != account.UserId || credential.UnionToken.Length == 0)
            throw new ChannelProtocolFailure("ChannelSignInAgain", expired: true);
        try
        {
            var response = await GamePostAsync("configLogin", new
            {
                amsPackageName = AmsPackage, appVersionCode = GameVersionCode, realNameAuthMode = 0,
                scene = 0, trackingStr = "", tInfo = TerminalInfo(credential, credential.OpenId, credential.UnionToken),
            }, credential.DeviceId, ct);
            ApplyGameSession(credential, response, _clock.GetUtcNow());
        }
        catch (ChannelProtocolFailure ex) when (ex.Code is not (7008 or 7009) && credential.ServiceToken.Length > 0)
        {
            await SignInAsync(credential, ct);
        }
        account.CredentialJson = ChannelVaultService.SerializeCredential(credential);
        account.ExpiresAt = credential.ExpiresAt;
        return new SauthExchangeInput(ChannelType.Honor, credential.OpenId, credential.UnionToken, credential.UnionToken);
    }

    private async Task<string> SignInAsync(HonorCredential credential, CancellationToken ct)
    {
        try
        {
            await GamePostAsync("config", new
            {
                amsPackageName = AmsPackage, appVersionCode = GameVersionCode, tInfo = TerminalInfo(credential),
            }, credential.DeviceId, ct);
        }
        catch (Exception ex) when (!ct.IsCancellationRequested &&
            ex is HttpRequestException or JsonException or TaskCanceledException)
        {
            // The configuration request is optional in the account authorization flow.
        }
        using var silent = await AccountPostAsync(credential.SiteId, 2, "/oauth2/v3/silent_token", credential.AccountDeviceId,
            Form(new()
            {
                ["grant_type"] = "service_token", ["service_token"] = TransformServiceToken(credential.ServiceToken),
                ["scope"] = "openid", ["device_type"] = "6", ["package_name"] = ChannelProtocolConstants.HonorPackage,
                ["siteId"] = credential.SiteId, ["device_id"] = credential.AccountDeviceId, ["need_code"] = "true",
                ["app_version"] = "", ["client_id"] = ChannelProtocolConstants.HonorAppId,
            }), ct, credential.UserId);
        var authorization = await ReadJsonAsync(silent, ct);
        var code = authorization.Text("code");
        if (code.Length == 0)
        {
            var expired = authorization.Text("error") == "invalid_grant";
            throw new ChannelProtocolFailure(expired ? "ChannelSignInAgain" : "ChannelHonorRejected", expired);
        }
        credential.ServiceToken = First(authorization.Text("serviceToken"), credential.ServiceToken);
        credential.RefreshToken = First(authorization.Text("refreshToken"), authorization.Text("refresh_token"), credential.RefreshToken);
        var session = await GamePostAsync("login", new
        {
            amsPackageName = AmsPackage, appId = ChannelProtocolConstants.HonorAppId, oauthCode = code,
            realNameAuthMode = 0, scene = 0, trackingStr = "", tInfo = TerminalInfo(credential),
        }, credential.DeviceId, ct);
        return ApplyGameSession(credential, session, _clock.GetUtcNow());
    }

    internal static string TransformServiceToken(string token) =>
        HuaweiChannelProvider.BindServiceToken(token, ChannelProtocolConstants.HonorPackage);

    internal static string ApplyGameSession(HonorCredential credential, JsonElement response, DateTimeOffset now)
    {
        ValidateGameCode(response);
        var wrapper = response.Field("loginData");
        if (wrapper.ValueKind is JsonValueKind.Undefined or JsonValueKind.Null) wrapper = response.Field("data");
        ValidateGameCode(wrapper);
        var game = wrapper.Field("data");
        if (game.ValueKind is JsonValueKind.Undefined or JsonValueKind.Null) game = wrapper;
        var token = game.Field("unionToken");
        var uid = token.Text("openId");
        var session = token.Text("token");
        if (uid.Length == 0 || session.Length == 0) throw new ChannelProtocolFailure("ChannelInvalidResponse");
        if (credential.OpenId.Length > 0 && credential.OpenId != uid)
            throw new ChannelProtocolFailure("ChannelAccountMismatch", code: 7009);
        credential.OpenId = uid;
        credential.UnionToken = session;
        credential.RefreshToken = First(token.Text("refreshToken"), credential.RefreshToken);
        var seconds = token.Number("expireTimeout");
        credential.ExpiresAt = seconds > 0 ? now.AddSeconds(seconds) : null;
        return game.Text("displayName");
    }

    private static void ValidateGameCode(JsonElement data)
    {
        if (data.Text("errorCode") is not ("" or "0"))
            throw new ChannelProtocolFailure("ChannelHonorRejected", code: data.Number("errorCode"));
    }

    private static object TerminalInfo(HonorCredential credential, string openId = "", string accessToken = "") => new
    {
        openId, accessToken, randomId = credential.DeviceId, chId = "HONOR_01",
        pName = ChannelProtocolConstants.HonorPackage, apkVer = ApkVersion, apkVerName = "2.0.14.301",
        hman = "HONOR", htype = "ALN-AL00", osVer = "12", language = "zh_CN",
    };

    private async Task<JsonElement> GamePostAsync(string route, object body, string deviceId, CancellationToken ct)
    {
        using var request = new HttpRequestMessage(HttpMethod.Post, GameCenter + route) { Content = JsonContent(body) };
        request.Headers.TryAddWithoutValidation("apkVer", ApkVersion.ToString(CultureInfo.InvariantCulture));
        request.Headers.TryAddWithoutValidation("core-version", CoreVersion.ToString(CultureInfo.InvariantCulture));
        request.Headers.TryAddWithoutValidation("sdk-version", CoreVersion.ToString(CultureInfo.InvariantCulture));
        request.Headers.TryAddWithoutValidation("Area-Id", "1");
        request.Headers.TryAddWithoutValidation("x-uuid", deviceId);
        using var response = await _http.SendAsync(request, ct);
        return await ReadJsonAsync(response, ct);
    }

    private async Task<HttpResponseMessage> AccountPostAsync(string site, int host, string route, string deviceId,
        HttpContent body, CancellationToken ct, string? userId = null, CookieContainer? cookies = null)
    {
        using var content = body;
        if (!AccountHosts.TryGetValue(site, out var hosts)) throw new ChannelProtocolFailure("ChannelInvalidResponse");
        var time = _clock.GetUtcNow().ToUnixTimeMilliseconds().ToString(CultureInfo.InvariantCulture);
        var query = $"Version={InterfaceVersion}&cVersion=HiHonorID_{AccountVersion}&blackScreen=0&appBrand=HONOR" +
            "&ctrID=" + time + DeviceProfileService.RandomDigits(19);
        if (userId != null) query += "&client_id=" + ChannelProtocolConstants.HonorAppId;
        var uri = new Uri($"https://{hosts[host]}{route}?{query}");
        using var request = new HttpRequestMessage(HttpMethod.Post, uri) { Content = content };
        request.Headers.TryAddWithoutValidation("x-apk-version", AccountVersion);
        request.Headers.TryAddWithoutValidation("UUID", deviceId);
        request.Headers.TryAddWithoutValidation("PKG", userId == null ? AccountPackage : ChannelProtocolConstants.HonorPackage);
        if (userId == null)
            request.Headers.TryAddWithoutValidation("Authorization", time);
        else
        {
            request.Headers.TryAddWithoutValidation("APPID", ChannelProtocolConstants.HonorAppId);
            request.Headers.TryAddWithoutValidation("UID", userId);
        }
        if (cookies != null && cookies.GetCookieHeader(uri) is { Length: > 0 } cookieHeader)
            request.Headers.TryAddWithoutValidation("Cookie", cookieHeader);
        var response = await _http.SendAsync(request, ct);
        if (cookies != null && response.Headers.TryGetValues("Set-Cookie", out var updated))
        {
            foreach (var cookie in updated)
            {
                try { cookies.SetCookies(uri, cookie); }
                catch (CookieException) { /* Ignore a malformed optional cookie. */ }
            }
        }
        return response;
    }

    private static FormUrlEncodedContent Form(Dictionary<string, string> fields) => new(fields);
}
