using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Encodings.Web;
using System.Text.Json;
using System.Text.RegularExpressions;
using SkyChannelLogin.Models;

namespace SkyChannelLogin.Providers;

/// <summary>
/// 应用宝（微信扫码 + 30天滚动续期 / QQ扫码 + 保活）纯 HTTP 客户端。
/// </summary>
public sealed partial class MyAppChannelProvider
{
    private const string WxAppId = "wx365db603f56bf4da";
    private const string OfferId = "1109425751";
    private const string YsdkVersion = "2.2.2";
    private const string SigMagic = "5C2F##3[6$^(68#%#D3E96;]35q#FB46";
    private const string WxScope = "snsapi_userinfo,snsapi_friend,snsapi_message";
    private const string WxUa = "Mozilla/5.0 (Windows NT 10.0; Win64; x64)";

    private const string PtAppId = "716027609";
    private const string PtDaid = "381";
    private const string QqU1 = "http://connect.qq.com";
    private const string QqCodeLoginKey = "yyb@cloud_game:CQ8FA#";
    private const string QqUa = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/142.0.0.0 Safari/537.36 Edg/142.0.0.0";

    private static readonly JsonSerializerOptions CompactJson = new()
    {
        Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping,
        WriteIndented = false,
    };

    private sealed class WeChatQrState
    {
        public required string Uuid { get; init; }
        public required DateTimeOffset ExpiresAt { get; init; }
    }

    private sealed class QqQrState
    {
        public required HttpClient JarHttp { get; init; }
        public required string XLoginUrl { get; init; }
        public required string QrSig { get; init; }
        public required DateTimeOffset ExpiresAt { get; init; }
    }

    private readonly HttpClient _http;

    public MyAppChannelProvider(HttpClient? httpClient = null)
    {
        _http = httpClient ?? new HttpClient { Timeout = TimeSpan.FromSeconds(35) };
    }

    public static string ComputeYsdkSig(string tsMs)
        => Convert.ToHexString(MD5.HashData(Encoding.UTF8.GetBytes(tsMs + SigMagic))).ToLowerInvariant();

    public static int ComputeHash33(string qrsig)
    {
        var e = 0;
        foreach (var ch in qrsig)
        {
            e += (e << 5) + ch;
        }
        return e & 0x7FFFFFFF;
    }

    public static string ComputeQqCodeLoginDigest(string tsSec, string body)
    {
        var signStr = $"POST\n/cmd/QQCodeLogin\njson\nysdk\n{tsSec}\n{body}";
        var mac = HMACSHA256.HashData(Encoding.UTF8.GetBytes(QqCodeLoginKey), Encoding.UTF8.GetBytes(signStr));
        return Convert.ToBase64String(mac);
    }

    public static string BuildExtraDataJson(MyAppCredential cred)
    {
        var isQq = string.Equals(cred.Platform, "qq", StringComparison.OrdinalIgnoreCase);
        var payload = new Dictionary<string, object>
        {
            ["login_type"] = isQq ? 2 : 8,
            ["session_id"] = isQq ? "openid" : "hy_gameid",
            ["session_type"] = isQq ? "kp_actoken" : "wc_actoken",
            ["openid"] = cred.OpenId,
            ["openkey"] = cred.AccessToken,
            ["pf"] = cred.Pf,
            ["pfkey"] = cred.PfKey,
            ["zoneid"] = "1",
        };
        return JsonSerializer.Serialize(payload, CompactJson);
    }

    // ==================== 微信扫码 ====================

    public async Task<QrLoginSession> StartWeChatQrLoginAsync(CancellationToken ct = default)
    {
        var ts = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds().ToString();
        var sig = ComputeYsdkSig(ts);
        var initUrl =
            $"https://ysdk.qq.com/auth/wx_scan_code_login?noncestr=skylogin-unisdk-bridge{ts}" +
            $"&scope={Uri.EscapeDataString(WxScope)}&wx_appid={WxAppId}&loginplatform=2&sig={sig}&appid={WxAppId}&timestamp={ts}";

        var initJson = await GetWithUaAsync(_http, initUrl, WxUa, ct);
        string appid, noncestr, signature, timestamp, scope;
        using (var doc = JsonDocument.Parse(initJson))
        {
            var root = doc.RootElement;
            if (!root.TryGetProperty("ret", out var retEl) || retEl.GetInt32() != 0)
            {
                throw new InvalidOperationException("应用宝微信扫码初始化失败");
            }

            appid = root.GetProperty("appid").GetString() ?? WxAppId;
            noncestr = root.GetProperty("noncestr").GetString() ?? "";
            signature = root.GetProperty("signature").GetString() ?? "";
            timestamp = root.GetProperty("timestamp").ValueKind == JsonValueKind.Number
                ? root.GetProperty("timestamp").GetRawText()
                : (root.GetProperty("timestamp").GetString() ?? "");
            scope = root.GetProperty("scope").GetString() ?? WxScope;
        }

        var qrUrl =
            $"https://open.weixin.qq.com/connect/sdk/qrconnect?appid={Uri.EscapeDataString(appid)}" +
            $"&noncestr={Uri.EscapeDataString(noncestr)}&timestamp={Uri.EscapeDataString(timestamp)}" +
            $"&scope={Uri.EscapeDataString(scope)}&signature={Uri.EscapeDataString(signature)}";

        var qrJson = await GetWithUaAsync(_http, qrUrl, WxUa, ct);
        using var qrDoc = JsonDocument.Parse(qrJson);
        var uuid = qrDoc.RootElement.TryGetProperty("uuid", out var uEl) ? uEl.GetString() ?? "" : "";
        var qrBase64 = qrDoc.RootElement.TryGetProperty("qrcode", out var qEl)
            && qEl.TryGetProperty("qrcodebase64", out var b64El)
            ? b64El.GetString() ?? ""
            : "";

        if (string.IsNullOrWhiteSpace(uuid) || string.IsNullOrWhiteSpace(qrBase64))
        {
            throw new InvalidOperationException("获取微信登录二维码失败");
        }

        var pngBytes = Convert.FromBase64String(qrBase64);
        var expiresAt = DateTimeOffset.UtcNow.AddMinutes(3);
        return new QrLoginSession(ChannelType.MyAppWeChat, pngBytes, expiresAt, new WeChatQrState
        {
            Uuid = uuid,
            ExpiresAt = expiresAt,
        });
    }

    public async Task<QrPollResult> PollWeChatQrLoginAsync(QrLoginSession session, CancellationToken ct = default)
    {
        var st = (WeChatQrState)session.State;
        if (DateTimeOffset.UtcNow >= st.ExpiresAt)
        {
            return new QrPollResult(QrPollState.Expired, Message: "微信二维码已过期，请刷新");
        }

        var pollUrl = $"https://long.open.weixin.qq.com/connect/l/qrconnect?f=json&uuid={Uri.EscapeDataString(st.Uuid)}";
        var pollJson = await GetWithUaAsync(_http, pollUrl, WxUa, ct);
        using var doc = JsonDocument.Parse(pollJson);
        var root = doc.RootElement;

        var wxCode = root.TryGetProperty("wx_code", out var codeEl) ? codeEl.GetString() ?? "" : "";
        var errCode = root.TryGetProperty("wx_errcode", out var errEl) && errEl.ValueKind == JsonValueKind.Number
            ? errEl.GetInt32()
            : 408;

        // 必须先判 wx_code 非空（确认登录时 wx_errcode 同样为 405）
        if (!string.IsNullOrWhiteSpace(wxCode))
        {
            var account = await VerifyWeChatCodeAsync(wxCode, ct);
            return new QrPollResult(QrPollState.Confirmed, account, "微信扫码登录成功");
        }

        return errCode switch
        {
            405 => new QrPollResult(QrPollState.Scanned, Message: "已扫码，请在微信上点击确认"),
            403 => new QrPollResult(QrPollState.Canceled, Message: "已在微信端取消登录"),
            402 => new QrPollResult(QrPollState.Expired, Message: "微信二维码已过期，请刷新"),
            _ => new QrPollResult(QrPollState.Waiting, Message: "请使用微信扫码登录"),
        };
    }

    private async Task<ChannelAccount> VerifyWeChatCodeAsync(string wxCode, CancellationToken ct)
    {
        var ts = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds().ToString();
        var sig = ComputeYsdkSig(ts);
        var verifyUrl =
            $"https://ysdk.qq.com/auth/wx_verify_code?channel=00000000&code={Uri.EscapeDataString(wxCode)}" +
            $"&offerid={OfferId}&platform=desktop_m_wechat&client_hope_switch=1&wx_appid={WxAppId}" +
            $"&version={YsdkVersion}&sig={sig}&anti_hope_switch=1&appid={WxAppId}&timestamp={ts}";

        var json = await GetWithUaAsync(_http, verifyUrl, WxUa, ct);
        using var doc = JsonDocument.Parse(json);
        var root = doc.RootElement;
        if (!root.TryGetProperty("ret", out var retEl) || retEl.GetInt32() != 0)
        {
            throw new InvalidOperationException("应用宝微信凭证核验失败");
        }

        var now = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        var openid = GetStr(root, "openid");
        var atk = GetStr(root, "atk");
        var rtk = GetStr(root, "rtk");
        var pf = GetStr(root, "pf");
        var pfKey = GetStr(root, "pfKey", "pfkey");
        var payToken = GetStr(root, "pay_token");
        var regChannel = GetStr(root, "regChannel", "reg_channel");
        var atkExpire = GetLong(root, "atk_expire", now + 7200);

        var nickname = await TryGetWeChatNicknameAsync(atk, openid, ct);
        var cred = new MyAppCredential
        {
            Platform = "wechat",
            OpenId = openid,
            AccessToken = atk,
            RefreshToken = rtk,
            Pf = pf,
            PfKey = pfKey,
            PayToken = payToken,
            RegChannel = regChannel,
            AccessTokenExpireUnix = atkExpire,
            IssuedAtUnix = now,
            NickName = nickname,
        };

        return new ChannelAccount
        {
            Channel = ChannelType.MyAppWeChat,
            DisplayName = string.IsNullOrWhiteSpace(nickname) ? $"微信 {openid[^Math.Min(4, openid.Length)..]}" : nickname,
            UserId = openid,
            CredentialJson = ChannelVaultService.SerializeCredential(cred),
            Status = ChannelAccountStatus.Valid,
            StatusNote = "微信支持 30 天滚动静默续期",
            LastVerifiedAt = DateTimeOffset.UtcNow,
            ExpiresAt = DateTimeOffset.FromUnixTimeSeconds(atkExpire),
        };
    }

    private async Task<string> TryGetWeChatNicknameAsync(string atk, string openid, CancellationToken ct)
    {
        try
        {
            var url = $"https://api.weixin.qq.com/sns/userinfo?access_token={Uri.EscapeDataString(atk)}&openid={Uri.EscapeDataString(openid)}";
            var json = await _http.GetStringAsync(url, ct);
            using var doc = JsonDocument.Parse(json);
            if (!doc.RootElement.TryGetProperty("errcode", out var errEl) || errEl.GetInt32() == 0)
            {
                return GetStr(doc.RootElement, "nickname");
            }
        }
        catch
        {
        }

        return "";
    }

    // ==================== QQ 扫码 ====================

    public async Task<QrLoginSession> StartQqQrLoginAsync(CancellationToken ct = default)
    {
        // Step 1: m_authorize (禁止自动重定向)
        using var noRedirectHandler = new HttpClientHandler { AllowAutoRedirect = false };
        using var authHttp = new HttpClient(noRedirectHandler) { Timeout = TimeSpan.FromSeconds(20) };
        const string authUrl =
            "https://openmobile.qq.com/oauth2.0/m_authorize?client_id=1109425751&scope=all&redirect_uri=auth%3A%2F%2Ftauth.qq.com%2F&style=qr&response_type=code";

        using var authReq = new HttpRequestMessage(HttpMethod.Get, authUrl);
        authReq.Headers.TryAddWithoutValidation("User-Agent", QqUa);
        authReq.Headers.TryAddWithoutValidation("Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8");
        using var authResp = await authHttp.SendAsync(authReq, ct);
        var html = await authResp.Content.ReadAsStringAsync(ct);

        var srcMatch = XLoginSrcRegex().Match(html);
        if (!srcMatch.Success)
        {
            throw new InvalidOperationException("未能从 QQ 授权页解析 xlogin 地址");
        }

        var xloginUrl = UnescapeHexEscapes(srcMatch.Groups[1].Value);

        // Step 2: Cookie jar client (steps 2-4 共用，不手动覆盖 Cookie 头)
        var jar = new CookieContainer();
        var jarHandler = new HttpClientHandler
        {
            UseCookies = true,
            CookieContainer = jar,
        };
        var jarHttp = new HttpClient(jarHandler) { Timeout = TimeSpan.FromSeconds(25) };

        using (var initReq = new HttpRequestMessage(HttpMethod.Get, xloginUrl))
        {
            initReq.Headers.TryAddWithoutValidation("User-Agent", QqUa);
            using var initResp = await jarHttp.SendAsync(initReq, ct);
            _ = await initResp.Content.ReadAsByteArrayAsync(ct);
        }

        // Step 3: Fetch QQ QR PNG
        var randT = "0." + DeviceProfileService.RandomDigits(17);
        var qrUrl =
            $"https://xui.ptlogin2.qq.com/ssl/ptqrshow?s=8&e=0&appid={PtAppId}&type=0&t={randT}" +
            $"&u1={Uri.EscapeDataString(QqU1)}&daid={PtDaid}&pt_3rd_aid={OfferId}";

        byte[] pngBytes;
        using (var qrReq = new HttpRequestMessage(HttpMethod.Get, qrUrl))
        {
            qrReq.Headers.TryAddWithoutValidation("Referer", xloginUrl);
            qrReq.Headers.TryAddWithoutValidation("User-Agent", QqUa);
            using var qrResp = await jarHttp.SendAsync(qrReq, ct);
            qrResp.EnsureSuccessStatusCode();
            pngBytes = await qrResp.Content.ReadAsByteArrayAsync(ct);
        }

        var cookies = jar.GetCookies(new Uri(qrUrl));
        var qrsig = cookies["qrsig"]?.Value ?? "";
        if (string.IsNullOrWhiteSpace(qrsig))
        {
            jarHttp.Dispose();
            throw new InvalidOperationException("未获取到 QQ 二维码 qrsig Cookie");
        }

        var expiresAt = DateTimeOffset.UtcNow.AddMinutes(3);
        return new QrLoginSession(ChannelType.MyAppQQ, pngBytes, expiresAt, new QqQrState
        {
            JarHttp = jarHttp,
            XLoginUrl = xloginUrl,
            QrSig = qrsig,
            ExpiresAt = expiresAt,
        });
    }

    public async Task<QrPollResult> PollQqQrLoginAsync(QrLoginSession session, CancellationToken ct = default)
    {
        var st = (QqQrState)session.State;
        if (DateTimeOffset.UtcNow >= st.ExpiresAt)
        {
            return new QrPollResult(QrPollState.Expired, Message: "QQ 二维码已过期，请刷新");
        }

        var openLoginData = new Uri(st.XLoginUrl).Query.TrimStart('?');
        var ptQrToken = ComputeHash33(st.QrSig);
        var randR = "0." + DeviceProfileService.RandomDigits(16);

        var pollUrl =
            $"https://xui.ptlogin2.qq.com/ssl/ptqrlogin?u1={Uri.EscapeDataString(QqU1)}&from_ui=1&type=1&ptlang=2052" +
            $"&ptqrtoken={ptQrToken}&daid={PtDaid}&aid={PtAppId}&pt_3rd_aid={OfferId}" +
            $"&pt_openlogin_data={Uri.EscapeDataString(openLoginData)}&device=2&ptopt=1&pt_uistyle=35&jsver=3ea7b82c&r={randR}";

        using var req = new HttpRequestMessage(HttpMethod.Get, pollUrl);
        req.Headers.TryAddWithoutValidation("Referer", st.XLoginUrl);
        req.Headers.TryAddWithoutValidation("User-Agent", QqUa);
        req.Headers.TryAddWithoutValidation("Origin", "https://xui.ptlogin2.qq.com");
        req.Headers.TryAddWithoutValidation("Accept", "*/*");

        using var resp = await st.JarHttp.SendAsync(req, ct);
        var text = await resp.Content.ReadAsStringAsync(ct);

        var m = PtuiCbRegex().Match(text);
        if (!m.Success)
        {
            return new QrPollResult(QrPollState.Waiting, Message: "请使用手机 QQ 扫码登录");
        }

        var code = m.Groups[1].Value;
        if (code == "0")
        {
            var redirectUrl = m.Groups[3].Value;
            var codeMatch = QqLoginCodeRegex().Match(redirectUrl);
            if (!codeMatch.Success)
            {
                throw new InvalidOperationException("QQ 扫码已确认，但未返回 loginCode");
            }

            var account = await ExchangeQqLoginCodeAsync(codeMatch.Groups[1].Value, ct);
            return new QrPollResult(QrPollState.Confirmed, account, "QQ 扫码登录成功");
        }

        return code switch
        {
            "65" => new QrPollResult(QrPollState.Expired, Message: "QQ 二维码已过期，请刷新"),
            "67" => new QrPollResult(QrPollState.Scanned, Message: "已扫码，请在手机 QQ 上点击确认"),
            _ => new QrPollResult(QrPollState.Waiting, Message: "请使用手机 QQ 扫码登录"),
        };
    }

    private async Task<ChannelAccount> ExchangeQqLoginCodeAsync(string loginCode, CancellationToken ct)
    {
        var tsSec = DateTimeOffset.UtcNow.ToUnixTimeSeconds().ToString();
        var body = $"{{\"appID\":\"{OfferId}\",\"loginCode\":\"{loginCode}\"}}";
        var digest = ComputeQqCodeLoginDigest(tsSec, body);

        using var req = new HttpRequestMessage(HttpMethod.Post, "https://ysdk.qq.com/cmd/QQCodeLogin");
        var content = new ByteArrayContent(Encoding.UTF8.GetBytes(body));
        // 协议要求 Content-Type 必须是字面量 "json"
        content.Headers.TryAddWithoutValidation("Content-Type", "json");
        req.Content = content;
        req.Headers.TryAddWithoutValidation("Auth-Secret-ID", "ysdk");
        req.Headers.TryAddWithoutValidation("Auth-Secret-Digest", digest);
        req.Headers.TryAddWithoutValidation("Auth-Request-Time", tsSec);

        using var resp = await _http.SendAsync(req, ct);
        var respBody = await resp.Content.ReadAsStringAsync(ct);
        using var doc = JsonDocument.Parse(respBody);
        var root = doc.RootElement;

        if (!root.TryGetProperty("code", out var cEl) || cEl.GetInt32() != 0
            || !root.TryGetProperty("data", out var dataEl)
            || !dataEl.TryGetProperty("ret", out var rEl) || rEl.GetInt32() != 0)
        {
            throw new InvalidOperationException("QQCodeLogin 换票失败");
        }

        var openId = GetStr(dataEl, "openID", "openid");
        var atk = GetStr(dataEl, "accessToken");
        var ptk = GetStr(dataEl, "payToken");
        var rtk = GetStr(dataEl, "refreshToken");
        var expiresIn = GetLong(dataEl, "expiresIn", 60 * 86400);

        if (string.IsNullOrWhiteSpace(openId) || string.IsNullOrWhiteSpace(atk))
        {
            throw new InvalidOperationException("QQCodeLogin 响应缺少 openID 或 accessToken");
        }

        var now = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        var cred = new MyAppCredential
        {
            Platform = "qq",
            OpenId = openId,
            AccessToken = atk,
            PayToken = ptk,
            RefreshToken = rtk,
            AccessTokenExpireUnix = now + expiresIn,
            IssuedAtUnix = now,
        };

        // 立刻保活一次拿 pf / pfKey
        await TryRefreshQqKeepAliveAsync(cred, ct);
        cred.NickName = await TryGetQqNicknameAsync(atk, openId, ct);

        return new ChannelAccount
        {
            Channel = ChannelType.MyAppQQ,
            DisplayName = string.IsNullOrWhiteSpace(cred.NickName) ? $"QQ {openId[^Math.Min(4, openId.Length)..]}" : cred.NickName,
            UserId = openId,
            CredentialJson = ChannelVaultService.SerializeCredential(cred),
            Status = ChannelAccountStatus.Valid,
            StatusNote = "QQ 凭证约 60 天有效",
            LastVerifiedAt = DateTimeOffset.UtcNow,
            ExpiresAt = DateTimeOffset.FromUnixTimeSeconds(cred.AccessTokenExpireUnix),
        };
    }

    private async Task<string> TryGetQqNicknameAsync(string atk, string openId, CancellationToken ct)
    {
        try
        {
            var url = $"https://graph.qq.com/user/get_user_info?access_token={Uri.EscapeDataString(atk)}&oauth_consumer_key={OfferId}&openid={Uri.EscapeDataString(openId)}";
            var json = await _http.GetStringAsync(url, ct);
            using var doc = JsonDocument.Parse(json);
            return GetStr(doc.RootElement, "nickname");
        }
        catch
        {
            return "";
        }
    }

    // ==================== 启动前刷新 ====================

    public async Task<MyAppCredential> EnsureFreshCredentialAsync(MyAppCredential cred, CancellationToken ct = default)
    {
        var now = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        if (string.Equals(cred.Platform, "qq", StringComparison.OrdinalIgnoreCase))
        {
            if (cred.AccessTokenExpireUnix > 0 && now >= cred.AccessTokenExpireUnix)
            {
                throw new InvalidOperationException("应用宝 QQ 凭证已过期，请重新扫码");
            }

            await TryRefreshQqKeepAliveAsync(cred, ct);
            return cred;
        }

        // WeChat: 若临近过期（30 分钟内）则滚动刷新
        if (cred.AccessTokenExpireUnix > 0 && now >= cred.AccessTokenExpireUnix - 1800)
        {
            if (string.IsNullOrWhiteSpace(cred.RefreshToken))
            {
                throw new InvalidOperationException("微信凭证已过期且缺少 refresh_token，请重新扫码");
            }

            var url =
                $"https://api.weixin.qq.com/sns/oauth2/refresh_token?appid={WxAppId}&grant_type=refresh_token&refresh_token={Uri.EscapeDataString(cred.RefreshToken)}";
            var json = await _http.GetStringAsync(url, ct);
            using var doc = JsonDocument.Parse(json);
            var root = doc.RootElement;
            if (root.TryGetProperty("errcode", out var errEl) && errEl.GetInt32() != 0)
            {
                throw new InvalidOperationException("微信 refresh_token 已失效，请重新扫码");
            }

            var newAtk = GetStr(root, "access_token");
            if (string.IsNullOrWhiteSpace(newAtk))
            {
                throw new InvalidOperationException("微信续期未返回新的 access_token");
            }

            var respOpenId = GetStr(root, "openid");
            if (!string.IsNullOrWhiteSpace(respOpenId)
                && !string.IsNullOrWhiteSpace(cred.OpenId)
                && !string.Equals(respOpenId, cred.OpenId, StringComparison.Ordinal))
            {
                throw new InvalidOperationException("微信续期返回的 openid 与原账号不匹配");
            }

            cred.AccessToken = newAtk;
            var newRtk = GetStr(root, "refresh_token");
            if (!string.IsNullOrWhiteSpace(newRtk))
            {
                cred.RefreshToken = newRtk;
            }

            var expiresIn = GetLong(root, "expires_in", 7200);
            cred.AccessTokenExpireUnix = now + (expiresIn > 0 ? expiresIn : 7200);
        }

        return cred;
    }

    private async Task TryRefreshQqKeepAliveAsync(MyAppCredential cred, CancellationToken ct)
    {
        try
        {
            var tsMs = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds().ToString();
            var sig = ComputeYsdkSig(tsMs);
            var query = new Dictionary<string, string>
            {
                ["channel"] = "10095285",
                ["offerid"] = OfferId,
                ["atk"] = cred.AccessToken,
                ["ptk"] = cred.PayToken,
                ["openid"] = cred.OpenId,
                ["loginType"] = "0",
                ["loginplatform"] = "1",
                ["platform"] = "desktop_m_qq_m",
                ["isCheckATK"] = "1",
                ["isCheckPTK"] = "1",
                ["version"] = YsdkVersion,
                ["appid"] = OfferId,
                ["qq_appid"] = OfferId,
                ["channel_id"] = "10095285",
                ["source_channel"] = "10095285",
                ["regChannel"] = "00000000",
                ["client_hope_switch"] = "1",
                ["anti_hope_switch"] = "1",
                ["visitor_switch"] = "-1",
                ["yyb_install"] = "1",
                ["wx_appid"] = WxAppId,
                ["app_version"] = "0.16.7",
                ["orientation"] = "2",
                ["yyb_vercode"] = "9292130",
                ["resolution"] = "3008*1440",
                ["app_name"] = ChannelProtocolConstants.GameName,
                ["yyb_vername"] = "9.2.9",
                ["ysdk_plugin_version"] = "102",
                ["pay_os"] = "36",
                ["is_cloud_env"] = "0",
                ["yyb_app"] = "应用宝",
                ["sk"] = "default",
                ["timestamp"] = tsMs,
                ["sig"] = sig,
            };

            var qs = string.Join("&", query.Select(kv => $"{kv.Key}={Uri.EscapeDataString(kv.Value)}"));
            var json = await _http.GetStringAsync($"https://ysdk.qq.com/auth/qq_verify_login?{qs}", ct);
            using var doc = JsonDocument.Parse(json);
            if (doc.RootElement.TryGetProperty("ret", out var retEl) && retEl.GetInt32() == 0)
            {
                var pf = GetStr(doc.RootElement, "pf");
                var pfKey = GetStr(doc.RootElement, "pfKey", "pfkey");
                if (!string.IsNullOrWhiteSpace(pf)) cred.Pf = pf;
                if (!string.IsNullOrWhiteSpace(pfKey)) cred.PfKey = pfKey;
            }
        }
        catch
        {
            // 按协议规范：本地未过期时 keep-alive 网络异常不判死
        }
    }

    public static void DisposeSession(QrLoginSession? session)
    {
        if (session?.State is QqQrState st)
        {
            st.JarHttp.Dispose();
        }
    }

    private static async Task<string> GetWithUaAsync(HttpClient client, string url, string ua, CancellationToken ct)
    {
        using var req = new HttpRequestMessage(HttpMethod.Get, url);
        req.Headers.TryAddWithoutValidation("User-Agent", ua);
        using var resp = await client.SendAsync(req, ct);
        resp.EnsureSuccessStatusCode();
        return await resp.Content.ReadAsStringAsync(ct);
    }

    private static string UnescapeHexEscapes(string input)
        => HexEscapeRegex().Replace(input, m => ((char)Convert.ToByte(m.Groups[1].Value, 16)).ToString());

    private static string GetStr(JsonElement el, params string[] names)
    {
        foreach (var n in names)
        {
            if (el.TryGetProperty(n, out var p) && p.ValueKind == JsonValueKind.String)
            {
                return p.GetString() ?? "";
            }
        }
        return "";
    }

    private static long GetLong(JsonElement el, string name, long fallback)
    {
        if (!el.TryGetProperty(name, out var p)) return fallback;
        if (p.ValueKind == JsonValueKind.Number && p.TryGetInt64(out var n)) return n;
        if (p.ValueKind == JsonValueKind.String && long.TryParse(p.GetString(), out var parsed)) return parsed;
        return fallback;
    }

    [GeneratedRegex(@"var\s+src\s*=\s*""([^""]+)""", RegexOptions.CultureInvariant)]
    private static partial Regex XLoginSrcRegex();

    [GeneratedRegex(@"\\x([0-9A-Fa-f]{2})", RegexOptions.CultureInvariant)]
    private static partial Regex HexEscapeRegex();

    [GeneratedRegex(@"ptuiCB\('(\d+)','(\d+)','([^']*)'", RegexOptions.CultureInvariant)]
    private static partial Regex PtuiCbRegex();

    [GeneratedRegex(@"[?&]code=([0-9A-Fa-f]{16,})", RegexOptions.CultureInvariant)]
    private static partial Regex QqLoginCodeRegex();
}
