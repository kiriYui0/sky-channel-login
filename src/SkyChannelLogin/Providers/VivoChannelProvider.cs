using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using SkyChannelLogin.Models;
using static SkyChannelLogin.ChannelProviderProtocol;

namespace SkyChannelLogin.Providers;

internal sealed class VivoChannelProvider(HttpClient? http = null)
{
    internal const string PassportUrl = "https://passport.vivo.com.cn/#/login?client_id=67" +
        "&redirect_uri=https%3A%2F%2Fjoint.vivo.com.cn%2Fgame-subaccount-login%3Ffrom%3Dlogin";
    internal const string JointHost = "joint.vivo.com.cn";
    internal const string UnionUrl = "https://" + JointHost + "/h5/union/";
    private static readonly HttpClient SharedHttp = CreateClient();
    private readonly HttpClient _http = http ?? SharedHttp;

    internal static string ProfileKey(string subOpenId) =>
        Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(subOpenId)));

    internal static bool IsCookieDomain(string domain) =>
        domain.TrimStart('.').Equals("vivo.com.cn", StringComparison.OrdinalIgnoreCase) ||
        domain.EndsWith(".vivo.com.cn", StringComparison.OrdinalIgnoreCase);

    internal static SauthExchangeInput BuildInput(VivoCredential credential) =>
        new(ChannelType.Vivo, credential.SubOpenId, credential.OpenToken, credential.OpenToken);

    internal async Task<SauthExchangeInput> RefreshAsync(ChannelAccount account, CancellationToken ct)
    {
        var credential = ChannelVaultService.DeserializeCredential<VivoCredential>(account);
        if (credential == null || credential.SubOpenId != account.UserId || credential.OpenToken.Length == 0)
            throw new ChannelProtocolFailure("ChannelSignInAgain", expired: true);
        if (credential.Cookies.Count == 0)
            return BuildInput(credential);

        var jar = new CookieContainer();
        var endpoint = new Uri(UnionUrl + "use");
        foreach (var saved in credential.Cookies)
        {
            if (!IsCookieDomain(saved.Domain) || saved.Expires <= DateTimeOffset.UtcNow)
                continue;
            var cookie = new Cookie(saved.Name, saved.Value, saved.Path, saved.Domain)
            {
                Secure = saved.Secure,
                HttpOnly = saved.HttpOnly,
            };
            if (saved.Expires is { } expires)
                cookie.Expires = expires.UtcDateTime;
            jar.Add(cookie);
        }
        var cookieHeader = jar.GetCookieHeader(endpoint);
        if (cookieHeader.Length == 0)
            return BuildInput(credential);

        using var request = new HttpRequestMessage(HttpMethod.Post, endpoint)
        {
            Content = new FormUrlEncodedContent(new Dictionary<string, string>
            {
                ["noLoading"] = "true",
                ["subOpenId"] = credential.SubOpenId,
                ["gamePackage"] = ChannelProtocolConstants.VivoPackage,
            }),
        };
        request.Headers.TryAddWithoutValidation("Cookie", cookieHeader);
        request.Headers.TryAddWithoutValidation("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/105.0.0.0");
        using var response = await _http.SendAsync(request, ct);
        var body = await ReadJsonAsync(response, ct);
        if (body.Text("code") != "0" || body.Text("data") is not { Length: > 0 } token)
            return BuildInput(credential); // Let uni_sauth check the saved token.
        if (response.Headers.TryGetValues("Set-Cookie", out var updated))
        {
            foreach (var header in updated)
            {
                try { jar.SetCookies(endpoint, header); }
                catch (CookieException) { /* Keep the existing cookie when a header cannot be parsed. */ }
            }
            credential.Cookies = jar.GetAllCookies().Select(cookie => new VivoCookie
            {
                Name = cookie.Name, Value = cookie.Value, Path = cookie.Path, Domain = cookie.Domain,
                Expires = cookie.Expires == DateTime.MinValue ? null : new DateTimeOffset(cookie.Expires.ToUniversalTime()),
                Secure = cookie.Secure, HttpOnly = cookie.HttpOnly,
            }).ToList();
        }
        credential.OpenToken = token;
        account.CredentialJson = ChannelVaultService.SerializeCredential(credential);
        return BuildInput(credential);
    }

    internal static string LoginScript(string? target) => $$"""
        (() => {
            if (window !== window.top || location.origin !== "https://joint.vivo.com.cn" ||
                location.pathname !== "/game-subaccount-login") return;
            const target = {{Json(target ?? "")}};
            const gamePackage = {{Json(ChannelProtocolConstants.VivoPackage)}};
            const wait = ms => new Promise(resolve => setTimeout(resolve, ms));
            const send = (type, data = {}) => chrome.webview.postMessage(JSON.stringify({type, ...data}));
            async function use(account) {
                for (let attempt = 0; attempt < 3; attempt++) {
                    try {
                        const response = await fetch("/h5/union/use", {
                            method: "POST", credentials: "same-origin",
                            body: new URLSearchParams({noLoading: "true", subOpenId: account.subOpenId, gamePackage})
                        });
                        const reply = await response.json();
                        if (response.ok && String(reply.code) === "0" && typeof reply.data === "string" && reply.data) {
                            send("vivo_login", {uid: String(account.subOpenId), token: reply.data, name: account.nickName || ""});
                            return;
                        }
                    } catch {}
                    await wait(1500);
                }
                if (account.openToken) {
                    send("vivo_login", {uid: String(account.subOpenId), token: account.openToken, name: account.nickName || ""});
                } else {
                    send("vivo_retry");
                }
            }
            async function start() {
                for (let attempt = 0; attempt < 40; attempt++) {
                    let data;
                    try {
                        const response = await fetch("/h5/union/get?gamePackage=" + encodeURIComponent(gamePackage),
                            {credentials: "same-origin"});
                        const reply = await response.json();
                        if (response.ok && String(reply.code) === "0") data = reply.data;
                    } catch {}
                    const accounts = data?.subAccounts?.filter(a => a.subOpenId);
                    if (accounts?.length) {
                        const chosen = target ? accounts.find(a => String(a.subOpenId) === target) :
                            accounts.length === 1 ? accounts[0] : null;
                        if (chosen) { await use(chosen); return; }
                        if (target) { send("vivo_wrong_account"); return; }
                        const picker = document.createElement("dialog");
                        picker.setAttribute("aria-label", {{Json("vivo")}});
                        accounts.forEach((account, index) => {
                            const button = document.createElement("button");
                            button.textContent = account.nickName || String(index + 1);
                            button.style.cssText = "display:block;width:100%;margin:8px 0;padding:8px";
                            button.onclick = () => { picker.close(); picker.remove(); void use(account); };
                            picker.appendChild(button);
                        });
                        document.body.appendChild(picker);
                        picker.showModal();
                        return;
                    }
                    await wait(3000);
                }
                send("vivo_retry");
            }
            addEventListener("DOMContentLoaded", () => void start(), {once: true});
        })();
        """;
}
