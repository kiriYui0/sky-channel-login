using System.Text;
using System.Text.Encodings.Web;
using System.Text.Json;
using SkyChannelLogin.Models;

namespace SkyChannelLogin.Providers;

/// <summary>
/// 4399 渠道 WebView2 OAuth 登录与三段静默续期客户端。
/// </summary>
public sealed class M4399ChannelProvider
{
    public const string GameKey = "114816";
    public const string PackageName = "com.netease.sky.m4399";
    private const string AndroidUa = "Mozilla/5.0 (Linux; Android 13; Pixel 7) AppleWebKit/537.36";

    private static readonly JsonSerializerOptions CompactJson = new()
    {
        Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping,
        WriteIndented = false,
    };

    private readonly DeviceProfileService _deviceProfiles;
    private readonly HttpClient _http;

    public M4399ChannelProvider(DeviceProfileService deviceProfiles, HttpClient? httpClient = null)
    {
        _deviceProfiles = deviceProfiles;
        _http = httpClient ?? new HttpClient { Timeout = TimeSpan.FromSeconds(20) };
    }

    public static string LoginCaptureScript => """
(() => {
  if (window.__skyChannelLogin4399Hooked) return;
  window.__skyChannelLogin4399Hooked = true;
  if (location.hostname !== "m.4399api.com" || !location.pathname.startsWith("/openapi/oauth-callback.html")) {
    return;
  }

  let refreshToken = "";
  const m = location.search.match(/[?&]refresh_token=([^&]*)/);
  if (m) {
    try { refreshToken = decodeURIComponent(m[1].replace(/\+/g, " ")); } catch (_) { refreshToken = m[1]; }
  }

  let tries = 0;
  const timer = setInterval(() => {
    tries += 1;
    if (tries > 100) {
      clearInterval(timer);
      return;
    }
    try {
      const text = (document.body && document.body.innerText) ? document.body.innerText.trim() : "";
      if (!text) return;
      const data = JSON.parse(text);
      const code = Number(data.code);
      const r = data.result;
      if ((code === 100 || code === 200) && r && r.uid && r.state && r.access_token) {
        clearInterval(timer);
        window.chrome.webview.postMessage(JSON.stringify({
          type: "m4399_login",
          uid: String(r.uid),
          state: String(r.state),
          accessToken: String(r.access_token),
          refreshToken: refreshToken,
          nick: String(r.nick || r.username || "")
        }));
      }
    } catch (_) {}
  }, 200);
})();
""";

    public async Task<string> GetLoginUrlAsync(CancellationToken ct = default)
    {
        var dev = await _deviceProfiles.GetOrCreateM4399DeviceAsync(ct);
        var (code, root) = await Post4399Async(
            "https://m.4399api.com/openapiv2/oauth.html",
            dev,
            uid: "",
            new Dictionary<string, string> { ["top_bar"] = "1" },
            ct);

        if (code != "607")
        {
            throw new InvalidOperationException($"获取 4399 登录地址失败 (code={code})");
        }

        if (root.TryGetProperty("result", out var resultEl))
        {
            var url = GetStr(resultEl, "login_url");
            if (string.IsNullOrWhiteSpace(url))
            {
                url = GetStr(resultEl, "login_url_backup");
            }
            if (!string.IsNullOrWhiteSpace(url))
            {
                return url;
            }
        }

        throw new InvalidOperationException("4399 登录接口未返回 login_url");
    }

    /// <summary>
    /// 严格按顺序验证与刷新：oauth-check -> oauth-getinfobyrefresh -> oauth.html(refresh=1)。
    /// 始终保留初始抓取的 refresh_token，不以空值覆盖。
    /// </summary>
    public async Task<M4399Credential> EnsureFreshCredentialAsync(M4399Credential cred, CancellationToken ct = default)
    {
        if (string.IsNullOrWhiteSpace(cred.Uid) || string.IsNullOrWhiteSpace(cred.State))
        {
            throw new InvalidOperationException("4399 凭证不完整，请重新登录");
        }

        // 1. 在线 state 校验（注意协议规定为 http://）
        if (await CheckStateAsync(cred.Uid, cred.State, ct))
        {
            return cred;
        }

        var dev = await _deviceProfiles.GetOrCreateM4399DeviceAsync(ct);

        // 2. 用 refresh_token 静默换新 state
        if (!string.IsNullOrWhiteSpace(cred.RefreshToken))
        {
            var (code, root) = await Post4399Async(
                "https://m.4399api.com/openapiv2/oauth-getinfobyrefresh.html",
                dev,
                uid: cred.Uid,
                new Dictionary<string, string>
                {
                    ["refresh_token"] = cred.RefreshToken,
                    ["source"] = "4399",
                    ["cloud_ext"] = "",
                },
                ct);

            if (TryApplyRefreshResult(code, root, cred))
            {
                return cred;
            }
        }

        // 3. 回退：用当前 state 刷新
        {
            var (code, root) = await Post4399Async(
                "https://m.4399api.com/openapiv2/oauth.html",
                dev,
                uid: "",
                new Dictionary<string, string>
                {
                    ["state"] = cred.State,
                    ["source"] = "4399",
                    ["refresh"] = "1",
                },
                ct);

            if (TryApplyRefreshResult(code, root, cred))
            {
                return cred;
            }
        }

        throw new InvalidOperationException("4399 登录凭证已过期，请重新登录");
    }

    private async Task<bool> CheckStateAsync(string uid, string state, CancellationToken ct)
    {
        var url = $"http://m.4399api.com/openapiv2/oauth-check.html?state={Uri.EscapeDataString(state)}&uid={Uri.EscapeDataString(uid)}&key={GameKey}";
        using var req = new HttpRequestMessage(HttpMethod.Get, url);
        req.Headers.TryAddWithoutValidation("User-Agent", AndroidUa);

        using var resp = await _http.SendAsync(req, ct);
        var body = await resp.Content.ReadAsStringAsync(ct);
        using var doc = JsonDocument.Parse(body);
        return ReadCode(doc.RootElement) == "200";
    }

    private async Task<(string Code, JsonElement Root)> Post4399Async(
        string url,
        M4399DeviceProfile dev,
        string uid,
        IReadOnlyDictionary<string, string> extraFields,
        CancellationToken ct)
    {
        var deviceJson = JsonSerializer.Serialize(new Dictionary<string, object>
        {
            ["DEVICE_IDENTIFIER"] = dev.DeviceIdentifier,
            ["PLATFORM_TYPE"] = "android",
            ["SDK_VERSION"] = "3.16.0",
            ["GAME_KEY"] = GameKey,
            ["GAME_VERSION"] = "1.0.286",
            ["GAME_VERSION_CODE"] = 286,
            ["BID"] = PackageName,
            ["RUNTIME"] = "android",
            ["CANAL_IDENTIFIER"] = "4399com",
            ["UDID"] = dev.Udid,
            ["DEBUG"] = "false",
            ["VIP_INFO"] = "",
            ["TEAM"] = 0,
            ["UID"] = uid,
            ["SCREEN_RESOLUTION"] = "1080*1920",
            ["DEVICE_MODEL"] = "Pixel 7",
            ["SYSTEM_VERSION"] = "13",
            ["NETWORK_TYPE"] = "wifi",
        }, CompactJson);

        var pairs = new List<string> { $"device={Uri.EscapeDataString(deviceJson)}" };
        foreach (var kv in extraFields)
        {
            pairs.Add($"{Uri.EscapeDataString(kv.Key)}={Uri.EscapeDataString(kv.Value)}");
        }

        using var req = new HttpRequestMessage(HttpMethod.Post, url);
        req.Content = new StringContent(string.Join("&", pairs), Encoding.UTF8, "application/x-www-form-urlencoded");
        req.Headers.TryAddWithoutValidation("User-Agent", AndroidUa);

        using var resp = await _http.SendAsync(req, ct);
        var body = await resp.Content.ReadAsStringAsync(ct);
        var doc = JsonDocument.Parse(body);
        var root = doc.RootElement.Clone();
        doc.Dispose();
        return (ReadCode(root), root);
    }

    private static bool TryApplyRefreshResult(string code, JsonElement root, M4399Credential cred)
    {
        if (code != "100" && code != "200") return false;
        if (!root.TryGetProperty("result", out var r)) return false;

        var uid = GetStr(r, "uid");
        var state = GetStr(r, "state");
        if (string.IsNullOrWhiteSpace(uid) || string.IsNullOrWhiteSpace(state)) return false;

        cred.Uid = uid;
        cred.State = state;
        var newAccessToken = GetStr(r, "access_token");
        if (!string.IsNullOrWhiteSpace(newAccessToken))
        {
            cred.AccessToken = newAccessToken;
        }
        // refresh_token 永不被空值覆盖
        return true;
    }

    private static string ReadCode(JsonElement root)
    {
        if (!root.TryGetProperty("code", out var cEl)) return "";
        return cEl.ValueKind switch
        {
            JsonValueKind.String => cEl.GetString() ?? "",
            JsonValueKind.Number => cEl.GetRawText(),
            _ => "",
        };
    }

    private static string GetStr(JsonElement el, string name)
    {
        if (!el.TryGetProperty(name, out var p)) return "";
        return p.ValueKind switch
        {
            JsonValueKind.String => p.GetString() ?? "",
            JsonValueKind.Number => p.GetRawText(),
            _ => "",
        };
    }
}
