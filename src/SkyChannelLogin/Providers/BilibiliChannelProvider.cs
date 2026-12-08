using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using SkyChannelLogin.Models;

namespace SkyChannelLogin.Providers;

/// <summary>
/// B站渠道 WebView2 登录抓票与 30 天滚动续期客户端。
/// </summary>
public sealed class BilibiliChannelProvider
{
    public const string GameId = "833";
    public const string AppKey = "h9Ejat5tFh81cq8";
    public const string LoginUrl = "https://sdk.biligame.com/login/?cef=true&gameId=833&appKey=h9Ejat5tFh81cq8&is_gov_ver=1";

    private readonly HttpClient _http;

    public BilibiliChannelProvider(HttpClient? httpClient = null)
    {
        _http = httpClient ?? new HttpClient { Timeout = TimeSpan.FromSeconds(20) };
    }

    /// <summary>
    /// 按 key 字典序排列，仅拼接 value + appKey 做小写 MD5。
    /// </summary>
    public static string ComputeSign(IReadOnlyDictionary<string, string> parameters, string appKey = AppKey)
    {
        var sb = new StringBuilder();
        foreach (var kv in parameters.OrderBy(p => p.Key, StringComparer.Ordinal))
        {
            sb.Append(kv.Value);
        }
        sb.Append(appKey);
        return Convert.ToHexString(MD5.HashData(Encoding.UTF8.GetBytes(sb.ToString()))).ToLowerInvariant();
    }

    /// <summary>
    /// 注入到 WebView2 的 B站登录脚本：mock /api/agreement/config 并监听 /api/pcg/ 响应回传凭证。
    /// </summary>
    public static string LoginCaptureScript => """
(() => {
  if (window.__skyChannelLoginBiliHooked) return;
  window.__skyChannelLoginBiliHooked = true;
  let emitted = false;
  const mockAgreement = JSON.stringify({
    code: 0,
    message: "0",
    success: true,
    data: { cooperation_mode: 0, agreement_switch: "OFF", privacy_tips_switch: "ON" }
  });

  function emit(uid, secret, uname) {
    if (emitted || !uid || !secret) return;
    emitted = true;
    try {
      window.chrome.webview.postMessage(JSON.stringify({
        type: "bili_login",
        uid: String(uid),
        secret: String(secret),
        uname: String(uname || "")
      }));
    } catch (_) {}
  }

  function inspectPcg(url, text) {
    try {
      const data = JSON.parse(text);
      if (!data || Number(data.code) !== 0) return;
      if (url.includes("/auto.login")) {
        const m = url.match(/access_key=([^&]+)/);
        const key = m ? decodeURIComponent(m[1]) : "";
        if (key && data.uid) emit(data.uid, key, data.uname || "");
        return;
      }
      const secret = data.access_key || (data.data && data.data.access_key);
      const uid = data.uid || (data.data && data.data.uid);
      const uname = data.uname || (data.data && data.data.uname) || "";
      if (secret && uid) emit(uid, secret, uname);
    } catch (_) {}
  }

  const origFetch = window.fetch;
  if (typeof origFetch === "function") {
    window.fetch = function(input, init) {
      const url = typeof input === "string" ? input : (input && input.url) || "";
      if (url.includes("/api/agreement/config")) {
        return Promise.resolve(new Response(mockAgreement, {
          status: 200,
          headers: { "Content-Type": "application/json" }
        }));
      }
      return origFetch.apply(this, arguments).then((resp) => {
        if (url.includes("/api/pcg/")) {
          resp.clone().text().then((t) => inspectPcg(url, t)).catch(() => {});
        }
        return resp;
      });
    };
  }

  const origOpen = XMLHttpRequest.prototype.open;
  const origSend = XMLHttpRequest.prototype.send;
  XMLHttpRequest.prototype.open = function(method, url) {
    this.__sdUrl = String(url || "");
    return origOpen.apply(this, arguments);
  };
  XMLHttpRequest.prototype.send = function() {
    const url = this.__sdUrl || "";
    if (url.includes("/api/agreement/config")) {
      Object.defineProperty(this, "readyState", { value: 4, configurable: true });
      Object.defineProperty(this, "status", { value: 200, configurable: true });
      Object.defineProperty(this, "responseText", { value: mockAgreement, configurable: true });
      Object.defineProperty(this, "response", { value: mockAgreement, configurable: true });
      setTimeout(() => {
        if (typeof this.onreadystatechange === "function") this.onreadystatechange();
        if (typeof this.onload === "function") this.onload();
      }, 0);
      return;
    }
    if (url.includes("/api/pcg/")) {
      this.addEventListener("load", () => {
        try { inspectPcg(url, this.responseText || ""); } catch (_) {}
      });
    }
    return origSend.apply(this, arguments);
  };
})();
""";

    /// <summary>
    /// 在线验活并自动续期 30 天（仅传 3 个签名参数，多传会导致 sign error）。
    /// </summary>
    public async Task<BilibiliCredential> VerifyAndRefreshAsync(BilibiliCredential cred, CancellationToken ct = default)
    {
        if (string.IsNullOrWhiteSpace(cred.AccessKey))
        {
            throw new InvalidOperationException("B站凭证缺少 access_key，请重新登录");
        }

        var signParams = new Dictionary<string, string>
        {
            ["access_key"] = cred.AccessKey,
            ["game_id"] = GameId,
            ["is_gov_ver"] = "1",
        };
        var sign = ComputeSign(signParams);
        var url =
            $"https://wpg-api.biligame.com/api/pcg/auto.login?access_key={Uri.EscapeDataString(cred.AccessKey)}" +
            $"&game_id={GameId}&is_gov_ver=1&sign={sign}";

        using var req = new HttpRequestMessage(HttpMethod.Post, url);
        req.Content = new StringContent("", Encoding.UTF8, "application/x-www-form-urlencoded");

        using var resp = await _http.SendAsync(req, ct);
        var body = await resp.Content.ReadAsStringAsync(ct);
        using var doc = JsonDocument.Parse(body);
        var root = doc.RootElement;

        var code = root.TryGetProperty("code", out var cEl) && cEl.ValueKind == JsonValueKind.Number
            ? cEl.GetInt32()
            : -1;
        if (code != 0)
        {
            throw new InvalidOperationException("B站登录凭证已失效，请重新登录");
        }

        var uid = cred.Uid;
        if (root.TryGetProperty("uid", out var uidEl))
        {
            uid = uidEl.ValueKind switch
            {
                JsonValueKind.Number when uidEl.TryGetInt64(out var n) => n.ToString(),
                JsonValueKind.String => uidEl.GetString() ?? uid,
                _ => uid,
            };
        }

        var uname = root.TryGetProperty("uname", out var unameEl) && unameEl.ValueKind == JsonValueKind.String
            ? unameEl.GetString() ?? cred.UserName
            : cred.UserName;

        bool? isRealNameVerified = cred.IsRealNameVerified;
        var isNeedRealName = 0;
        var isRealName = 0;
        var hasNeedRealName = root.TryGetProperty("is_need_real_name", out var needEl)
            && needEl.ValueKind == JsonValueKind.Number
            && needEl.TryGetInt32(out isNeedRealName);
        var hasRealName = root.TryGetProperty("is_real_name", out var rnEl)
            && rnEl.ValueKind == JsonValueKind.Number
            && rnEl.TryGetInt32(out isRealName);

        if (hasNeedRealName && isNeedRealName == 1 && hasRealName && isRealName == 0)
        {
            isRealNameVerified = false;
        }
        else if ((hasRealName && isRealName == 1) || (hasNeedRealName && isNeedRealName == 0))
        {
            isRealNameVerified = true;
        }

        return new BilibiliCredential
        {
            Uid = uid,
            AccessKey = cred.AccessKey,
            UserName = uname,
            IsRealNameVerified = isRealNameVerified,
        };
    }
}
