using System.Text.Json;
using System.Text.Json.Nodes;
using Microsoft.Web.WebView2.Core;
using Microsoft.Web.WebView2.WinForms;

namespace SkyChannelLogin;

internal static class DesktopLogin
{
    internal static Task<WebCompletion?> RunAsync(WebLoginConfig config, Func<JsonElement, Task<WebCompletion>> complete,
        CancellationToken ct)
    {
        var result = new TaskCompletionSource<WebCompletion?>(TaskCreationOptions.RunContinuationsAsynchronously);
        var thread = new Thread(() =>
        {
            try { RunWindow(config, complete, result, ct); }
            catch { result.TrySetException(new CliException("webview_failed", "无法加载网页登录窗口。请检查 WebView2 Runtime。")); }
        }) { IsBackground = true };
        thread.SetApartmentState(ApartmentState.STA);
        thread.Start();
        return result.Task;
    }

    private static void RunWindow(WebLoginConfig config, Func<JsonElement, Task<WebCompletion>> complete,
        TaskCompletionSource<WebCompletion?> result, CancellationToken ct)
    {
        var root = Path.Combine(ChannelVaultService.DataDirectory, "web", config.Channel);
        var temporary = !config.ClearBrowsingData && config.ProfileKey.Length == 0;
        var profile = Path.Combine(root, temporary ? "pending-" + Guid.NewGuid().ToString("N") :
            config.ProfileKey.Length == 0 ? "default" : config.ProfileKey);
        using var form = new Form { Text = config.Title, Width = config.Width, Height = config.Height,
            StartPosition = FormStartPosition.CenterScreen };
        using var view = new WebView2 { Dock = DockStyle.Fill };
        using var status = new Label { Text = "请在官方页面完成登录。", Dock = DockStyle.Top, Height = 28 };
        form.Controls.Add(view);
        form.Controls.Add(status);
        using var lifetime = CancellationTokenSource.CreateLinkedTokenSource(ct);
        using var cancel = ct.Register(() =>
        {
            if (form.IsHandleCreated && !form.IsDisposed)
                form.BeginInvoke(form.Close);
        });
        var captured = false;
        WebCompletion? completion = null;
        TaskCompletionSource? browserExit = null;
        var allowClose = false;
        var closing = false;
        form.FormClosing += async (_, args) =>
        {
            if (allowClose) return;
            lifetime.Cancel();
            if (!temporary || browserExit == null) return;
            args.Cancel = true;
            if (closing) return;
            closing = true;
            view.Dispose();
            try
            {
                await browserExit.Task.WaitAsync(TimeSpan.FromSeconds(8));
                if (completion?.ProfileKey is { Length: > 0 } key)
                    ArchiveProfile(profile, Path.Combine(root, key));
                else
                    TryDeleteProfile(profile);
            }
            catch (TimeoutException) { }
            finally
            {
                allowClose = true;
                // Queue closing after the current FormClosing event returns.
                form.BeginInvoke(form.Close);
            }
        };
        form.Shown += async (_, _) =>
        {
            try
            {
                if (ct.IsCancellationRequested) { form.Close(); return; }
                var env = await CoreWebView2Environment.CreateAsync(userDataFolder: profile);
                if (lifetime.IsCancellationRequested) return;
                await view.EnsureCoreWebView2Async(env);
                if (lifetime.IsCancellationRequested) return;
                if (temporary)
                {
                    browserExit = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
                    env.BrowserProcessExited += (_, _) => browserExit.TrySetResult();
                }
                var core = view.CoreWebView2;
                core.Settings.AreDevToolsEnabled = false;
                core.NewWindowRequested += (_, args) => args.Handled = true;
                if (config.ClearBrowsingData) await core.Profile.ClearBrowsingDataAsync(CoreWebView2BrowsingDataKinds.AllSite);
                else await RestoreCookiesAsync(core, config);
                core.WebMessageReceived += async (_, args) =>
                {
                    if (captured || lifetime.IsCancellationRequested || !IsAllowedSource(args.Source, config)) return;
                    try
                    {
                        if (JsonNode.Parse(args.TryGetWebMessageAsString()) is not JsonObject body) return;
                        var type = body["type"]?.GetValue<string>() ?? "";
                        if (config.StatusMessages?.TryGetValue(type, out var hint) == true) status.Text = hint;
                        if (type != config.CaptureType) return;
                        captured = true;
                        if (config.CookieDomains?.Count > 0)
                        {
                            var cookies = await core.CookieManager.GetCookiesAsync("");
                            body["cookies"] = JsonSerializer.SerializeToNode(cookies.Where(x => IsCookieDomain(x.Domain, config))
                                .Select(x => new { x.Name, x.Value, x.Domain, x.Path, Secure = x.IsSecure, HttpOnly = x.IsHttpOnly,
                                    Expires = x.IsSession ? (DateTimeOffset?)null : new DateTimeOffset(x.Expires.ToUniversalTime()) }), CliJson.Options);
                        }
                        if (lifetime.IsCancellationRequested) return;
                        completion = await complete(JsonSerializer.SerializeToElement(body));
                        if (!form.IsDisposed) form.Close();
                    }
                    catch (Exception error)
                    {
                        captured = false;
                        if (!form.IsDisposed) status.Text = ChannelEngine.ErrorMessage(error);
                    }
                };
                await core.AddScriptToExecuteOnDocumentCreatedAsync(config.CaptureScript);
                if (!lifetime.IsCancellationRequested) core.Navigate(config.StartUrl);
            }
            catch
            {
                if (!form.IsDisposed) status.Text = "无法加载网页登录窗口。请检查 WebView2 Runtime。";
            }
        };
        Application.Run(form);
        result.TrySetResult(completion);
    }

    private static async Task RestoreCookiesAsync(CoreWebView2 core, WebLoginConfig config)
    {
        if (config.CookiesToRestore is not { Count: > 0 } saved) return;
        var current = await core.CookieManager.GetCookiesAsync("");
        foreach (var item in saved)
        {
            if (!IsCookieDomain(item.Domain, config) || item.Expires <= DateTimeOffset.UtcNow ||
                current.Any(x => x.Name == item.Name && x.Domain == item.Domain && x.Path == item.Path)) continue;
            var cookie = core.CookieManager.CreateCookie(item.Name, item.Value, item.Domain, item.Path);
            cookie.IsSecure = item.Secure;
            cookie.IsHttpOnly = item.HttpOnly;
            if (item.Expires is { } expiry) cookie.Expires = expiry.UtcDateTime;
            core.CookieManager.AddOrUpdateCookie(cookie);
        }
    }

    private static bool IsAllowedSource(string source, WebLoginConfig config) =>
        Uri.TryCreate(source, UriKind.Absolute, out var uri) && uri.UserInfo.Length == 0 &&
        uri.GetLeftPart(UriPartial.Authority) == config.TrustedOrigin &&
        (config.TrustedPath == null || uri.AbsolutePath == config.TrustedPath);

    private static bool IsCookieDomain(string domain, WebLoginConfig config) =>
        config.CookieDomains?.Any(host => domain.TrimStart('.').Equals(host, StringComparison.OrdinalIgnoreCase) ||
            domain.EndsWith("." + host, StringComparison.OrdinalIgnoreCase)) == true;

    private static void ArchiveProfile(string source, string destination)
    {
        var backup = destination + "-previous-" + Guid.NewGuid().ToString("N");
        try
        {
            if (Directory.Exists(destination)) Directory.Move(destination, backup);
            try { Directory.Move(source, destination); }
            catch
            {
                if (Directory.Exists(backup)) Directory.Move(backup, destination);
                throw;
            }
            TryDeleteProfile(backup);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            // The encrypted session remains usable if the browser still holds a directory.
        }
    }

    private static void TryDeleteProfile(string path)
    {
        try { if (Directory.Exists(path)) Directory.Delete(path, recursive: true); }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { }
    }
}
