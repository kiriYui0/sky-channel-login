using System.Text.Json;
using SkyChannelLogin.Models;
using SkyChannelLogin.Providers;
using static SkyChannelLogin.ChannelProviderProtocol;

namespace SkyChannelLogin;

internal sealed partial class ChannelEngine
{
    internal Task<QrLoginSession> StartQrAsync(ChannelType channel, CancellationToken ct) => channel switch
    {
        ChannelType.Huawei => _huawei.StartQrLoginAsync(ct),
        ChannelType.MyAppWeChat => _myApp.StartWeChatQrLoginAsync(ct),
        ChannelType.MyAppQQ => _myApp.StartQqQrLoginAsync(ct),
        ChannelType.Honor => Honor.StartQrLoginAsync(ct),
        _ => throw new CliException("invalid_arguments", "该渠道使用其他登录方式。"),
    };

    internal Task<QrPollResult> PollQrAsync(QrLoginSession session, CancellationToken ct) => session.Channel switch
    {
        ChannelType.Huawei => _huawei.PollQrLoginAsync(session, ct),
        ChannelType.MyAppWeChat => _myApp.PollWeChatQrLoginAsync(session, ct),
        ChannelType.MyAppQQ => _myApp.PollQqQrLoginAsync(session, ct),
        ChannelType.Honor => Honor.PollQrLoginAsync(session, ct),
        _ => throw new CliException("invalid_arguments", "该渠道使用其他登录方式。"),
    };

    internal static void ReleaseQr(QrLoginSession? session)
    {
        if (session?.Channel == ChannelType.Huawei) HuaweiChannelProvider.DisposeSession(session);
        else if (session?.Channel is ChannelType.MyAppWeChat or ChannelType.MyAppQQ) MyAppChannelProvider.DisposeSession(session);
    }

    internal Task<UcLoginSession> StartUcAsync(string phone, CancellationToken ct) => Uc.StartAsync(phone, ct);

    internal async Task<PublicAccount> SaveLoginAsync(ChannelAccount account, CancellationToken ct)
    {
        var previous = (await _vault.GetAccountsAsync(ct)).FirstOrDefault(x => x.Channel == account.Channel && x.UserId == account.UserId);
        if (previous != null) account.Id = previous.Id;
        using var held = await _vault.AcquireLeaseAsync("account:" + account.Id, ct);
        return PublicAccount.From(await _vault.UpsertAccountAsync(account, ct));
    }

    internal async Task<WebLoginConfig> WebConfigAsync(ChannelType channel, string? accountId, CancellationToken ct)
    {
        var existing = await GetWebAccountAsync(channel, accountId, ct);
        const string trustedBiliOrigin = "https://sdk.biligame.com";
        const string trusted4399Origin = "https://m.4399api.com";
        return channel switch
        {
            ChannelType.Bilibili => new("bilibili", "B站渠道账号登录", BilibiliChannelProvider.LoginUrl,
                BilibiliChannelProvider.LoginCaptureScript, 1100, 860, true, "", trustedBiliOrigin, null, "bili_login"),
            ChannelType.M4399 => new("m4399", "4399 渠道账号登录", await _m4399.GetLoginUrlAsync(ct),
                M4399ChannelProvider.LoginCaptureScript, 460, 740, true, "", trusted4399Origin,
                "/openapi/oauth-callback.html", "m4399_login"),
            ChannelType.Vivo => BuildVivoConfig(existing),
            _ => throw new CliException("invalid_arguments", "该渠道使用其他登录方式。"),
        };
    }

    private static WebLoginConfig BuildVivoConfig(ChannelAccount? existing)
    {
        var credential = existing == null ? null : ChannelVaultService.DeserializeCredential<VivoCredential>(existing);
        var target = existing?.UserId;
        return new("vivo", "vivo 渠道账号登录", VivoChannelProvider.PassportUrl, VivoChannelProvider.LoginScript(target),
            650, 780, false, target == null ? "" : VivoChannelProvider.ProfileKey(target),
            "https://" + VivoChannelProvider.JointHost, "/game-subaccount-login", "vivo_login",
            new Dictionary<string, string>
            {
                ["vivo_retry"] = "暂时无法获取 vivo 小号凭证，请重新打开登录窗口再试。",
                ["vivo_wrong_account"] = Messages.Get("ChannelAccountMismatch"),
            }, ["vivo.com.cn"], credential?.Cookies);
    }

    internal async Task<WebCompletion> WebCompleteAsync(ChannelType channel, string? accountId, JsonElement payload, CancellationToken ct)
    {
        var existing = await GetWebAccountAsync(channel, accountId, ct);
        var uid = RequiredField(payload, "uid");
        if (existing != null && uid != existing.UserId)
            throw new CliException("account_mismatch", Messages.Get("ChannelAccountMismatch"));
        ChannelAccount account;
        var profileKey = "";
        switch (channel)
        {
            case ChannelType.Bilibili:
                var bili = new BilibiliCredential
                {
                    Uid = uid, AccessKey = RequiredField(payload, "secret"), UserName = payload.Text("uname"),
                };
                try { bili = await _bilibili.VerifyAndRefreshAsync(bili, ct); }
                catch (Exception ex) when (!ct.IsCancellationRequested && ex is HttpRequestException or TaskCanceledException)
                {
                    // Keep the credential captured by the official login page for the next verification.
                }
                account = Account(channel, bili.Uid, bili.UserName, bili, DateTimeOffset.UtcNow.AddDays(30));
                break;
            case ChannelType.M4399:
                var m4399 = new M4399Credential
                {
                    Uid = uid, State = RequiredField(payload, "state"), AccessToken = RequiredField(payload, "accessToken"),
                    RefreshToken = payload.Text("refreshToken"), NickName = payload.Text("nick"),
                };
                account = Account(channel, uid, m4399.NickName, m4399);
                break;
            case ChannelType.Vivo:
                var vivo = new VivoCredential { SubOpenId = uid, OpenToken = RequiredField(payload, "token") };
                if (payload.Field("cookies").ValueKind == JsonValueKind.Array)
                {
                    vivo.Cookies = payload.Field("cookies").EnumerateArray().Take(256)
                        .Select(cookie => cookie.Deserialize<VivoCookie>(CliJson.Options))
                        .OfType<VivoCookie>()
                        .Where(cookie => VivoChannelProvider.IsCookieDomain(cookie.Domain) && cookie.Name.Length > 0)
                        .ToList();
                }
                account = Account(channel, uid, First(existing?.DisplayName, payload.Text("name")), vivo);
                profileKey = VivoChannelProvider.ProfileKey(uid);
                break;
            default:
                throw new CliException("invalid_arguments", "该渠道使用其他登录方式。");
        }
        if (existing != null) account.Id = existing.Id;
        var warning = RealNameWarning(account);
        if (warning != null) account.StatusNote = warning;
        return new WebCompletion(await SaveLoginAsync(account, ct), warning, profileKey);
    }

    private async Task<ChannelAccount?> GetWebAccountAsync(ChannelType channel, string? id, CancellationToken ct)
    {
        if (id == null) return null;
        var account = await _vault.FindAccountByIdAsync(id, ct);
        if (account == null || account.Channel != channel)
            throw new CliException("not_found", "找不到该渠道账号。");
        return account;
    }

    private static string RequiredField(JsonElement payload, string field) =>
        payload.Text(field) is { Length: > 0 and <= 32768 } value
            ? value : throw new CliException("invalid_payload", Messages.Get("ChannelInvalidResponse"));
}
