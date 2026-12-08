using SkyChannelLogin.Models;
using SkyChannelLogin.Providers;

namespace SkyChannelLogin;

internal sealed partial class ChannelEngine
{
    private async Task<SauthExchangeInput> PrepareSauthInputAsync(ChannelAccount account, CancellationToken ct)
    {
        switch (account.Channel)
        {
            case ChannelType.Huawei:
            {
                var cred = ChannelVaultService.DeserializeCredential<HuaweiCredential>(account)
                    ?? throw new InvalidOperationException("华为凭证损坏，请重新扫码");
                var session = await _huawei.RefreshGameSessionAsync(cred, ct);
                return new SauthExchangeInput(
                    ChannelType.Huawei,
                    Uid: session.PlayerId,
                    SauthSession: session.GameAuthSign,
                    PayloadToken: session.GameAuthSign,
                    ExtraData: session.PlayerLevel,
                    Timestamp: session.Timestamp);
            }

            case ChannelType.MyAppWeChat:
            case ChannelType.MyAppQQ:
            {
                var cred = ChannelVaultService.DeserializeCredential<MyAppCredential>(account)
                    ?? throw new InvalidOperationException("应用宝凭证损坏，请重新扫码");
                cred = await _myApp.EnsureFreshCredentialAsync(cred, ct);
                account.CredentialJson = ChannelVaultService.SerializeCredential(cred);
                if (cred.AccessTokenExpireUnix > 0)
                {
                    account.ExpiresAt = DateTimeOffset.FromUnixTimeSeconds(cred.AccessTokenExpireUnix);
                }

                var extraData = MyAppChannelProvider.BuildExtraDataJson(cred);
                return new SauthExchangeInput(
                    account.Channel,
                    Uid: cred.OpenId,
                    SauthSession: cred.AccessToken,
                    PayloadToken: cred.AccessToken,
                    ExtraData: extraData,
                    Timestamp: "");
            }

            case ChannelType.Bilibili:
            {
                var cred = ChannelVaultService.DeserializeCredential<BilibiliCredential>(account)
                    ?? throw new InvalidOperationException("B站凭证损坏，请重新登录");
                cred = await _bilibili.VerifyAndRefreshAsync(cred, ct);
                account.UserId = cred.Uid;
                if (!string.IsNullOrWhiteSpace(cred.UserName))
                {
                    account.DisplayName = cred.UserName;
                }
                account.CredentialJson = ChannelVaultService.SerializeCredential(cred);
                account.ExpiresAt = DateTimeOffset.UtcNow.AddDays(30);

                return new SauthExchangeInput(
                    ChannelType.Bilibili,
                    Uid: cred.Uid,
                    SauthSession: cred.AccessKey,
                    PayloadToken: cred.AccessKey,
                    ExtraData: "",
                    Timestamp: "");
            }

            case ChannelType.M4399:
            {
                var cred = ChannelVaultService.DeserializeCredential<M4399Credential>(account)
                    ?? throw new InvalidOperationException("4399 凭证损坏，请重新登录");
                cred = await _m4399.EnsureFreshCredentialAsync(cred, ct);
                account.UserId = cred.Uid;
                account.CredentialJson = ChannelVaultService.SerializeCredential(cred);

                // 关键规则：SAUTH sessionid 用 state，confirm_login token 用 access_token
                return new SauthExchangeInput(
                    ChannelType.M4399,
                    Uid: cred.Uid,
                    SauthSession: cred.State,
                    PayloadToken: cred.AccessToken,
                    ExtraData: "",
                    Timestamp: "");
            }

            case ChannelType.Vivo:
                return await Vivo.RefreshAsync(account, ct);
            case ChannelType.Uc:
                return await Uc.PrepareAsync(account, ct);
            case ChannelType.Honor:
            {
                var input = await Honor.RefreshAsync(account, ct);
                return input;
            }
            default:
                throw new NotSupportedException($"暂不支持该渠道: {account.Channel}");
        }
    }

}