using System.Text.Json;
using SkyChannelLogin.Models;

namespace SkyChannelLogin;

internal sealed class CliException(string code, string message) : Exception(message)
{
    internal string Code { get; } = code;
}

internal static class CliJson
{
    internal static readonly JsonSerializerOptions Options = new(JsonSerializerDefaults.Web);
}

internal static class ChannelNames
{
    internal static readonly IReadOnlyDictionary<ChannelType, string> Ids = new Dictionary<ChannelType, string>
    {
        [ChannelType.Huawei] = "huawei", [ChannelType.MyAppWeChat] = "myapp-wechat", [ChannelType.MyAppQQ] = "myapp-qq",
        [ChannelType.Bilibili] = "bilibili", [ChannelType.M4399] = "m4399", [ChannelType.Vivo] = "vivo",
        [ChannelType.Uc] = "uc", [ChannelType.Honor] = "honor",
    };

    internal static ChannelType Parse(string id)
    {
        foreach (var item in Ids)
            if (item.Value == id) return item.Key;
        throw new CliException("invalid_arguments", "不支持该登录渠道。");
    }
}

internal sealed record PublicAccount(string Id, string Channel, string ChannelLabel, string DisplayName,
    string MaskedUserId, string UserId, string Status, string StatusNote,
    DateTimeOffset CreatedAt, DateTimeOffset? LastVerifiedAt, DateTimeOffset? ExpiresAt)
{
    internal static PublicAccount From(ChannelAccount account) => new(account.Id, ChannelNames.Ids[account.Channel],
        account.ChannelLabel, account.DisplayName, account.MaskedUserId, account.UserId,
        account.Status.ToString().ToLowerInvariant(), account.StatusNote, account.CreatedAt,
        account.LastVerifiedAt, account.ExpiresAt);
}

internal sealed record WebLoginConfig(string Channel, string Title, string StartUrl, string CaptureScript, int Width,
    int Height, bool ClearBrowsingData, string ProfileKey, string TrustedOrigin, string? TrustedPath,
    string CaptureType, IReadOnlyDictionary<string, string>? StatusMessages = null,
    IReadOnlyList<string>? CookieDomains = null, IReadOnlyList<VivoCookie>? CookiesToRestore = null);

internal sealed record WebCompletion(PublicAccount Account, string? Warning, string ProfileKey);
