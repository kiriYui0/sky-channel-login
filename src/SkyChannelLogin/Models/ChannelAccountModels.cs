using System.Text.Json.Serialization;

namespace SkyChannelLogin.Models;

/// <summary>
/// 支持的渠道服类型。
/// </summary>
[JsonConverter(typeof(JsonStringEnumConverter))]
public enum ChannelType
{
    Huawei,
    MyAppWeChat,
    MyAppQQ,
    Bilibili,
    M4399,
    Vivo,
    Uc,
    Honor,
}

/// <summary>
/// 渠道凭证健康状态。
/// </summary>
[JsonConverter(typeof(JsonStringEnumConverter))]
public enum ChannelAccountStatus
{
    Valid,
    Expired,
    Error,
}

/// <summary>
/// 渠道服账号实体（存储在 DPAPI 加密凭证库中）。
/// </summary>
public sealed class ChannelAccount
{
    public string Id { get; set; } = Guid.NewGuid().ToString("N");

    public ChannelType Channel { get; set; }

    public string DisplayName { get; set; } = "";

    public string UserId { get; set; } = "";

    /// <summary>
    /// 渠道专属凭证载荷（JSON 序列化后的对应凭证模型）。
    /// </summary>
    public string CredentialJson { get; set; } = "{}";

    public ChannelAccountStatus Status { get; set; } = ChannelAccountStatus.Valid;

    public string StatusNote { get; set; } = "";

    public DateTimeOffset CreatedAt { get; set; } = DateTimeOffset.UtcNow;

    public DateTimeOffset? LastVerifiedAt { get; set; }

    public DateTimeOffset? ExpiresAt { get; set; }

    [JsonIgnore]
    public string ChannelLabel => Channel switch
    {
        ChannelType.Huawei => "华为",
        ChannelType.MyAppWeChat => "应用宝 · 微信",
        ChannelType.MyAppQQ => "应用宝 · QQ",
        ChannelType.Bilibili => "B站",
        ChannelType.M4399 => "4399",
        ChannelType.Vivo => "vivo",
        ChannelType.Uc => "九游",
        ChannelType.Honor => "荣耀",
        _ => Channel.ToString(),
    };

    [JsonIgnore]
    public string MaskedUserId
    {
        get
        {
            if (string.IsNullOrWhiteSpace(UserId)) return "—";
            var u = UserId.Trim();
            if (u.Length <= 6) return u;
            return $"{u[..3]}***{u[^3..]}";
        }
    }
}

public sealed class HuaweiCredential
{
    public string ServiceToken { get; set; } = "";
    public string UserId { get; set; } = "";
    public string UserAccount { get; set; } = "";
    public string NickName { get; set; } = "";
}

public sealed class MyAppCredential
{
    /// <summary>"wechat" 或 "qq"</summary>
    public string Platform { get; set; } = "wechat";
    public string OpenId { get; set; } = "";
    public string AccessToken { get; set; } = "";
    public string RefreshToken { get; set; } = "";
    public string PayToken { get; set; } = "";
    public string Pf { get; set; } = "";
    public string PfKey { get; set; } = "";
    public string RegChannel { get; set; } = "";
    public long AccessTokenExpireUnix { get; set; }
    public long IssuedAtUnix { get; set; }
    public string NickName { get; set; } = "";
}

public sealed class BilibiliCredential
{
    public string Uid { get; set; } = "";
    public string AccessKey { get; set; } = "";
    public string UserName { get; set; } = "";
    public bool? IsRealNameVerified { get; set; }
}

public sealed class M4399Credential
{
    public string Uid { get; set; } = "";
    public string State { get; set; } = "";
    public string AccessToken { get; set; } = "";
    public string RefreshToken { get; set; } = "";
    public string NickName { get; set; } = "";
}

public sealed class SdkDeviceProfile
{
    [JsonPropertyName("device_model")]
    public string DeviceModel { get; set; } = "M2102K1AC";

    [JsonPropertyName("os_name")]
    public string OsName { get; set; } = "android";

    [JsonPropertyName("os_ver")]
    public string OsVer { get; set; } = "12";

    [JsonPropertyName("udid")]
    public string Udid { get; set; } = "";

    [JsonPropertyName("app_ver")]
    public string AppVer { get; set; } = "157";

    [JsonPropertyName("imei")]
    public string Imei { get; set; } = "";

    [JsonPropertyName("country_code")]
    public string CountryCode { get; set; } = "CN";

    [JsonPropertyName("is_emulator")]
    public int IsEmulator { get; set; }

    [JsonPropertyName("is_root")]
    public int IsRoot { get; set; }

    [JsonPropertyName("oaid")]
    public string Oaid { get; set; } = "";
}

public sealed class HuaweiDeviceProfile
{
    [JsonPropertyName("deviceId")]
    public string DeviceId { get; set; } = "";

    [JsonPropertyName("device_uuid")]
    public string DeviceUuid { get; set; } = "";

    [JsonPropertyName("brand")]
    public string Brand { get; set; } = "HUAWEI";

    [JsonPropertyName("romVersion")]
    public string RomVersion { get; set; } = "V417IR release-keys";

    [JsonPropertyName("androidVersion")]
    public string AndroidVersion { get; set; } = "14";

    [JsonPropertyName("manufacturer")]
    public string Manufacturer { get; set; } = "HUAWEI";

    [JsonPropertyName("phoneType")]
    public string PhoneType { get; set; } = "ALN-AL00";

    [JsonPropertyName("deviceIdType")]
    public int DeviceIdType { get; set; } = 4;

    [JsonIgnore]
    public string Udid16
    {
        get
        {
            var clean = DeviceUuid.Replace("-", "", StringComparison.Ordinal);
            return clean.Length >= 16 ? clean[..16] : clean;
        }
    }
}

public sealed class M4399DeviceProfile
{
    [JsonPropertyName("device_identifier")]
    public string DeviceIdentifier { get; set; } = "pc-skylogin";

    [JsonPropertyName("udid")]
    public string Udid { get; set; } = "";
}

public sealed class MpayDeviceRegistration
{
    public string DeviceId { get; set; } = "";
    public string DeviceKey { get; set; } = "";
    public string UniqueId { get; set; } = "";
}

public sealed class ChannelVaultData
{
    public int Version { get; set; } = 1;
    public List<ChannelAccount> Accounts { get; set; } = [];
    public SdkDeviceProfile? SdkDevice { get; set; }
    public HuaweiDeviceProfile? HuaweiDevice { get; set; }
    public M4399DeviceProfile? M4399Device { get; set; }
    public MpayDeviceRegistration? MpayDevice { get; set; }
    public Dictionary<string, UcDeviceProfile> UcDevices { get; set; } = [];
}

/// <summary>
/// 传递给盒内 sky-channel-broker.exe 的一次性票据交接结构。
/// </summary>
public sealed class BrokerTicketPayload
{
    public string SkyExePath { get; set; } = "";
    public string LoginChannel { get; set; } = "huawei";
    public string Ticket { get; set; } = "";
    public long ExpiresAtUnix { get; set; }
    public string Nonce { get; set; } = "";
}
