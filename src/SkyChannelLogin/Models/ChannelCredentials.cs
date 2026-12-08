namespace SkyChannelLogin.Models;

public sealed class VivoCredential
{
    public string SubOpenId { get; set; } = "";
    public string OpenToken { get; set; } = "";
    public List<VivoCookie> Cookies { get; set; } = [];
}

public sealed class VivoCookie
{
    public string Name { get; set; } = "";
    public string Value { get; set; } = "";
    public string Domain { get; set; } = "";
    public string Path { get; set; } = "/";
    public DateTimeOffset? Expires { get; set; }
    public bool Secure { get; set; }
    public bool HttpOnly { get; set; }
}

public sealed class UcCredential
{
    public string AccountId { get; set; } = "";
    public string Sid { get; set; } = "";
    public string RefreshToken { get; set; } = "";
    public DateTimeOffset LastRotatedAt { get; set; }
    public DateTimeOffset? ExpiresAt { get; set; }
    public UcDeviceProfile Device { get; set; } = new();
}

public sealed class UcDeviceProfile
{
    public string AndroidId { get; set; } = "";
    public string InstallUuid { get; set; } = "";
    public string Oaid { get; set; } = "";
    public long InstalledAt { get; set; }
    public string Vendor { get; set; } = "Xiaomi";
    public string Model { get; set; } = "M2102K1AC";
    public string OsRelease { get; set; } = "12";
    public int ApiLevel { get; set; } = 31;
    public int ScreenShort { get; set; } = 1080;
    public int ScreenLong { get; set; } = 2400;
}

public sealed class HonorCredential
{
    public string OpenId { get; set; } = "";
    public string UnionToken { get; set; } = "";
    public string ServiceToken { get; set; } = "";
    public string RefreshToken { get; set; } = "";
    public string SiteId { get; set; } = "1";
    public string AccountDeviceId { get; set; } = "";
    public string DeviceId { get; set; } = "";
    public string UserId { get; set; } = "";
    public DateTimeOffset? ExpiresAt { get; set; }
}
