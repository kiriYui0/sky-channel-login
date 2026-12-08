using SkyChannelLogin.Models;

namespace SkyChannelLogin;

/// <summary>
/// 网易光·遇 (ma75) 与渠道服登录协议常量定义。
/// </summary>
public static class ChannelProtocolConstants
{

    public const string GameName = "光·遇";
    public const string ShortGameId = "ma75";
    public const string LongGameId = "aecfs5n2y4aaaakd-g-ma75";
    public const string SkyExeName = "sky.exe";
    public const string LauncherArg = "--start_from_launcher=1";

    public const string UniSdkBaseUrl = "https://mgbsdk.matrix.netease.com";
    public const string UniSauthPath = "/ma75/sdk/uni_sauth";
    public const string MpayBaseUrl = "https://service.mkey.163.com";
    public const string OutboundIpUrl = "https://who.nie.netease.com/";

    public const string LogKey = "lM8jwFDFbrbKABNJr3IAKZHyavfDQfHu";
    public const string McountAppKey = "EEkEEXLymcNjM42yLY3Bn6AO15aGy4yq";
    public const string DefaultAppChannel = "a50_sdk_cn";

    public const string HuaweiPackage = "com.netease.sky.huawei";
    public const string HuaweiAppId = "100685413";
    public const string VivoPackage = "com.netease.sky.vivo";
    public const string UcPackage = "com.netease.sky.aligames";
    public const int UcGameId = 918836;
    public const string HonorPackage = "com.netease.sky.honor";
    public const string HonorAppId = "104450825";
    public const string HonorCpId = "109999802650";
    public const string AdultRealname = """{"realname_type": 0, "age": 22}""";
    public const string HonorRealname = """{"realname_type": 0, "duration": 0}""";
    public const string Op14ChannelForThirdParty = "huawei";

    public const string MpayGv = "157";
    public const string MpayGvn = "1.5.80";
    public const string MpayCv = "a1.5.0";
    public const string MpayAppCv = "a5.10.0";
    public const string GameGv = "0.0.0.0";
    public const string GameArch = "win_x64";
    public const string FallbackClientCv = "c4.20.0";
    public const string FallbackSystemVersion = "10.0.19045";

    public const string DalvikUserAgent = "Dalvik/2.1.0 (Linux; U; Android 12; M2102K1AC Build/V417IR)";

    public sealed record ChannelDescriptor(
        string LoginChannel,
        string SdkVersion,
        string GetAccessToken,
        string RealnameJson);

    public static ChannelDescriptor GetDescriptor(ChannelType channel) => channel switch
    {
        ChannelType.Huawei => new ChannelDescriptor(
            "huawei",
            "6.1.0.301",
            "0",
            """{"realname_type": 0, "duration": 0}"""),

        ChannelType.MyAppWeChat or ChannelType.MyAppQQ => new ChannelDescriptor(
            "myapp",
            "2.2.2",
            "1",
            """{"realname_type": 0, "age": 22}"""),

        ChannelType.Bilibili => new ChannelDescriptor(
            "bilibili_sdk",
            "5.9.6",
            "1",
            """{"realname_type": 0, "age": 22}"""),

        ChannelType.M4399 => new ChannelDescriptor(
            "4399com",
            "3.16.0",
            "1",
            """{"realname_type": 0, "age": 22}"""),

        ChannelType.Vivo => new("nearme_vivo", "4.7.2.0", "1", AdultRealname),
        ChannelType.Uc => new("uc_platform", "9.7.12.0", "1", AdultRealname),
        ChannelType.Honor => new("honor_sdk", "2.0.17.301", "", HonorRealname),

        _ => throw new NotSupportedException($"Unsupported channel type: {channel}"),
    };

    internal static bool IsPhase2(ChannelType channel) =>
        channel is ChannelType.Vivo or ChannelType.Uc or ChannelType.Honor;
}
