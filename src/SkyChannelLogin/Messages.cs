namespace SkyChannelLogin;

internal static class Messages
{
    internal static string Get(string key) => key switch
    {
        "ChannelHonorQrExpired" => "荣耀二维码已过期，请重新扫码。",
        "ChannelHonorRejected" => "荣耀未接受本次授权，请稍后重试。",
        "ChannelSignInAgain" => "渠道凭证已失效，请重新登录该账号。",
        "ChannelInvalidResponse" => "渠道返回的数据不完整，请稍后重试。",
        "ChannelAccountMismatch" => "本次登录返回的游戏账号与原账号不一致。",
        "ChannelUcPhoneInvalid" => "请输入 11 位中国大陆手机号。",
        "ChannelUcInputInvalid" => "请输入有效的密码或短信验证码。",
        "ChannelUcRejected" => "九游未接受本次请求，请检查输入或稍后重试。",
        "ChannelSauthRejected" => "网易未接受本次渠道凭证，请重新登录或稍后重试。",
        _ => "渠道操作失败，请稍后重试。",
    };
}
