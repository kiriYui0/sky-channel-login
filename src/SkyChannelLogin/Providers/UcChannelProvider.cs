using System.Collections.Concurrent;
using System.Globalization;
using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using SkyChannelLogin.Models;
using static SkyChannelLogin.ChannelProviderProtocol;

namespace SkyChannelLogin.Providers;

internal sealed class UcChannelProvider(ChannelVaultService vault, HttpClient? http = null, TimeProvider? clock = null,
    string? bootstrapKey = null)
{
    private static readonly HttpClient SharedHttp = CreateClient();
    private readonly HttpClient _http = http ?? SharedHttp;
    private readonly TimeProvider _clock = clock ?? TimeProvider.System;
    private readonly ConcurrentDictionary<string, SemaphoreSlim> _rotations = new(StringComparer.OrdinalIgnoreCase);

    internal async Task<UcLoginSession> StartAsync(string phone, CancellationToken ct)
    {
        if (phone.Length != 11 || phone[0] != '1' || !phone.All(char.IsAsciiDigit))
            throw new ChannelProtocolFailure("ChannelUcPhoneInvalid");
        return new UcLoginSession(_http, await vault.GetOrCreateUcDeviceAsync(phone, ct), phone, _clock, bootstrapKey);
    }

    internal async Task<SauthExchangeInput> PrepareAsync(ChannelAccount account, CancellationToken ct)
    {
        var gate = _rotations.GetOrAdd(account.Id, static _ => new SemaphoreSlim(1, 1));
        await gate.WaitAsync(ct);
        try
        {
            var saved = await vault.FindAccountByIdAsync(account.Id, ct) ?? account;
            var credential = ChannelVaultService.DeserializeCredential<UcCredential>(saved);
            if (credential == null || credential.AccountId != saved.UserId || credential.Sid.Length == 0)
                throw new ChannelProtocolFailure("ChannelSignInAgain", expired: true);
            if (ShouldRotate(credential, _clock.GetUtcNow()))
            {
                var session = new UcLoginSession(_http, credential.Device, "", _clock, bootstrapKey);
                await session.RotateAsync(credential, ct);
                saved.CredentialJson = ChannelVaultService.SerializeCredential(credential);
                saved.ExpiresAt = credential.ExpiresAt;
                // The server has retired the old SID. Finish writing even if the caller cancels.
                await vault.UpsertAccountAsync(saved, CancellationToken.None);
            }
            account.CredentialJson = saved.CredentialJson;
            account.ExpiresAt = saved.ExpiresAt;
            return new SauthExchangeInput(ChannelType.Uc, credential.AccountId, credential.Sid, credential.Sid);
        }
        finally { gate.Release(); }
    }

    internal static bool ShouldRotate(UcCredential credential, DateTimeOffset now) =>
        credential.RefreshToken.Length > 0 && now - credential.LastRotatedAt >= TimeSpan.FromHours(12);
}

internal sealed record UcAccountChoice(string Id, string Name);
internal sealed record UcLoginResult(ChannelAccount? Account, IReadOnlyList<UcAccountChoice> Choices, string ServiceTicket);

internal sealed class UcLoginSession(HttpClient http, UcDeviceProfile device, string phone, TimeProvider clock, string? bootstrapKey)
{
    private const string SdkHost = "sdk.9game.cn";
    private const string AccountHost = "sdk-account.9game.cn";
    private const string BootstrapKey = "5|MFwwDQYJKoZIhvcNAQEBBQADSwAwSAJBAKjnX9Dkb4gVT2PbXg9QLPUSmoOQndKra4wfGwub16R/zjdqLJgDo6DisetD4diIw/1gjdSU+6nCEaiK+5a9F/8CAwEAAQ==";
    private const string FallbackKey = "5|MFwwDQYJKoZIhvcNAQEBBQADSwAwSAJBAMFxR3NxXU5Mf3U6wykuXYOU+OgXZgr/VyfNaXw4vOGImx0f7a9s9ASrHQAGsev8nqn7C5uLzTo8tiHWd5Cb/YsCAwEAAQ==";
    private const string MobileSdkVersion = "9.8.12.0";
    private readonly string _csid = Guid.NewGuid().ToString();
    private string _sessionKey = "";
    private string _werewolf = "";
    private string _si = "";

    internal async Task SendSmsAsync(CancellationToken ct)
    {
        await EnsureKeyAsync(ct);
        await CallAsync(AccountHost, "unifiedAccount.sendSmsCode", new { mobile = phone, countryCode = "86" }, ct);
    }

    internal async Task<UcLoginResult> LoginAsync(
        bool byPassword, string input, string serviceTicket, string accountId, CancellationToken ct)
    {
        if (input.Length == 0 || (!byPassword && !input.All(char.IsAsciiDigit)))
            throw new ChannelProtocolFailure("ChannelUcInputInvalid");
        await EnsureKeyAsync(ct);
        var fields = new Dictionary<string, object> { ["mobile"] = phone };
        string service;
        if (byPassword)
        {
            service = "unifiedAccount.loginByMobilePassword";
            fields["password"] = EncryptPassword(input, _sessionKey);
            fields["areaCode"] = "86";
            fields["encrypt"] = 1;
            fields["silent"] = false;
        }
        else
        {
            service = "unifiedAccount.loginBySmsCode";
            fields["countryCode"] = "86";
            fields["smsCode"] = input;
        }
        fields["loginType"] = byPassword ? 2 : 1;
        if (serviceTicket.Length > 0) fields["serviceTicket"] = serviceTicket;
        if (accountId.Length > 0) fields["accountId"] = accountId;
        var (code, data) = await CallAsync(AccountHost, service, fields, ct);
        if (code == 214)
        {
            var list = data.Field("accountList");
            var ticket = data.Text("serviceTicket");
            if (list.ValueKind != JsonValueKind.Array || ticket.Length == 0)
                throw new ChannelProtocolFailure("ChannelInvalidResponse");
            var choices = list.EnumerateArray()
                .Select(item => new UcAccountChoice(item.Text("accountId"),
                    First(item.Text("accountRemark"), item.Text("description"), item.Text("accountId"))))
                .Where(item => item.Id.Length > 0).ToArray();
            if (choices.Length == 0 || accountId.Length > 0)
                throw new ChannelProtocolFailure("ChannelInvalidResponse");
            return new UcLoginResult(null, choices, ticket);
        }
        var info = data.Field("accountInfo");
        var uid = First(info.Text("accountId"), data.Text("accountId"), data.Text("ucid"), accountId);
        if (uid.Length == 0 || (accountId.Length > 0 && uid != accountId))
            throw new ChannelProtocolFailure("ChannelAccountMismatch");
        var credential = new UcCredential { AccountId = uid, Device = device };
        UpdateSession(credential, data, clock.GetUtcNow());
        return new UcLoginResult(Account(ChannelType.Uc, uid, info.Text("accountRemark"), credential,
            credential.ExpiresAt), [], "");
    }

    internal async Task RotateAsync(UcCredential credential, CancellationToken ct)
    {
        await EnsureKeyAsync(ct);
        ct.ThrowIfCancellationRequested();
        var (_, data) = await CallAsync(SdkHost, "ucid.user.refreshLogin",
            new { refreshToken = credential.RefreshToken, sid = credential.Sid }, CancellationToken.None);
        UpdateSession(credential, data, clock.GetUtcNow());
    }

    internal static void UpdateSession(UcCredential credential, JsonElement data, DateTimeOffset now)
    {
        var sid = First(data.Text("sid"), data.Text("SID"));
        if (sid.Length == 0) throw new ChannelProtocolFailure("ChannelInvalidResponse");
        credential.Sid = sid;
        credential.RefreshToken = First(data.Text("refreshToken"), credential.RefreshToken);
        credential.LastRotatedAt = now;
        var seconds = data.Number("timeout");
        credential.ExpiresAt = seconds > 0 ? now.AddSeconds(seconds) : null;
    }

    private async Task EnsureKeyAsync(CancellationToken ct)
    {
        if (_sessionKey.Length > 0) return;
        var (_, data) = await CallAsync(SdkHost, "system.getSecurityKey", new { }, ct, bootstrap: true);
        _sessionKey = First(data.Text("securityKey"), FallbackKey);
        _werewolf = First(data.Text("device"), data.Text("crcCode"));
        try
        {
            var (_, issued) = await CallAsync(SdkHost, "si.apply", new { }, ct);
            _si = issued.Text("si");
        }
        catch (Exception ex) when (!ct.IsCancellationRequested &&
            ex is HttpRequestException or ChannelProtocolFailure or JsonException or CryptographicException or FormatException or TaskCanceledException)
        {
            // The service supports login without an SI when issuance is unavailable.
        }
    }

    private async Task<(int Code, JsonElement Data)> CallAsync(string host, string service, object data,
        CancellationToken ct, bool bootstrap = false)
    {
        var frame = FormattableString.Invariant($"API Level-{device.ApiLevel} - {device.Vendor} {device.Model}-{device.OsRelease}");
        var ex = Fingerprint(device, _csid, bootstrap ? "" : _werewolf);
        object client = bootstrap
            ? new { ve = MobileSdkVersion, os = "android", fr = frame, si = _si,
                ci = "6447c470f7716382a74697d5d456baa0", ex, appId = "17" }
            : new { ex, fr = frame, os = "android", si = _si, ve = MobileSdkVersion, mve = MobileSdkVersion,
                appId = "17", apiLevel = device.ApiLevel, ssid = "<unknown ssid>" };
        var game = new
        {
            cpId = 0, gameId = ChannelProtocolConstants.UcGameId, channelId = "KM_75033",
            serverId = 0, serverName = "", roleId = "", roleName = "", roleLevel = "", zoneId = "",
            zoneName = "", apkChannelId = "KM_75033", versionCode = 412659, versionName = "0.16.5",
            brandId = bootstrap ? "" : "JY", firstInstallTime = device.InstalledAt, packType = "net", sign = "", runtimeType = "",
        };
        var plain = Json(new { id = clock.GetUtcNow().ToUnixTimeMilliseconds(), service, data, game, client });
        using var aes = Aes.Create();
        var key = aes.Key = RandomNumberGenerator.GetBytes(16);
        var iv = RandomNumberGenerator.GetBytes(16);
        var publicKey = bootstrap ? bootstrapKey ?? BootstrapKey : _sessionKey;
        var envelope = BuildEnvelope(plain, publicKey, key, iv, bootstrap ? 1 : 5);
        using var req = new HttpRequestMessage(HttpMethod.Post,
            $"https://{host}/ng/client/{service}?ver=0&df=adat&os=android")
        {
            Content = new ByteArrayContent(Encoding.UTF8.GetBytes(envelope)),
        };
        req.Content.Headers.ContentType = new MediaTypeHeaderValue("application/x-www-form-urlencoded");
        req.Headers.TryAddWithoutValidation("User-Agent", "okhttp/${project.version}");
        using var response = await http.SendAsync(req, ct);
        var outer = await ReadJsonAsync(response, ct);
        if (outer.Text("c") is not ("" or "1"))
            throw new ChannelProtocolFailure("ChannelUcRejected", code: outer.Number("c"));
        var inner = OpenEnvelope(outer.Text("d"), key, iv);
        var codeText = inner.Field("state").Text("code");
        if (!int.TryParse(codeText, NumberStyles.Integer, CultureInfo.InvariantCulture, out var code))
            throw new ChannelProtocolFailure("ChannelInvalidResponse");
        if (code is not (0 or 1 or 214))
        {
            var expired = service == "ucid.user.refreshLogin" && code == 11;
            throw new ChannelProtocolFailure(expired ? "ChannelSignInAgain" : "ChannelUcRejected", expired, code);
        }
        return (code, inner.Field("data"));
    }

    internal static string BuildEnvelope(string plain, string publicKey, byte[] key, byte[] iv, int version)
    {
        using var rsa = ReadKey(publicKey);
        using var aes = Aes.Create();
        aes.Key = key;
        return Json(new
        {
            i = Convert.ToBase64String(rsa.Encrypt(iv, RSAEncryptionPadding.Pkcs1)),
            k = Convert.ToBase64String(rsa.Encrypt(key, RSAEncryptionPadding.Pkcs1)),
            d = Convert.ToBase64String(aes.EncryptCbc(Encoding.UTF8.GetBytes(plain), iv)),
            v = version,
        }).Replace("=", @"\u003d", StringComparison.Ordinal);
    }

    internal static JsonElement OpenEnvelope(string value, byte[] key, byte[] iv)
    {
        using var aes = Aes.Create();
        aes.Key = key;
        var bytes = Convert.FromBase64String(value);
        try { return Decode(bytes); }
        catch (Exception ex) when (ex is CryptographicException or JsonException)
        {
            return Decode(Convert.FromBase64String(Encoding.ASCII.GetString(bytes)));
        }

        JsonElement Decode(byte[] cipher)
        {
            using var doc = JsonDocument.Parse(aes.DecryptCbc(cipher, iv));
            if (doc.RootElement.ValueKind != JsonValueKind.Object)
                throw new JsonException();
            return doc.RootElement.Clone();
        }
    }

    internal static string EncryptPassword(string password, string publicKey)
    {
        using var rsa = ReadKey(publicKey);
        var version = publicKey.Split('|', 2);
        var bytes = Encoding.UTF8.GetBytes("41d8cd98f00b204e||" + password);
        try
        {
            if (bytes.Length > rsa.KeySize / 8 - 11)
                throw new ChannelProtocolFailure("ChannelUcInputInvalid");
            return (version.Length == 2 ? version[0] : "5") + "|" +
                Convert.ToBase64String(rsa.Encrypt(bytes, RSAEncryptionPadding.Pkcs1));
        }
        finally { CryptographicOperations.ZeroMemory(bytes); }
    }

    private static RSA ReadKey(string publicKey)
    {
        var rsa = RSA.Create();
        try
        {
            var der = Convert.FromBase64String(publicKey[(publicKey.IndexOf('|') + 1)..]);
            rsa.ImportSubjectPublicKeyInfo(der, out _);
            return rsa;
        }
        catch
        {
            rsa.Dispose();
            throw;
        }
    }

    private static string Digest(string text) =>
        Convert.ToHexString(MD5.HashData(Encoding.UTF8.GetBytes(text)));

    internal static string Fingerprint(UcDeviceProfile profile, string csid, string crc)
    {
        const string alphabet = "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ";
        var utdid = new string(SHA256.HashData(Encoding.UTF8.GetBytes("utdid:" + profile.AndroidId))
            .Take(24).Select(value => alphabet[value % alphabet.Length]).ToArray());
        var absent = Digest("ffffffffffffffff");
        var business = crc.Length > 0;
        var prefix = business ? $"werewolf:{crc}|" : "";
        return prefix + FormattableString.Invariant(
            $"orient:L|sola:{absent}|csid:{csid}|netType:-2|bssid:{(business ? "02:00:00:00:00:00" : "")}|utdid:{utdid}|net_id:-1|imsi:|osId:{profile.InstallUuid}|resY:{profile.ScreenShort}|resX:{profile.ScreenLong}|ssid:{(business ? "<unknown ssid>" : "")}|mac:|kaisa:{Digest(csid)}|ackerman:{Digest(profile.AndroidId)}|imei:|mikasa:{absent}|model:{profile.Model}|mobi:|net:wifi|uya:{Digest(utdid)}|oaId:{(business ? profile.Oaid : "")}");
    }
}
