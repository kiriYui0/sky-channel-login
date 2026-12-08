using System.Buffers.Binary;
using System.Diagnostics;
using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using SkyChannelLogin;
using SkyChannelLogin.Models;
using SkyChannelLogin.Providers;
using SkyChannelBroker;
using static SkyChannelLogin.ChannelProviderProtocol;

var tests = new (string Name, Action Body)[]
{
    ("FeverIpcProtocol_XorAndOp14Packet_RoundTripsExactBinaryFormat", () =>
    {
        Assert.Equal(496, FeverIpcProtocol.XorTable.Length);
        var packet = FeverIpcProtocol.BuildOp14Packet("huawei", "test-ticket-123");
        Assert.True(packet.Length > 12);
        Assert.Equal((uint)(packet.Length - 12), BinaryPrimitives.ReadUInt32LittleEndian(packet.AsSpan(0, 4)));
        Assert.Equal(14, BinaryPrimitives.ReadInt32LittleEndian(packet.AsSpan(4, 4)));
        Assert.Equal(0u, BinaryPrimitives.ReadUInt32LittleEndian(packet.AsSpan(8, 4)));

        var decrypted = Encoding.UTF8.GetString(FeverIpcProtocol.XorBytes(packet.AsSpan(12)));
        using var doc = JsonDocument.Parse(decrypted);
        Assert.Equal("huawei", doc.RootElement.GetProperty("login_channel").GetString());
        Assert.Equal("test-ticket-123", doc.RootElement.GetProperty("ticket").GetString());
    }),
    ("FeverIpcProtocol_Op13PacketAndClientClassName_ParsesCorrectly", () =>
    {
        var plain = new byte[260];
        BinaryPrimitives.WriteInt32LittleEndian(plain.AsSpan(0, 4), 103); // instance = 2
        plain[4] = 0xAB;
        plain[259] = 0xCD;
        var enc = FeverIpcProtocol.XorBytes(plain);
        var raw = new byte[12 + enc.Length];
        BinaryPrimitives.WriteUInt32LittleEndian(raw.AsSpan(0, 4), (uint)enc.Length);
        BinaryPrimitives.WriteInt32LittleEndian(raw.AsSpan(4, 4), 13);
        enc.CopyTo(raw.AsSpan(12));

        Assert.True(FeverIpcProtocol.TryParseOp13Packet(raw, out var req));
        Assert.Equal(2, req!.Instance);
        Assert.Equal((byte)0xAB, req.Identifier[0]);
        Assert.Equal((byte)0xCD, req.Identifier[255]);

        Assert.True(FeverIpcProtocol.TryParseClientClassName("LHMW_FG_clientFGpma75_i2", out var gameId, out var inst));
        Assert.Equal("ma75", gameId);
        Assert.Equal(2, inst);
        Assert.False(FeverIpcProtocol.TryParseClientClassName("UnrelatedWindowClass", out _, out _));
    }),
    ("NetEaseSauthClient_ComputeClientSign_MatchesHmacSha256Vector", () =>
    {
        const string body = "{\"gameid\":\"ma75\"}";
        var actual = NetEaseSauthClient.ComputeClientSign("POST", "/ma75/sdk/uni_sauth", body);
        var expected = Convert.ToHexString(
            HMACSHA256.HashData(
                Encoding.UTF8.GetBytes(ChannelProtocolConstants.LogKey),
                Encoding.UTF8.GetBytes("POST/ma75/sdk/uni_sauth" + body)))
            .ToLowerInvariant();
        Assert.Equal(expected, actual);
    }),
    ("NetEaseSauthClient_BuildConfirmLoginPayload_Splits4399StateAndAccessToken", () =>
    {
        var input = new SauthExchangeInput(
            ChannelType.M4399,
            Uid: "998877",
            SauthSession: "state-xyz",
            PayloadToken: "access-token-abc");
        var dev = new SdkDeviceProfile { Udid = "0123456789abcdef", Imei = "123456789012345" };

        var form = NetEaseSauthClient.BuildConfirmLoginPayload(input, dev, "1.2.3.4", "4399com.998877");
        Assert.Equal("4399com", form["login_channel"]);
        Assert.Equal("3.16.0", form["sdk_version"]);
        Assert.Equal(Convert.ToBase64String(Encoding.UTF8.GetBytes("access-token-abc")), form["token"]);

        using var outer = JsonDocument.Parse(form["extra_unisdk_data"]);
        var sauthJsonBytes = Convert.FromBase64String(outer.RootElement.GetProperty("SAUTH_JSON").GetString()!);
        using var inner = JsonDocument.Parse(sauthJsonBytes);
        Assert.Equal("state-xyz", inner.RootElement.GetProperty("sessionid").GetString());
        Assert.Equal("4399com.998877", inner.RootElement.GetProperty("username").GetString());
    }),
    ("HuaweiChannelProvider_BindServiceTokenAndQrRender_AreValid", () =>
    {
        const string st = "ABCDEFGHIJKLMNOPQRST_EXTRA_TOKEN";
        var bound = HuaweiChannelProvider.BindServiceToken(st, ChannelProtocolConstants.HuaweiPackage);
        Assert.True(bound.StartsWith("ABCDEFGHIJKLMNOPQRST", StringComparison.Ordinal));
        Assert.Equal(20 + 64, bound.Length);

        var png = HuaweiChannelProvider.RenderQrPng("https://id1.cloud.huawei.com/test");
        Assert.True(png.Length > 100);
        Assert.Equal((byte)0x89, png[0]);
        Assert.Equal((byte)0x50, png[1]);
        Assert.Equal((byte)0x4E, png[2]);
        Assert.Equal((byte)0x47, png[3]);
    }),
    ("MyAppChannelProvider_CryptoAndExtraData_MatchWeChatAndQqSpecs", () =>
    {
        Assert.Equal(32, MyAppChannelProvider.ComputeYsdkSig("1700000000000").Length);
        Assert.True(MyAppChannelProvider.ComputeHash33("sample_qrsig") > 0);
        Assert.True(MyAppChannelProvider.ComputeQqCodeLoginDigest("1700000000", "{}").Length > 20);

        var wxExtra = MyAppChannelProvider.BuildExtraDataJson(new MyAppCredential
        {
            Platform = "wechat",
            OpenId = "oWx1",
            AccessToken = "atk1",
            Pf = "pf1",
            PfKey = "pfk1",
        });
        using var wxDoc = JsonDocument.Parse(wxExtra);
        Assert.Equal(8, wxDoc.RootElement.GetProperty("login_type").GetInt32());
        Assert.Equal("hy_gameid", wxDoc.RootElement.GetProperty("session_id").GetString());
        Assert.Equal("wc_actoken", wxDoc.RootElement.GetProperty("session_type").GetString());

        var qqExtra = MyAppChannelProvider.BuildExtraDataJson(new MyAppCredential
        {
            Platform = "qq",
            OpenId = "oQq1",
            AccessToken = "atk2",
            Pf = "pf2",
            PfKey = "pfk2",
        });
        using var qqDoc = JsonDocument.Parse(qqExtra);
        Assert.Equal(2, qqDoc.RootElement.GetProperty("login_type").GetInt32());
        Assert.Equal("openid", qqDoc.RootElement.GetProperty("session_id").GetString());
        Assert.Equal("kp_actoken", qqDoc.RootElement.GetProperty("session_type").GetString());
    }),
    ("BilibiliChannelProvider_ComputeSign_SortsKeysAndConcatenatesValuesOnly", () =>
    {
        Assert.Equal("833", BilibiliChannelProvider.GameId);
        Assert.True(BilibiliChannelProvider.LoginUrl.Contains("gameId=833", StringComparison.Ordinal));
        var sign = BilibiliChannelProvider.ComputeSign(new Dictionary<string, string>
        {
            ["is_gov_ver"] = "1",
            ["access_key"] = "mykey",
            ["game_id"] = BilibiliChannelProvider.GameId,
        });
        var expected = Convert.ToHexString(
            MD5.HashData(Encoding.UTF8.GetBytes("mykey8331" + BilibiliChannelProvider.AppKey)))
            .ToLowerInvariant();
        Assert.Equal(expected, sign);
    }),
    ("DeviceProfileService_M4399DeviceUdid_Has62CharsFormat", () =>
    {
        var dev = DeviceProfileService.CreateM4399DeviceProfile();
        Assert.Equal("pc-skylogin", dev.DeviceIdentifier);
        Assert.Equal(62, dev.Udid.Length);
    }),
    ("Vivo_Refresh_UsesSelectedSubaccountAndOnlyVivoCookies", () =>
    {
        var credential = new VivoCredential
        {
            SubOpenId = "fixture-sub", OpenToken = "fixture-old",
            Cookies =
            [
                new() { Name = "session", Value = "fixture-cookie", Domain = ".vivo.com.cn", Secure = true },
                new() { Name = "foreign", Value = "fixture-other", Domain = "vivo.com.cn.example" },
                new() { Name = "expired", Value = "fixture-expired", Domain = "joint.vivo.com.cn", Expires = DateTimeOffset.UnixEpoch },
            ],
        };
        using var http = new HttpClient(new ChannelFixtureHttpHandler(async (request, ct) =>
        {
            Assert.Equal("joint.vivo.com.cn", request.RequestUri!.Host);
            Assert.Equal("/h5/union/use", request.RequestUri.AbsolutePath);
            Assert.True(request.Headers.GetValues("Cookie").Single() == "session=fixture-cookie");
            Assert.True((await request.Content!.ReadAsStringAsync(ct))
                .Contains("subOpenId=fixture-sub&gamePackage=com.netease.sky.vivo", StringComparison.Ordinal));
            var response = FixtureJson(new { code = 0, data = "fixture-open" });
            response.Headers.TryAddWithoutValidation("Set-Cookie", "session=fixture-new; Path=/; Domain=.vivo.com.cn; Secure");
            return response;
        }));
        var account = Account(ChannelType.Vivo, credential.SubOpenId, "", credential);
        var result = new VivoChannelProvider(http).RefreshAsync(account, default).GetAwaiter().GetResult();
        Assert.True(result.SauthSession == "fixture-open" && result.PayloadToken == result.SauthSession);
        Assert.True(ChannelVaultService.DeserializeCredential<VivoCredential>(account)!.Cookies.Single().Value == "fixture-new");
        Assert.True(VivoChannelProvider.ProfileKey("../CON").All(char.IsAsciiHexDigit));
        Assert.False(VivoChannelProvider.ProfileKey("sub") == VivoChannelProvider.ProfileKey("SUB"));
    }),
    ("Phase2_BuildSauthAndConfirmLogin_MatchAdditionalChannelFields", () =>
    {
        var fixtures = new[]
        {
            (new SauthExchangeInput(ChannelType.Vivo, "uid", "open", "open"), "nearme_vivo", "4.7.2.0", "1", 22),
            (new SauthExchangeInput(ChannelType.Uc, "uid", "sid", "sid"), "uc_platform", "9.7.12.0", "1", 22),
            (new SauthExchangeInput(ChannelType.Honor, "uid", "union+token=", "union+token="), "honor_sdk", "2.0.17.301", "", -1),
        };
        var device = new SdkDeviceProfile { Udid = "fixture-device" };
        foreach (var (input, channel, sdk, access, age) in fixtures)
        {
            var sent = NetEaseSauthClient.BuildSauthMap(input, device, "192.0.2.1");
            Assert.Equal(channel, sent["login_channel"]);
            Assert.Equal(sdk, sent["sdk_version"]);
            Assert.Equal(access, sent.TryGetValue("get_access_token", out var value) ? (string)value : "");
            using var realname = JsonDocument.Parse((string)sent["realname"]);
            Assert.Equal(0, realname.RootElement.Number("realname_type"));
            Assert.Equal(age, realname.RootElement.TryGetProperty("age", out var a) ? a.GetInt32() : -1);
            if (input.Channel == ChannelType.Honor)
                Assert.Equal(0, realname.RootElement.GetProperty("duration").GetInt32());
            Assert.True((string)sent["sessionid"] == input.SauthSession);
            var confirm = NetEaseSauthClient.BuildConfirmLoginPayload(input, device, "192.0.2.1", "username+test", sent);
            Assert.Equal(channel, confirm["app_channel"]);
            Assert.Equal(channel, confirm["pay_channel"]);
            Assert.Equal("", confirm["extra_data"]);
            Assert.True(Encoding.UTF8.GetString(Convert.FromBase64String(confirm["token"])) == input.PayloadToken);
            using var extra = JsonDocument.Parse(confirm["extra_unisdk_data"]);
            using var nested = JsonDocument.Parse(Convert.FromBase64String(extra.RootElement.Text("SAUTH_JSON")));
            var fields = nested.RootElement;
            Assert.False(fields.TryGetProperty("username", out _));
            Assert.Equal(sent["client_login_sn"], fields.Text("client_login_sn"));
            Assert.True(fields.Text("sessionid") == input.SauthSession);
            var encoded = Encoding.UTF8.GetString(Convert.FromBase64String(extra.RootElement.Text("SAUTH_STR")));
            if (input.Channel == ChannelType.Honor)
            {
                Assert.True(encoded.Contains("sessionid=union%2Btoken%3D&", StringComparison.Ordinal));
                Assert.True(encoded.EndsWith("username=username%2Btest", StringComparison.Ordinal));
                Assert.False(fields.TryGetProperty("extra_data", out _));
                Assert.False(fields.TryGetProperty("get_access_token", out _));
            }
            else
            {
                Assert.Equal(JsonValueKind.Null, fields.Field("extra_data").ValueKind);
                Assert.True(encoded.Contains("extra_data=None", StringComparison.Ordinal));
            }
        }
    }),
    ("Phase2_UniSauth_HmacCoversExactWireBodyAndOneContentType", () =>
    {
        using var http = new HttpClient(new ChannelFixtureHttpHandler(async (request, ct) =>
        {
            Assert.Equal("/ma75/sdk/uni_sauth", request.RequestUri!.AbsolutePath);
            Assert.Equal(1, request.Content!.Headers.GetValues("Content-Type").Count());
            var wire = await request.Content.ReadAsStringAsync(ct);
            Assert.True(wire.Contains(@"fixture\/ticket", StringComparison.Ordinal));
            var sign = NetEaseSauthClient.ComputeClientSign("POST", request.RequestUri.PathAndQuery, wire);
            Assert.Equal(sign, request.Headers.GetValues("X-Client-Sign").Single());
            var data = Convert.ToBase64String(Encoding.UTF8.GetBytes("""{"username":"fixture-user"}"""));
            return FixtureJson(new { unisdk_login_json = data });
        }));
        var client = new NetEaseSauthClient(http);
        var input = new SauthExchangeInput(ChannelType.Vivo, "fixture", "fixture/ticket", "fixture/ticket");
        var result = client.RequestUniSauthAsync(input, new SdkDeviceProfile(), "192.0.2.1").GetAwaiter().GetResult();
        Assert.Equal("fixture-user", result.UserName);
        Assert.NotNull(result.SentFields);
    }),
    ("Uc_EnvelopeAndPassword_MatchSdkEncoding", () =>
    {
        using var rsa = RSA.Create(512);
        var publicKey = "5|" + Convert.ToBase64String(rsa.ExportSubjectPublicKeyInfo());
        var key = Enumerable.Range(0, 16).Select(i => (byte)i).ToArray();
        var iv = Enumerable.Range(16, 16).Select(i => (byte)i).ToArray();
        var raw = UcLoginSession.BuildEnvelope("""{"state":{"code":1}}""", publicKey, key, iv, 5);
        Assert.True(raw.Contains(@"\u003d", StringComparison.Ordinal));
        using var envelope = JsonDocument.Parse(raw);
        var root = envelope.RootElement;
        Assert.SequenceEqual(new[] { "i", "k", "d", "v" }, root.EnumerateObject().Select(field => field.Name));
        Assert.True(key.SequenceEqual(rsa.Decrypt(Convert.FromBase64String(root.Text("k")), RSAEncryptionPadding.Pkcs1)));
        Assert.True(iv.SequenceEqual(rsa.Decrypt(Convert.FromBase64String(root.Text("i")), RSAEncryptionPadding.Pkcs1)));
        var cipher = root.Text("d");
        Assert.Equal(1, UcLoginSession.OpenEnvelope(cipher, key, iv).Field("state").Number("code"));
        var wrapped = Convert.ToBase64String(Encoding.ASCII.GetBytes(cipher));
        Assert.Equal(1, UcLoginSession.OpenEnvelope(wrapped, key, iv).Field("state").Number("code"));
        var password = UcLoginSession.EncryptPassword("fake-password", publicKey);
        Assert.True(password.StartsWith("5|", StringComparison.Ordinal));
        Assert.True(Encoding.UTF8.GetString(rsa.Decrypt(Convert.FromBase64String(password[2..]), RSAEncryptionPadding.Pkcs1))
            == "41d8cd98f00b204e||fake-password");
        Assert.Throws<ChannelProtocolFailure>(() => UcLoginSession.EncryptPassword(new string('x', 40), publicKey));
    }),
    ("Uc_Login_MultiAccount214ReusesDeviceAndCompletesWithServiceTicket", () =>
    {
        using var directory = new TemporaryDirectoryFixture();
        var path = Path.Combine(directory.DirectoryPath, "channel-vault.dat");
        using var rsa = RSA.Create(512);
        var publicKey = "5|" + Convert.ToBase64String(rsa.ExportSubjectPublicKeyInfo());
        var requests = 0;
        using var http = new HttpClient(new ChannelFixtureHttpHandler((request, ct) =>
            UcFixtureResponse(request, rsa, (service, data) =>
            {
                requests++;
                if (service == "system.getSecurityKey") return (1, new { securityKey = publicKey, crcCode = "fixture-crc" });
                if (service == "si.apply") return (1, new { si = "fixture-si" });
                Assert.Equal("sdk-account.9game.cn", request.RequestUri!.Host);
                if (service == "unifiedAccount.sendSmsCode") return (1, new { });
                Assert.Equal("unifiedAccount.loginBySmsCode", service);
                Assert.Equal("86", data.Text("countryCode"));
                Assert.Equal(1, data.Number("loginType"));
                if (requests == 4)
                    return (214, new { serviceTicket = "fixture-select", accountList = new[] { new { accountId = "game-2" } } });
                Assert.True(data.Text("serviceTicket") == "fixture-select");
                Assert.Equal("game-2", data.Text("accountId"));
                return (1, new { SID = "fixture-sid", accountInfo = new { accountId = "game-2" }, timeout = 86400 });
            }, ct)));
        var provider = new UcChannelProvider(new ChannelVaultService(path), http, bootstrapKey: publicKey);
        var session = provider.StartAsync("10000000000", default).GetAwaiter().GetResult();
        session.SendSmsAsync(default).GetAwaiter().GetResult();
        var pending = session.LoginAsync(false, "123456", "", "", default).GetAwaiter().GetResult();
        Assert.Equal("game-2", pending.Choices.Single().Id);
        var login = session.LoginAsync(false, "123456", pending.ServiceTicket, "game-2", default).GetAwaiter().GetResult();
        var credential = ChannelVaultService.DeserializeCredential<UcCredential>(login.Account!)!;
        Assert.True(credential.Sid == "fixture-sid");
        var saved = new ChannelVaultService(path).GetOrCreateUcDeviceAsync("10000000000", default).GetAwaiter().GetResult();
        Assert.True(credential.Device.AndroidId == saved.AndroidId);
        Assert.Equal(5, requests);
    }),
    ("Uc_PasswordLogin_UsesMobilePasswordContract", () =>
    {
        using var directory = new TemporaryDirectoryFixture();
        using var rsa = RSA.Create(512);
        var publicKey = "5|" + Convert.ToBase64String(rsa.ExportSubjectPublicKeyInfo());
        using var http = new HttpClient(new ChannelFixtureHttpHandler((request, ct) =>
            UcFixtureResponse(request, rsa, (service, data) =>
            {
                if (service == "system.getSecurityKey") return (1, new { securityKey = publicKey });
                if (service == "si.apply") return (1, new { });
                Assert.Equal("unifiedAccount.loginByMobilePassword", service);
                Assert.Equal("86", data.Text("areaCode"));
                Assert.Equal(1, data.Number("encrypt"));
                Assert.Equal(2, data.Number("loginType"));
                Assert.Equal(JsonValueKind.False, data.Field("silent").ValueKind);
                Assert.True(data.Text("password").StartsWith("5|", StringComparison.Ordinal));
                Assert.Equal(JsonValueKind.Undefined, data.Field("countryCode").ValueKind);
                return (1, new { accountId = "fixture", sid = "fixture-sid" });
            }, ct)));
        var path = Path.Combine(directory.DirectoryPath, "channel-vault.dat");
        var provider = new UcChannelProvider(new ChannelVaultService(path), http, bootstrapKey: publicKey);
        var session = provider.StartAsync("10000000000", default).GetAwaiter().GetResult();
        var result = session.LoginAsync(true, "fixture-password", "", "", default).GetAwaiter().GetResult();
        Assert.NotNull(result.Account);
        Assert.False(result.Account!.CredentialJson.Contains("fixture-password", StringComparison.Ordinal));
    }),
    ("Uc_Rotate_PersistsReplacementBeforeReturningAndSerializesConcurrentUse", () =>
    {
        using var directory = new TemporaryDirectoryFixture();
        var path = Path.Combine(directory.DirectoryPath, "channel-vault.dat");
        var vault = new ChannelVaultService(path);
        using var rsa = RSA.Create(512);
        var publicKey = "5|" + Convert.ToBase64String(rsa.ExportSubjectPublicKeyInfo());
        var now = new DateTimeOffset(2026, 12, 8, 0, 0, 0, TimeSpan.Zero);
        var credential = new UcCredential
        {
            AccountId = "fixture", Sid = "fixture-old", RefreshToken = "fixture-prev", LastRotatedAt = now.AddHours(-12),
        };
        Assert.False(UcChannelProvider.ShouldRotate(credential, now.AddMilliseconds(-1)));
        Assert.True(UcChannelProvider.ShouldRotate(credential, now));
        var account = Account(ChannelType.Uc, "fixture", "", credential);
        vault.UpsertAccountAsync(account).GetAwaiter().GetResult();
        var rotations = 0;
        using var http = new HttpClient(new ChannelFixtureHttpHandler((request, ct) =>
            UcFixtureResponse(request, rsa, (route, data) =>
            {
                Assert.Equal("sdk.9game.cn", request.RequestUri!.Host);
                if (route == "system.getSecurityKey") return (1, new { securityKey = publicKey });
                if (route == "si.apply") return (1, new { });
                Assert.Equal("ucid.user.refreshLogin", route);
                Assert.True(data.Text("sid") == credential.Sid && data.Text("refreshToken") == credential.RefreshToken);
                rotations++;
                return (1, new { sid = "fixture-new", refreshToken = "fixture-next", timeout = 86400 });
            }, ct)));
        var provider = new UcChannelProvider(vault, http, new ChannelFixtureClock(now), publicKey);
        var result = Task.WhenAll(provider.PrepareAsync(account, default), provider.PrepareAsync(account, default))
            .GetAwaiter().GetResult();
        Assert.Equal(1, rotations);
        Assert.True(result.All(x => x.SauthSession == "fixture-new"));
        var reloaded = new ChannelVaultService(path).FindAccountByIdAsync(account.Id).GetAwaiter().GetResult();
        var persisted = ChannelVaultService.DeserializeCredential<UcCredential>(reloaded!)!;
        Assert.True(persisted.Sid == "fixture-new" && persisted.RefreshToken == "fixture-next");
        Assert.Equal(now, persisted.LastRotatedAt);
        Assert.Equal<DateTimeOffset?>(now.AddDays(1), persisted.ExpiresAt);
        var beforeFailure = File.ReadAllBytes(path);
        using var failedHttp = new HttpClient(new ChannelFixtureHttpHandler((_, _) => throw new HttpRequestException()));
        var nextDay = new UcChannelProvider(vault, failedHttp, new ChannelFixtureClock(now.AddDays(1)));
        Assert.Throws<HttpRequestException>(() => nextDay.PrepareAsync(account, default).GetAwaiter().GetResult());
        Assert.True(beforeFailure.SequenceEqual(File.ReadAllBytes(path)));
        Assert.Equal(ChannelAccountStatus.Valid, account.Status);
    }),
    ("Honor_Refresh_OnAggregateRejection_UsesBoundServiceToken", () =>
    {
        var calls = new List<string>();
        var credential = new HonorCredential
        {
            DeviceId = "fixture-device", AccountDeviceId = "fixture-qr-device", UserId = "fixture-parent",
            OpenId = "fixture-user", UnionToken = "fixture-old", ServiceToken = "fixture-service-token-long",
        };
        var account = Account(ChannelType.Honor, credential.OpenId, "", credential);
        using var http = new HttpClient(new ChannelFixtureHttpHandler(async (request, ct) =>
        {
            var route = request.RequestUri!.Segments[^1];
            calls.Add(route);
            var body = await request.Content!.ReadAsStringAsync(ct);
            Assert.Equal(1, request.Content.Headers.GetValues("Content-Type").Count());
            if (route == "configLogin") return FixtureJson(new { errorCode = 7001 });
            if (route == "config") return FixtureJson(new { errorCode = 0 });
            if (route == "silent_token")
            {
                var form = System.Web.HttpUtility.ParseQueryString(body);
                Assert.Equal("service_token", form["grant_type"]);
                Assert.True(form["service_token"] ==
                    "fixture-service-toked76884174de3937fdcad3c63af73988a2a1b4ff08d81383dfecc8aa002956896");
                Assert.Equal("104450825", form["client_id"]);
                return FixtureJson(new { code = "fixture-code", refreshToken = "fixture-rotated" });
            }
            Assert.Equal("login", route);
            using var payload = JsonDocument.Parse(body);
            Assert.True(payload.RootElement.Text("oauthCode") == "fixture-code");
            return FixtureJson(new { loginData = new { data = new { unionToken = new { openId = "fixture-user", token = "fixture-union" } } } });
        }));
        var input = new HonorChannelProvider(http).RefreshAsync(account, default).GetAwaiter().GetResult();
        Assert.SequenceEqual(new[] { "configLogin", "config", "silent_token", "login" }, calls);
        Assert.True(input.SauthSession == "fixture-union" && input.PayloadToken == input.SauthSession);
        var stored = ChannelVaultService.DeserializeCredential<HonorCredential>(account)!;
        Assert.True(stored.RefreshToken == "fixture-rotated" && stored.ServiceToken == credential.ServiceToken);
        Assert.Equal<DateTimeOffset?>(null, stored.ExpiresAt);
    }),
    ("Honor_AggregateSession_WithDifferentIdentity_RejectsWithoutMutation", () =>
    {
        var original = new HonorCredential { OpenId = "first", UnionToken = "fixture-before" };
        using var doc = JsonDocument.Parse("""{"loginData":{"data":{"unionToken":{"openId":"second","token":"fixture-after"}}}}""");
        Assert.Throws<ChannelProtocolFailure>(() => HonorChannelProvider.ApplyGameSession(original, doc.RootElement, DateTimeOffset.UtcNow));
        Assert.True(original.OpenId == "first" && original.UnionToken == "fixture-before");
        using var http = new HttpClient(new ChannelFixtureHttpHandler((_, _) => throw new HttpRequestException()));
        var account = Account(ChannelType.Honor, original.OpenId, "", original);
        Assert.Throws<HttpRequestException>(() => new HonorChannelProvider(http).RefreshAsync(account, default).GetAwaiter().GetResult());
        Assert.Equal(ChannelAccountStatus.Valid, account.Status);
    }),
    ("Phase2_Credentials_RoundTripThroughTemporaryDpapiVault", () =>
    {
        using var directory = new TemporaryDirectoryFixture();
        var path = Path.Combine(directory.DirectoryPath, "channel-vault.dat");
        const string marker = "fixture-secret-unique";
        var accounts = new[]
        {
            Account(ChannelType.Vivo, "vivo-fixture", "", new VivoCredential
            {
                SubOpenId = "vivo-fixture", OpenToken = marker,
                Cookies = [new() { Domain = ".vivo.com.cn", Name = "fixture", Value = marker }],
            }),
            Account(ChannelType.Uc, "uc-fixture", "", new UcCredential { AccountId = "uc-fixture", Sid = marker, RefreshToken = marker }),
            Account(ChannelType.Honor, "honor-fixture", "", new HonorCredential
            {
                OpenId = "honor-fixture", UnionToken = marker, ServiceToken = marker, RefreshToken = marker,
            }),
        };
        var vault = new ChannelVaultService(path);
        foreach (var account in accounts) vault.UpsertAccountAsync(account).GetAwaiter().GetResult();
        Assert.False(Encoding.UTF8.GetString(File.ReadAllBytes(path)).Contains(marker, StringComparison.Ordinal));
        var restored = new ChannelVaultService(path).GetAccountsAsync().GetAwaiter().GetResult();
        Assert.Equal(accounts.Length, restored.Count);
        foreach (var account in accounts)
        {
            var saved = restored.Single(item => item.Id == account.Id);
            Assert.Equal(account.Channel, saved.Channel);
            Assert.True(account.CredentialJson == saved.CredentialJson);
        }
    }),
    ("ChannelVaultService_DpapiRoundTrip_EncryptsOnDisk", () =>
    {
        using var fixture = new TemporaryDirectoryFixture();
        var vaultPath = Path.Combine(fixture.DirectoryPath, "vault.dat");
        var vault = new ChannelVaultService(vaultPath);
        const string secretToken = "SUPER_SECRET_SERVICE_TOKEN_987654";

        var saved = vault.UpsertAccountAsync(new ChannelAccount
        {
            Channel = ChannelType.Huawei,
            DisplayName = "测试华为号",
            UserId = "hw_1001",
            CredentialJson = ChannelVaultService.SerializeCredential(new HuaweiCredential
            {
                ServiceToken = secretToken,
                UserId = "hw_1001",
            }),
        }).GetAwaiter().GetResult();

        var rawBytes = File.ReadAllBytes(vaultPath);
        var rawText = Encoding.UTF8.GetString(rawBytes);
        Assert.False(rawText.Contains(secretToken, StringComparison.Ordinal));

        var reader = new ChannelVaultService(vaultPath);
        var loaded = reader.FindAccountByIdAsync(saved.Id).GetAwaiter().GetResult();
        Assert.True(loaded != null);
        var cred = ChannelVaultService.DeserializeCredential<HuaweiCredential>(loaded!);
        Assert.Equal(secretToken, cred!.ServiceToken);
    }),
    ("NetEaseSauthClient_ExtractNonSecretErrorSummary_DecodesRealNameDebugMessage", () =>
    {
        var debugPayload = Convert.ToBase64String(
            Encoding.UTF8.GetBytes("""{"requestId":"abc","code":500055,"message":"不支持未实名账户"}"""));
        var raw = $$"""{"code":401,"subcode":0,"status":"auth fail","debug_message":"{{debugPayload}}"}""";
        using var doc = JsonDocument.Parse(raw);
        var summary = NetEaseSauthClient.ExtractNonSecretErrorSummary(doc.RootElement);
        Assert.True(summary.Contains("不支持未实名账户", StringComparison.Ordinal));
        Assert.True(summary.Contains("code=500055", StringComparison.Ordinal));

        var formatted = NetEaseSauthClient.FormatRejectionMessage(summary);
        Assert.True(formatted.Contains("尚未完成实名认证", StringComparison.Ordinal));
        Assert.True(formatted.Contains("不支持未实名账户", StringComparison.Ordinal));
    }),

    ("Cli_VersionAndEmptyList_FollowPublicContract", () =>
    {
        using var temp = new TemporaryDirectoryFixture();
        var path = Path.Combine(temp.DirectoryPath, "fixture.dat");
        var version = InvokeCli(null, "version", "--json");
        Assert.Equal(0, version.ExitCode);
        using var metadata = JsonDocument.Parse(version.Lines.Single());
        Assert.Equal(1, metadata.RootElement.Number("protocolVersion"));
        Assert.Equal("1.0.1", metadata.RootElement.Text("version"));
        Assert.Equal("GPL-3.0-or-later", metadata.RootElement.Text("license"));
        Assert.Equal(JsonValueKind.True, metadata.RootElement.Field("brokerAvailable").ValueKind);
        Assert.SequenceEqual(new[] { "huawei", "myapp-wechat", "myapp-qq", "bilibili", "m4399", "vivo", "uc", "honor" },
            metadata.RootElement.Field("channels").EnumerateArray().Select(x => x.GetString()!));
        var list = InvokeCli(null, "accounts", "list", "--vault", path, "--json");
        Assert.Equal(0, list.ExitCode);
        using var accounts = JsonDocument.Parse(list.Lines.Single());
        Assert.Equal(0, accounts.RootElement.Field("accounts").GetArrayLength());
        Assert.False(File.Exists(path));
    }),
    ("Cli_WebComplete_SavesSyntheticCredentialsAndListsOnlyPublicFields", () =>
    {
        using var temp = new TemporaryDirectoryFixture();
        var path = Path.Combine(temp.DirectoryPath, "fixture.dat");
        var response = InvokeCli("""{"uid":"fixture-user","name":"测试账号","token":"fixture-private-value"}""",
            "login", "web-complete", "--channel", "vivo", "--vault", path, "--json");
        Assert.Equal(0, response.ExitCode);
        Assert.False(response.Lines.Single().Contains("fixture-private-value", StringComparison.Ordinal));
        using var done = JsonDocument.Parse(response.Lines.Single());
        Assert.Equal("done", done.RootElement.Text("event"));
        var id = done.RootElement.Field("account").Text("id");
        var list = InvokeCli(null, "accounts", "list", "--vault", path, "--json");
        Assert.Equal(0, list.ExitCode);
        Assert.False(list.Lines.Single().Contains("fixture-private-value", StringComparison.Ordinal));
        using var accounts = JsonDocument.Parse(list.Lines.Single());
        var item = accounts.RootElement.Field("accounts")[0];
        Assert.Equal(id, item.Text("id"));
        Assert.Equal("测试账号", item.Text("displayName"));
        Assert.False(item.TryGetProperty("credentialJson", out _));
        var config = InvokeCli(null, "login", "web-config", "--channel", "vivo", "--account-id", id, "--vault", path, "--json");
        Assert.Equal(0, config.ExitCode);
        using var web = JsonDocument.Parse(config.Lines.Single());
        Assert.Equal(64, web.RootElement.Text("profileKey").Length);
        Assert.Equal(done.RootElement.Text("profileKey"), web.RootElement.Text("profileKey"));
        Assert.Equal(JsonValueKind.False, web.RootElement.Field("clearBrowsingData").ValueKind);
        Assert.Equal(0, InvokeCli(null, "accounts", "delete", "--id", id, "--vault", path, "--json").ExitCode);
    }),
    ("Cli_UcInvalidInput_AllowsRetryAndCancellation", () =>
    {
        using var temp = new TemporaryDirectoryFixture();
        var path = Path.Combine(temp.DirectoryPath, "fixture.dat");
        var result = InvokeCli("""
            {"cmd":"send_sms","phone":"not-a-number"}
            {"cmd":"choose","accountId":"unknown"}
            {"cmd":"cancel"}
            """, "login", "uc", "--vault", path, "--json");
        Assert.Equal(0, result.ExitCode);
        Assert.Equal(2, result.Lines.Length);
        foreach (var line in result.Lines)
        {
            using var doc = JsonDocument.Parse(line);
            Assert.Equal("error", doc.RootElement.Text("event"));
        }
        Assert.False(File.Exists(path));
    }),
    ("Cli_Import_ReencryptsAndPreservesSupportedAccountIds", () =>
    {
        using var temp = new TemporaryDirectoryFixture();
        var source = Path.Combine(temp.DirectoryPath, "source.dat");
        var path = Path.Combine(temp.DirectoryPath, "target.dat");
        const string context = "fixture-dpapi-entropy";
        var data = Encoding.UTF8.GetBytes("""
            {"Accounts":[{"Id":"bound-id","UserId":"fixture-user","Channel":"Honor","CredentialJson":"fixture-account-secret"},
            {"Id":"obsolete","UserId":"fixture-retired","Channel":"RetiredChannel"}]}
            """);
        File.WriteAllBytes(source, ProtectedData.Protect(data, Encoding.UTF8.GetBytes(context), DataProtectionScope.CurrentUser));
        var args = new[] { "accounts", "import", "--source", source, "--source-entropy", context, "--vault", path, "--json" };
        var result = InvokeCli(null, args);
        Assert.Equal(0, result.ExitCode);
        using var first = JsonDocument.Parse(result.Lines.Single());
        Assert.Equal(1, first.RootElement.Number("imported"));
        var account = new ChannelVaultService(path).GetAccountsAsync().GetAwaiter().GetResult().Single();
        Assert.Equal("bound-id", account.Id);
        Assert.False(Encoding.UTF8.GetString(File.ReadAllBytes(path)).Contains("fixture-account-secret", StringComparison.Ordinal));
        using var second = JsonDocument.Parse(InvokeCli(null, args).Lines.Single());
        Assert.Equal(0, second.RootElement.Number("imported"));
    }),
    ("Vault_SeparateInstances_DoNotLoseConcurrentWrites", () =>
    {
        using var temp = new TemporaryDirectoryFixture();
        var path = Path.Combine(temp.DirectoryPath, "fixture.dat");
        var writes = Enumerable.Range(0, 12).Select(i =>
            new ChannelVaultService(path).UpsertAccountAsync(new ChannelAccount { UserId = $"fixture-{i}" }));
        Task.WhenAll(writes).GetAwaiter().GetResult();
        Assert.Equal(12, new ChannelVaultService(path).GetAccountsAsync().GetAwaiter().GetResult().Count);
    }),
    ("NetEaseSauthClient_DebugSummary_RedactsUnknownServerText", () =>
    {
        var debug = Convert.ToBase64String(Encoding.UTF8.GetBytes("""{"message":"fixture-secret","code":500055}"""));
        using var doc = JsonDocument.Parse(JsonSerializer.Serialize(new { debug_message = debug, error = "fixture-secret" }));
        var summary = NetEaseSauthClient.ExtractNonSecretErrorSummary(doc.RootElement);
        Assert.True(summary.Contains("500055", StringComparison.Ordinal));
        Assert.False(summary.Contains("fixture-secret", StringComparison.Ordinal));
        Assert.True(NetEaseSauthClient.FormatRejectionMessage(summary).Contains("实名认证", StringComparison.Ordinal));
    }),

};
var fail = 0;
foreach (var (name, test) in tests)
{
    try { test(); Console.WriteLine("PASS " + name); }
    catch (Exception ex) { fail++; Console.WriteLine("FAIL " + name + " (" + ex.GetType().Name + ")"); }
}
Console.WriteLine($"{tests.Length - fail}/{tests.Length} passed");
return fail == 0 ? 0 : 1;

static (int ExitCode, string[] Lines) InvokeCli(string? input, params string[] args)
{
    var root = new DirectoryInfo(AppContext.BaseDirectory);
    while (!File.Exists(Path.Combine(root.FullName, "SkyChannelLogin.sln")))
        root = root.Parent ?? throw new InvalidOperationException();
    var configuration = new DirectoryInfo(AppContext.BaseDirectory).Parent!.Parent!.Name;
    var executable = Path.Combine(root.FullName, "src", "SkyChannelLogin", "bin", configuration,
        "net10.0-windows10.0.26100.0", "win-x64", "sky-channel-login.exe");
    var start = new ProcessStartInfo(executable)
    {
        RedirectStandardInput = true, RedirectStandardOutput = true, RedirectStandardError = true,
        StandardInputEncoding = new UTF8Encoding(false), StandardOutputEncoding = Encoding.UTF8,
        CreateNoWindow = true, UseShellExecute = false,
    };
    foreach (var arg in args) start.ArgumentList.Add(arg);
    using var process = Process.Start(start) ?? throw new InvalidOperationException();
    var output = process.StandardOutput.ReadToEndAsync();
    var errors = process.StandardError.ReadToEndAsync();
    if (input != null) process.StandardInput.WriteLine(input);
    process.StandardInput.Close();
    if (!process.WaitForExit(15000)) throw new TimeoutException();
    Assert.True(string.IsNullOrWhiteSpace(errors.GetAwaiter().GetResult()));
    return (process.ExitCode, output.GetAwaiter().GetResult().Split('\n', StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries));
}

static HttpResponseMessage FixtureJson(object response) => new(HttpStatusCode.OK)
{
    Content = new StringContent(JsonSerializer.Serialize(response), Encoding.UTF8, "application/json"),
};

static async Task<HttpResponseMessage> UcFixtureResponse(HttpRequestMessage request, RSA rsa,
    Func<string, JsonElement, (int Code, object Data)> callback, CancellationToken ct)
{
    Assert.Equal("https", request.RequestUri!.Scheme);
    Assert.Equal("?ver=0&df=adat&os=android", request.RequestUri.Query);
    Assert.Equal("application/x-www-form-urlencoded", request.Content!.Headers.GetValues("Content-Type").Single());
    using var doc = JsonDocument.Parse(await request.Content.ReadAsStringAsync(ct));
    var envelope = doc.RootElement;
    var service = request.RequestUri.Segments[^1];
    Assert.Equal(service == "system.getSecurityKey" ? 1 : 5, envelope.Number("v"));
    var key = rsa.Decrypt(Convert.FromBase64String(envelope.Text("k")), RSAEncryptionPadding.Pkcs1);
    var iv = rsa.Decrypt(Convert.FromBase64String(envelope.Text("i")), RSAEncryptionPadding.Pkcs1);
    var body = UcLoginSession.OpenEnvelope(envelope.Text("d"), key, iv);
    Assert.Equal(service, body.Text("service"));
    var game = body.Field("game");
    Assert.Equal(918836, game.Number("gameId"));
    Assert.Equal(412659, game.Number("versionCode"));
    Assert.Equal("0.16.5", game.Text("versionName"));
    var (code, data) = callback(service, body.Field("data"));
    using var aes = Aes.Create();
    aes.Key = key;
    var encrypted = Convert.ToBase64String(aes.EncryptCbc(JsonSerializer.SerializeToUtf8Bytes(new { state = new { code }, data }), iv));
    return FixtureJson(new { c = 1, d = encrypted });
}


internal sealed class TemporaryDirectoryFixture : IDisposable
{
    public TemporaryDirectoryFixture()
    {
        DirectoryPath = Path.Combine(Path.GetTempPath(), "SkyChannelLoginTests", Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(DirectoryPath);
    }

    public string DirectoryPath { get; }

    public void Dispose()
    {
        if (Directory.Exists(DirectoryPath))
        {
            Directory.Delete(DirectoryPath, recursive: true);
        }
    }
}


internal sealed class ChannelFixtureClock(DateTimeOffset now) : TimeProvider
{
    public override DateTimeOffset GetUtcNow() => now;
}

internal sealed class ChannelFixtureHttpHandler(Func<HttpRequestMessage, CancellationToken, Task<HttpResponseMessage>> send)
    : HttpMessageHandler
{
    protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct) => send(request, ct);
}

internal static class Assert
{
    public static void True(bool actual)
    {
        if (!actual)
        {
            throw new Exception("Expected true.");
        }
    }

    public static void False(bool actual)
    {
        if (actual)
        {
            throw new Exception("Expected false.");
        }
    }

    public static void Equal<T>(T expected, T actual)
    {
        if (!EqualityComparer<T>.Default.Equals(expected, actual))
        {
            throw new Exception($"Expected '{expected}', got '{actual}'.");
        }
    }

    public static void SequenceEqual<T>(IEnumerable<T> expected, IEnumerable<T> actual)
    {
        var expectedArray = expected.ToArray();
        var actualArray = actual.ToArray();
        if (!expectedArray.SequenceEqual(actualArray))
        {
            throw new Exception($"Expected sequence '{string.Join(", ", expectedArray)}', got '{string.Join(", ", actualArray)}'.");
        }
    }

    public static void Throws<TException>(Action action)
        where TException : Exception
    {
        try
        {
            action();
        }
        catch (TException)
        {
            return;
        }

        throw new Exception($"Expected exception '{typeof(TException).Name}'.");
    }

    public static void NotNull<T>(T? actual)
    {
        if (actual == null)
        {
            throw new Exception("Expected non-null value.");
        }
    }
}
