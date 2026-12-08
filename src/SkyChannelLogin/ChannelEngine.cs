using System.Diagnostics;
using System.Text.Json;
using SkyChannelLogin.Models;
using SkyChannelLogin.Providers;

namespace SkyChannelLogin;

internal sealed record OperationResult(bool Ok, string Message, bool CredentialExpired = false, PublicAccount? Account = null);

internal sealed partial class ChannelEngine
{
    internal const string BrokerName = "sky-channel-broker.exe";
    internal static string BrokerPath => Path.Combine(AppContext.BaseDirectory, BrokerName);
    private readonly DeviceProfileService _deviceProfiles;
    private readonly NetEaseSauthClient _sauthClient = new();
    private readonly MpayTicketClient _mpayClient;
    private readonly HuaweiChannelProvider _huawei;
    private readonly MyAppChannelProvider _myApp = new();
    private readonly BilibiliChannelProvider _bilibili = new();
    private readonly M4399ChannelProvider _m4399;
    private readonly VivoChannelProvider Vivo = new();
    private readonly UcChannelProvider Uc;
    private readonly HonorChannelProvider Honor = new();
    private readonly ChannelVaultService _vault;

    internal ChannelEngine(ChannelVaultService vault)
    {
        _vault = vault;
        _deviceProfiles = new DeviceProfileService(vault);
        _huawei = new HuaweiChannelProvider(_deviceProfiles);
        _m4399 = new M4399ChannelProvider(_deviceProfiles);
        _mpayClient = new MpayTicketClient(_deviceProfiles);
        Uc = new UcChannelProvider(vault);
    }

    internal async Task<OperationResult> VerifyAsync(string id, CancellationToken ct) =>
        await WithAccountAsync(id, async account =>
        {
            var input = await PrepareAndSaveInputAsync(account, ct);
            if (ChannelProtocolConstants.IsPhase2(account.Channel))
            {
                var device = await _deviceProfiles.GetOrCreateSdkDeviceAsync(ct);
                await _sauthClient.RequestUniSauthAsync(input, device, await _sauthClient.GetOutboundIpAsync(ct), ct);
            }
            var warning = RealNameWarning(account);
            account.Status = ChannelAccountStatus.Valid;
            account.LastVerifiedAt = DateTimeOffset.UtcNow;
            account.StatusNote = warning ?? "凭证验证通过";
            return new OperationResult(warning == null, account.StatusNote, Account: PublicAccount.From(account));
        }, ct);

    internal async Task<OperationResult> PrepareTicketAsync(string id, string skyExe, string output, CancellationToken ct)
    {
        skyExe = RequireFile(skyExe, "未找到 Sky.exe，请检查游戏路径。");
        output = Path.GetFullPath(output);
        if (File.Exists(output) || Directory.Exists(output) || !Directory.Exists(Path.GetDirectoryName(output)))
            throw new CliException("invalid_path", "请指定存在目录下尚未创建的票据文件。");
        BrokerTicketPayload? handoff = null;
        var operation = await WithAccountAsync(id, async account =>
        {
            var input = await PrepareAndSaveInputAsync(account, ct);
            var warning = RealNameWarning(account);
            if (warning != null) return new OperationResult(false, warning, Account: PublicAccount.From(account));
            var device = await _deviceProfiles.GetOrCreateSdkDeviceAsync(ct);
            var ip = await _sauthClient.GetOutboundIpAsync(ct);
            UniSauthResult result;
            try { result = await _sauthClient.RequestUniSauthAsync(input, device, ip, ct); }
            catch (InvalidOperationException) when (account.Channel == ChannelType.M4399 && !ct.IsCancellationRequested)
            {
                input = await PrepareAndSaveInputAsync(account, ct);
                result = await _sauthClient.RequestUniSauthAsync(input, device, ip, ct);
            }
            var payload = NetEaseSauthClient.BuildConfirmLoginPayload(input, device, ip, result.UserName, result.SentFields);
            var ticket = await _mpayClient.ExchangeChannelTicketAsync(payload, skyExe, ct);
            handoff = new BrokerTicketPayload
            {
                SkyExePath = skyExe, Ticket = ticket,
                LoginChannel = ChannelProtocolConstants.Op14ChannelForThirdParty,
                ExpiresAtUnix = DateTimeOffset.UtcNow.AddSeconds(90).ToUnixTimeSeconds(),
                Nonce = DeviceProfileService.RandomHexLower(16),
            };
            account.Status = ChannelAccountStatus.Valid;
            account.LastVerifiedAt = DateTimeOffset.UtcNow;
            account.StatusNote = "最近一次直登换票成功";
            return new OperationResult(true, "游戏票据已准备。", Account: PublicAccount.From(account));
        }, ct);
        if (operation.Ok && handoff != null)
        {
            await using var stream = new FileStream(output, FileMode.CreateNew, FileAccess.Write, FileShare.None);
            try { await JsonSerializer.SerializeAsync(stream, handoff, cancellationToken: ct); }
            catch { stream.Close(); File.Delete(output); throw; }
        }
        return operation;
    }

    internal async Task<OperationResult> LaunchAsync(string id, string skyExe, string? sandbox, string? sandboxie, CancellationToken ct)
    {
        var broker = RequireFile(BrokerPath, "未找到同目录的渠道启动代理。");
        if ((sandbox == null) != (sandboxie == null))
            throw new CliException("invalid_arguments", "沙箱名称与 Sandboxie Start.exe 路径必须同时提供。");
        if (sandbox != null)
        {
            if (sandbox.Length is 0 or > 64 || !sandbox.All(c => char.IsAsciiLetterOrDigit(c) || c == '_'))
                throw new CliException("invalid_arguments", "沙箱名称无效。");
            sandboxie = RequireFile(sandboxie!, "未找到 Sandboxie Start.exe。");
        }
        var dir = Path.Combine(Path.GetDirectoryName(_vault.VaultPath)!, "tickets");
        Directory.CreateDirectory(dir);
        foreach (var old in Directory.EnumerateFiles(dir, "t-*.json"))
            if (File.GetLastWriteTimeUtc(old) < DateTime.UtcNow.AddMinutes(-2)) TryDelete(old);
        var path = Path.Combine(dir, "t-" + Guid.NewGuid().ToString("N") + ".json");
        var started = false;
        try
        {
            var result = await PrepareTicketAsync(id, skyExe, path, ct);
            if (!result.Ok) return result;
            ct.ThrowIfCancellationRequested();
            var command = new ProcessStartInfo(sandboxie ?? broker)
            {
                WorkingDirectory = AppContext.BaseDirectory, UseShellExecute = false, CreateNoWindow = true,
            };
            if (sandboxie != null)
            {
                command.ArgumentList.Add("/box:" + sandbox);
                command.ArgumentList.Add(broker);
            }
            command.ArgumentList.Add("--ticket-file");
            command.ArgumentList.Add(path);
            using var process = Process.Start(command);
            started = process != null;
            return result with { Ok = started, Message = started ? "已提交渠道服启动请求。" : "无法启动渠道代理。" };
        }
        finally { if (!started) TryDelete(path); }
    }

    private async Task<SauthExchangeInput> PrepareAndSaveInputAsync(ChannelAccount account, CancellationToken ct)
    {
        var before = account.CredentialJson;
        var input = await PrepareSauthInputAsync(account, ct);
        // UC persists its one-use replacement before returning.
        if (account.Channel != ChannelType.Uc && !string.Equals(before, account.CredentialJson, StringComparison.Ordinal))
            await _vault.UpsertAccountAsync(account, CancellationToken.None);
        return input;
    }

    private async Task<OperationResult> WithAccountAsync(string id, Func<ChannelAccount, Task<OperationResult>> operation, CancellationToken ct)
    {
        using var held = await _vault.AcquireLeaseAsync("account:" + id, ct);
        var account = await _vault.FindAccountByIdAsync(id, ct) ?? throw new CliException("not_found", "找不到渠道账号。");
        OperationResult result;
        try { result = await operation(account); }
        catch (Exception error) when (!ct.IsCancellationRequested)
        {
            var expired = error is ChannelProtocolFailure { Expired: true } ||
                error is InvalidOperationException && (error.Message.Contains("已失效", StringComparison.Ordinal) ||
                    error.Message.Contains("已过期", StringComparison.Ordinal));
            if (expired) account.Status = ChannelAccountStatus.Expired;
            account.StatusNote = ErrorMessage(error);
            result = new(false, account.StatusNote, expired, PublicAccount.From(account));
        }
        await _vault.UpsertAccountAsync(account, ct);
        return result;
    }

    internal static string ErrorMessage(Exception error) => error switch
    {
        CliException known => known.Message,
        ChannelProtocolFailure protocol => Messages.Get(protocol.Message),
        HttpRequestException or TaskCanceledException or TimeoutException => "连接渠道服务器失败，请稍后重试。",
        InvalidOperationException invalid when invalid.Message.Contains("实名认证", StringComparison.Ordinal) =>
            "该渠道账号尚未完成实名认证，请先在对应渠道完成实名后再试。",
        InvalidOperationException invalid when invalid.Message.Contains("已失效", StringComparison.Ordinal) ||
            invalid.Message.Contains("已过期", StringComparison.Ordinal) => "渠道凭证已失效，请重新登录。",
        _ => "渠道操作失败，请检查参数或稍后重试。",
    };

    private static string? RealNameWarning(ChannelAccount account) =>
        account.Channel == ChannelType.Bilibili &&
        ChannelVaultService.DeserializeCredential<BilibiliCredential>(account)?.IsRealNameVerified == false
            ? "该 B站账号尚未完成实名认证，请先在 B站完成实名后再启动游戏。" : null;

    private static string RequireFile(string path, string message) =>
        File.Exists(path) ? Path.GetFullPath(path) : throw new CliException("invalid_path", message);

    private static void TryDelete(string file)
    {
        try { File.Delete(file); }
        catch (IOException) { }
        catch (UnauthorizedAccessException) { }
    }
}
