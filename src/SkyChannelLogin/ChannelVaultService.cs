using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using SkyChannelLogin.Models;

namespace SkyChannelLogin;

public sealed class ChannelVaultService
{
    private static readonly byte[] Entropy = Encoding.UTF8.GetBytes("sky-channel-login.vault.v1");
    private static readonly JsonSerializerOptions JsonOptions = new() { PropertyNameCaseInsensitive = true };

    public static string DataDirectory => Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "sky-channel-login");

    public ChannelVaultService(string? vaultPath = null) =>
        VaultPath = Path.GetFullPath(vaultPath ?? Path.Combine(DataDirectory, "vault.dat"));

    public string VaultPath { get; }

    public async Task<ChannelVaultData> LoadAsync(CancellationToken ct = default)
    {
        using var held = await AcquireLeaseAsync("vault", ct);
        return await ReadAsync(ct);
    }

    public async Task SaveAsync(ChannelVaultData data, CancellationToken ct = default)
    {
        using var held = await AcquireLeaseAsync("vault", ct);
        await WriteAsync(data, ct);
    }

    internal async Task<T> UpdateAsync<T>(Func<ChannelVaultData, (T Result, bool Save)> change, CancellationToken ct)
    {
        using var held = await AcquireLeaseAsync("vault", ct);
        var data = await ReadAsync(ct);
        var (result, save) = change(data);
        if (save) await WriteAsync(data, ct);
        return result;
    }

    internal async Task<FileStream> AcquireLeaseAsync(string resource, CancellationToken ct)
    {
        Directory.CreateDirectory(Path.GetDirectoryName(VaultPath)!);
        var key = Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(resource.ToUpperInvariant())));
        var lockPath = VaultPath + "." + key[..24] + ".lock";
        while (true)
        {
            ct.ThrowIfCancellationRequested();
            try
            {
                return new FileStream(lockPath, FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.None);
            }
            catch (IOException ex) when ((ex.HResult & 0xffff) is 32 or 33)
            {
                await Task.Delay(40, ct);
            }
        }
    }

    public async Task<IReadOnlyList<ChannelAccount>> GetAccountsAsync(CancellationToken ct = default) =>
        (await LoadAsync(ct)).Accounts;

    public async Task<ChannelAccount?> FindAccountByIdAsync(string id, CancellationToken ct = default) =>
        (await LoadAsync(ct)).Accounts.Find(a => string.Equals(a.Id, id, StringComparison.OrdinalIgnoreCase));

    public Task<ChannelAccount> UpsertAccountAsync(ChannelAccount account, CancellationToken ct = default) =>
        UpdateAsync(data => (Upsert(data, account), true), ct);

    private static ChannelAccount Upsert(ChannelVaultData data, ChannelAccount account)
    {
        var index = data.Accounts.FindIndex(item => string.Equals(item.Id, account.Id, StringComparison.OrdinalIgnoreCase) ||
            (item.Channel == account.Channel && item.UserId == account.UserId));
        if (index < 0)
        {
            data.Accounts.Add(account);
        }
        else
        {
            var current = data.Accounts[index];
            account.Id = current.Id;
            account.CreatedAt = current.CreatedAt;
            if (string.IsNullOrWhiteSpace(account.DisplayName)) account.DisplayName = current.DisplayName;
            data.Accounts[index] = account;
        }
        return account;
    }

    public async Task<bool> DeleteAccountAsync(string id, CancellationToken ct = default)
    {
        using var held = await AcquireLeaseAsync("account:" + id, ct);
        return await UpdateAsync(data =>
        {
            var removed = data.Accounts.RemoveAll(item => string.Equals(item.Id, id, StringComparison.OrdinalIgnoreCase)) > 0;
            return (removed, removed);
        }, ct);
    }

    internal Task<UcDeviceProfile> GetOrCreateUcDeviceAsync(string phone, CancellationToken ct) =>
        UpdateAsync(data =>
        {
            var key = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(phone)));
            if (data.UcDevices.TryGetValue(key, out var saved)) return (saved, false);
            var profile = new UcDeviceProfile
            {
                AndroidId = DeviceProfileService.RandomHexLower(8),
                InstallUuid = Guid.NewGuid().ToString(),
                Oaid = Guid.NewGuid().ToString(),
                InstalledAt = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds(),
            };
            data.UcDevices.Add(key, profile);
            return (profile, true);
        }, ct);

    internal async Task<int> ImportAsync(string source, string sourceEntropy, CancellationToken ct)
    {
        var blob = await File.ReadAllBytesAsync(source, ct);
        var plain = ProtectedData.Unprotect(blob, Encoding.UTF8.GetBytes(sourceEntropy), DataProtectionScope.CurrentUser);
        ChannelVaultData imported;
        try
        {
            var root = JsonNode.Parse(plain) ?? throw new InvalidDataException();
            if (root["Accounts"] is not JsonArray accounts) throw new InvalidDataException();
            for (var index = accounts.Count - 1; index >= 0; index--)
            {
                var name = accounts[index]?["Channel"]?.GetValue<string>();
                if (!Enum.TryParse<ChannelType>(name, out var channel) || !Enum.IsDefined(channel)) accounts.RemoveAt(index);
            }
            imported = root.Deserialize<ChannelVaultData>(JsonOptions) ?? throw new InvalidDataException();
        }
        finally { CryptographicOperations.ZeroMemory(plain); }

        return await UpdateAsync(data =>
        {
            // Import only into a new vault so local edits and intentional deletions are respected.
            if (File.Exists(VaultPath)) return (0, false);
            data.Accounts = imported.Accounts;
            data.SdkDevice = imported.SdkDevice;
            data.HuaweiDevice = imported.HuaweiDevice;
            data.M4399Device = imported.M4399Device;
            data.MpayDevice = imported.MpayDevice;
            data.UcDevices = imported.UcDevices;
            return (data.Accounts.Count, true);
        }, ct);
    }

    private async Task<ChannelVaultData> ReadAsync(CancellationToken ct)
    {
        if (!File.Exists(VaultPath)) return new();
        var encrypted = await File.ReadAllBytesAsync(VaultPath, ct);
        var bytes = ProtectedData.Unprotect(encrypted, Entropy, DataProtectionScope.CurrentUser);
        try { return JsonSerializer.Deserialize<ChannelVaultData>(bytes, JsonOptions) ?? throw new InvalidDataException(); }
        finally { CryptographicOperations.ZeroMemory(bytes); }
    }

    private async Task WriteAsync(ChannelVaultData data, CancellationToken ct)
    {
        var plain = JsonSerializer.SerializeToUtf8Bytes(data, JsonOptions);
        byte[] encrypted;
        try { encrypted = ProtectedData.Protect(plain, Entropy, DataProtectionScope.CurrentUser); }
        finally { CryptographicOperations.ZeroMemory(plain); }
        var temp = VaultPath + "." + Guid.NewGuid().ToString("N") + ".tmp";
        try
        {
            await File.WriteAllBytesAsync(temp, encrypted, ct);
            File.Move(temp, VaultPath, overwrite: true);
        }
        finally { File.Delete(temp); }
    }

    public static T? DeserializeCredential<T>(ChannelAccount account) where T : class =>
        JsonSerializer.Deserialize<T>(account.CredentialJson, JsonOptions);

    public static string SerializeCredential<T>(T credential) where T : class =>
        JsonSerializer.Serialize(credential, JsonOptions);
}
