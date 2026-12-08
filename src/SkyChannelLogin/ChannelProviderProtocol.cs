using System.Globalization;
using System.Net;
using System.Text;
using System.Text.Encodings.Web;
using System.Text.Json;
using SkyChannelLogin.Models;

namespace SkyChannelLogin;

internal sealed class ChannelProtocolFailure(string resourceKey, bool expired = false, int code = 0)
    : Exception(resourceKey)
{
    internal bool Expired { get; } = expired;
    internal int Code { get; } = code;
}

internal static class ChannelProviderProtocol
{
    private static readonly JsonSerializerOptions Compact = new()
    {
        Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping,
    };

    internal static HttpClient CreateClient() => new(new HttpClientHandler
    {
        AllowAutoRedirect = false,
        AutomaticDecompression = DecompressionMethods.All,
        UseCookies = false,
        UseProxy = false,
    })
    {
        Timeout = TimeSpan.FromSeconds(25),
    };

    internal static string Json(object value) => JsonSerializer.Serialize(value, Compact);

    internal static StringContent JsonContent(object value) => new(Json(value), Encoding.UTF8, "application/json");

    internal static string Text(this JsonElement json, string key) => json.Field(key).ValueKind switch
    {
        JsonValueKind.String => json.GetProperty(key).GetString() ?? "",
        JsonValueKind.Number => json.GetProperty(key).GetRawText(),
        _ => "",
    };

    internal static JsonElement Field(this JsonElement json, string key) =>
        json.ValueKind == JsonValueKind.Object && json.TryGetProperty(key, out var value) ? value : default;

    internal static string First(params string?[] values) =>
        values.FirstOrDefault(value => !string.IsNullOrWhiteSpace(value)) ?? "";

    internal static int Number(this JsonElement json, string key) =>
        int.TryParse(json.Text(key), NumberStyles.Integer, CultureInfo.InvariantCulture, out var value) ? value : 0;

    internal static async Task<JsonElement> ReadJsonAsync(HttpResponseMessage response, CancellationToken ct)
    {
        response.EnsureSuccessStatusCode();
        using var doc = await JsonDocument.ParseAsync(await response.Content.ReadAsStreamAsync(ct), cancellationToken: ct);
        return doc.RootElement.Clone();
    }

    internal static ChannelAccount Account<T>(ChannelType channel, string userId, string displayName, T credential,
        DateTimeOffset? expiresAt = null) where T : class => new()
    {
        Channel = channel,
        UserId = userId,
        DisplayName = First(displayName, userId),
        CredentialJson = ChannelVaultService.SerializeCredential(credential),
        LastVerifiedAt = DateTimeOffset.UtcNow,
        ExpiresAt = expiresAt,
    };
}
