using System.Globalization;
using System.Text.Json;
using ThreatInventory.Core.Models;

namespace ThreatInventory.Core.Intelligence;

public sealed record ProductRelease(string Product, string Version, FeedFreshness Freshness, bool IsVendor,
    Uri? AdvisoryUrl)
{
    public string? AppId { get; init; }
}

internal static class FeedData
{
    internal static string? Text(this JsonElement element, string property) =>
        element.ValueKind == JsonValueKind.Object && element.TryGetProperty(property, out var value)
            && value.ValueKind == JsonValueKind.String ? value.GetString() : null;

    internal static bool True(this JsonElement element, string property) =>
        element.ValueKind == JsonValueKind.Object && element.TryGetProperty(property, out var value)
            && value.ValueKind == JsonValueKind.True;

    internal static IEnumerable<JsonElement> Array(this JsonElement element, string property) =>
        element.ValueKind == JsonValueKind.Object && element.TryGetProperty(property, out var value)
            && value.ValueKind == JsonValueKind.Array ? value.EnumerateArray() : [];

    internal static IEnumerable<JsonElement> RequiredArray(this JsonElement element, string property) =>
        element.ValueKind == JsonValueKind.Object && element.TryGetProperty(property, out var value)
            && value.ValueKind == JsonValueKind.Array ? value.EnumerateArray()
            : throw new InvalidDataException("Intelligence response did not contain the expected array.");

    internal static DateTimeOffset? Date(this JsonElement element, string property) =>
        DateTimeOffset.TryParse(element.Text(property), CultureInfo.InvariantCulture,
            DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal, out var date) ? date : null;

    internal static Uri? PublicLink(string? value) =>
        Uri.TryCreate(value, UriKind.Absolute, out var url) && url.Scheme == Uri.UriSchemeHttps
            && url.HostNameType == UriHostNameType.Dns && !url.IsLoopback && string.IsNullOrEmpty(url.UserInfo)
            ? url : null;

    internal static FeedFreshness Freshness(this FeedCacheEntry snapshot, DateTimeOffset? published) =>
        new(snapshot.FeedName, snapshot.RetrievedAtUtc) { PublishedAtUtc = published ?? snapshot.LastModifiedUtc };

    internal static string FindingKey(string appId, FindingType type, string? reference = null,
        string? affectedVersion = null)
    {
        var key = reference is null ? $"{type}:{appId}" : $"{type}:{reference}:{appId}";
        return affectedVersion is null ? $"intel:{key}" :
            $"intel:version:{Uri.EscapeDataString(ProductIdentity.VersionKey(affectedVersion))}:{key}";
    }
}
