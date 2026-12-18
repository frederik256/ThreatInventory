using System.Text.Json;
using Microsoft.Extensions.Options;
using ThreatInventory.Core.Abstractions;
using ThreatInventory.Core.Configuration;
using ThreatInventory.Core.Models;

namespace ThreatInventory.Core.Intelligence;

public abstract class VendorReleaseFeed(FeedHttpClient http, string name, string url, params string[] products)
    : IVendorReleaseFeed
{
    public string Name => name;
    internal IReadOnlyList<string> SupportedProducts => products;

    public async Task<IntelligenceFeedResult> QueryAsync(IReadOnlyList<InstalledApp> apps, FeedCacheEntry? cache,
        CancellationToken cancellationToken = default)
    {
        var installed = apps.Select(ProductIdentity.Key).Where(products.Contains).ToHashSet(StringComparer.Ordinal);
        if (installed.Count == 0)
            return new([], cache);
        var refreshed = await RefreshAsync(cache, cancellationToken).ConfigureAwait(false);
        return ForInstalled(refreshed, installed);
    }

    internal async Task<IntelligenceFeedResult> RefreshAsync(FeedCacheEntry? cache, CancellationToken cancellationToken)
    {
        var snapshot = await http.GetAsync(Name, url, cache, cancellationToken).ConfigureAwait(false);
        return new([], snapshot) { Releases = ParseReleases(snapshot) };
    }

    internal IReadOnlyList<ProductRelease> CachedReleases(FeedCacheEntry? cache) =>
        cache?.SourceUrl == url && cache.Payload is not null ? ParseReleases(cache) : [];

    internal IntelligenceFeedResult QueryResolved(IReadOnlyList<InstalledApp> apps, IntelligenceFeedResult refreshed) =>
        ForInstalled(refreshed, apps.Select(ProductIdentity.Key).Where(products.Contains).ToHashSet(StringComparer.Ordinal));

    private static IntelligenceFeedResult ForInstalled(IntelligenceFeedResult refreshed, HashSet<string> installed)
    {
        var releases = refreshed.Releases.Where(release => installed.Contains(release.Product)).ToArray();
        return refreshed with { Releases = releases, IsComplete = releases.Length == installed.Count };
    }

    private ProductRelease[] ParseReleases(FeedCacheEntry snapshot)
    {
        using var document = FeedHttpClient.Parse(snapshot);
        return ReadReleases(document.RootElement, snapshot).ToArray();
    }

    protected abstract IEnumerable<ProductRelease> ReadReleases(JsonElement root, FeedCacheEntry snapshot);
}

public sealed class MozillaReleaseFeed(FeedHttpClient http, IOptions<ThreatInventoryOptions> options)
    : VendorReleaseFeed(http, FeedName, options.Value.Intelligence.MozillaUrl, "firefox", "firefox-esr")
{
    public const string FeedName = "mozilla";

    protected override IEnumerable<ProductRelease> ReadReleases(JsonElement root, FeedCacheEntry snapshot)
    {
        if (root.Text("LATEST_FIREFOX_VERSION") is { Length: > 0 } stable)
            yield return new("firefox", stable, snapshot.Freshness(root.Date("LAST_RELEASE_DATE")), true,
                new("https://www.firefox.com/en-US/firefox/releases/"));
        if (root.Text("FIREFOX_ESR") is { Length: > 0 } esr)
            yield return new("firefox-esr", esr, snapshot.Freshness(null), true,
                new("https://www.firefox.com/en-US/firefox/enterprise/"));
    }
}

public sealed class ChromeReleaseFeed(FeedHttpClient http, IOptions<ThreatInventoryOptions> options)
    : VendorReleaseFeed(http, FeedName, options.Value.Intelligence.ChromeUrl, "chrome")
{
    public const string FeedName = "chrome";

    protected override IEnumerable<ProductRelease> ReadReleases(JsonElement root, FeedCacheEntry snapshot)
    {
        string? latest = null;
        DateTimeOffset? published = null;
        foreach (var release in root.RequiredArray("releases"))
        {
            if (release.ValueKind != JsonValueKind.Object)
                throw new InvalidDataException("Chrome release history contained an invalid entry.");
            if (release.TryGetProperty("fraction", out var fraction) &&
                fraction.ValueKind == JsonValueKind.Number && fraction.GetDouble() <= 0)
                continue;
            if (release.Text("version") is not { } version || ProductIdentity.CompareVersions(version, version) is null)
                continue;
            var serving = release.TryGetProperty("serving", out var value) ? value.Date("startTime") : null;
            var comparison = latest is null ? 1 : ProductIdentity.CompareVersions(version, latest);
            if (comparison > 0 || (comparison == 0 && serving is not null && (published is null || serving > published)))
            {
                latest = version;
                published = serving;
            }
        }
        if (latest is not null)
            yield return new("chrome", latest, snapshot.Freshness(published), true,
                new("https://chromereleases.googleblog.com/"));
    }
}
