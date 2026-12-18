using System.Text.Json;
using Microsoft.Extensions.Options;
using ThreatInventory.Core.Abstractions;
using ThreatInventory.Core.Configuration;
using ThreatInventory.Core.Models;

namespace ThreatInventory.Core.Intelligence;

public sealed class EndOfLifeFeed(FeedHttpClient http, IOptions<ThreatInventoryOptions> options, TimeProvider timeProvider)
    : IIntelligenceFeed
{
    public const string FeedName = "endoflife.date";
    public string Name => FeedName;

    public async Task<IntelligenceFeedResult> QueryAsync(IReadOnlyList<InstalledApp> apps, FeedCacheEntry? cache,
        CancellationToken cancellationToken = default)
    {
        if (apps.Count == 0)
            return new([], cache);
        var snapshot = await RefreshAsync(cache, cancellationToken).ConfigureAwait(false);
        var lookup = new ProductCatalog.Lookup(CatalogProducts(snapshot), []);
        var resolved = apps.Select(app => app with { IntelligenceProductKey = lookup.Resolve(app) ?? "" }).ToArray();
        return QueryResolved(resolved, snapshot);
    }

    internal Task<FeedCacheEntry> RefreshAsync(FeedCacheEntry? cache, CancellationToken cancellationToken) =>
        http.GetAsync(Name, options.Value.Intelligence.EndOfLifeUrl, cache, cancellationToken);

    internal IEnumerable<ProductCatalog.Product> CachedProducts(FeedCacheEntry? cache) =>
        cache?.SourceUrl == options.Value.Intelligence.EndOfLifeUrl && cache.Payload is not null
            ? CatalogProducts(cache) : [];

    internal static ProductCatalog.Product[] CatalogProducts(FeedCacheEntry snapshot)
    {
        using var document = FeedHttpClient.Parse(snapshot);
        var products = new List<ProductCatalog.Product>();
        foreach (var product in document.RootElement.RequiredArray("result"))
        {
            if (product.Text("name") is not { } name)
                continue;
            var key = ProductIdentity.CanonicalName(name);
            var publisher = product.Text("publisher");
            products.Add(new(key, product.Array("aliases").Where(alias => alias.ValueKind == JsonValueKind.String)
                .Select(alias => alias.GetString()!).Append(product.Text("label") ?? "").ToArray(), publisher));
            if (key == "firefox" && product.Array("releases").Any(cycle => cycle.True("isLts")))
                products.Add(new("firefox-esr", [], publisher));
        }
        return products.ToArray();
    }

    internal IntelligenceFeedResult QueryResolved(IReadOnlyList<InstalledApp> apps, FeedCacheEntry snapshot,
        ISet<string>? withdrawnTargets = null)
    {
        using var document = FeedHttpClient.Parse(snapshot);
        var products = new Dictionary<string, JsonElement>(StringComparer.Ordinal);
        foreach (var product in document.RootElement.RequiredArray("result"))
        {
            if (product.Text("name") is not { } name)
                continue;
            products.TryAdd(ProductIdentity.CanonicalName(name), product);
        }

        var findings = new List<Finding>();
        var releases = new List<ProductRelease>();
        var today = timeProvider.GetUtcNow().UtcDateTime.Date;
        var warning = today.AddDays(options.Value.Intelligence.EndOfLifeWarningDays);
        foreach (var group in apps.GroupBy(ProductIdentity.Key))
        {
            if (!products.TryGetValue(group.Key == "firefox-esr" ? "firefox" : group.Key, out var product))
                continue;
            var cycles = product.RequiredArray("releases")
                .Where(cycle => cycle.Text("name") is not null &&
                    (group.Key != "firefox-esr" || cycle.True("isLts"))).ToArray();
            var link = product.TryGetProperty("links", out var links) ? FeedData.PublicLink(links.Text("html")) : null;
            var latestCycle = cycles.FirstOrDefault(cycle => !cycle.True("isEol") && LatestVersion(cycle) is not null
                && (group.Key is not ("firefox" or "jenkins") || !cycle.True("isLts")));
            var allCyclesEnded = cycles.Length > 0 &&
                cycles.All(cycle => cycle.True("isEol") || cycle.Date("eolFrom")?.UtcDateTime.Date <= today);
            if (group.Key != "jenkins" && LatestVersion(latestCycle) is { } version)
                releases.Add(new(group.Key, version, snapshot.Freshness(LatestDate(latestCycle)), false, link));

            foreach (var app in group)
            {
                if (allCyclesEnded)
                    withdrawnTargets?.Add(app.Id);
                var installedVersion = ProductIdentity.VersionKey(app.InstalledVersion);
                var cycle = cycles.Select(candidate => (Cycle: candidate,
                        Specificity: CycleSpecificity(installedVersion, candidate.Text("name")!)))
                    .Where(candidate => candidate.Specificity > 0)
                    .OrderByDescending(candidate => candidate.Specificity)
                    .FirstOrDefault().Cycle;
                var eol = cycle.Date("eolFrom")?.UtcDateTime.Date;
                var ended = cycle.True("isEol");
                if (group.Key == "firefox" && cycle.True("isLts"))
                {
                    var major = cycle.Text("name")!;
                    eol = cycles.Where(candidate => ProductIdentity.CompareVersions(candidate.Text("name")!, major) > 0)
                        .Select(candidate => candidate.Date("releaseDate")?.UtcDateTime.Date).Min();
                    ended = false;
                }
                ended |= eol <= today;
                var recommendedCycle = latestCycle;
                if (group.Key == "jenkins")
                {
                    var baseline = cycle.True("isLts") ? cycle : latestCycle;
                    if (LatestVersion(baseline) is { } jenkinsVersion)
                        releases.Add(new(group.Key, jenkinsVersion, snapshot.Freshness(LatestDate(baseline)), false, link)
                        {
                            AppId = app.Id
                        });
                    if (cycle.True("isLts"))
                        recommendedCycle = cycles.FirstOrDefault(candidate => candidate.True("isLts") &&
                            !candidate.True("isEol") && !(candidate.Date("eolFrom")?.UtcDateTime.Date <= today) &&
                            LatestVersion(candidate) is not null);
                }
                if (!ended && !(eol <= warning))
                    continue;
                findings.Add(new(FeedData.FindingKey(app.Id, FindingType.EndOfLife), app.Id, FindingType.EndOfLife,
                    ended ? FindingSeverity.High : FindingSeverity.Medium)
                {
                    RecommendedVersion = LatestVersion(recommendedCycle),
                    IsApproachingEndOfLife = !ended,
                    AdvisoryUrl = link,
                    Freshness = snapshot.Freshness(document.RootElement.Date("generated_at"))
                });
            }
        }
        return new(findings, snapshot) { Releases = releases };
    }

    private static int CycleSpecificity(string version, string cycle)
    {
        var name = cycle.EndsWith("esr", StringComparison.OrdinalIgnoreCase) ? cycle[..^3].TrimEnd('-') : cycle;
        return name.Length > 0 && version.StartsWith(name, StringComparison.OrdinalIgnoreCase)
            && (version.Length == name.Length || version[name.Length] is '.' or '-' ||
                version.AsSpan(name.Length).StartsWith("esr", StringComparison.OrdinalIgnoreCase))
            ? name.Length : 0;
    }

    private static string? LatestVersion(JsonElement cycle) =>
        cycle.ValueKind == JsonValueKind.Object && cycle.TryGetProperty("latest", out var latest)
            ? latest.Text("name") : null;

    private static DateTimeOffset? LatestDate(JsonElement cycle) =>
        cycle.TryGetProperty("latest", out var latest) ? latest.Date("date") : null;
}
