using Microsoft.Extensions.Options;
using ThreatInventory.Core.Abstractions;
using ThreatInventory.Core.Configuration;
using ThreatInventory.Core.Models;

namespace ThreatInventory.Core.Intelligence;

public sealed class KevFeed(FeedHttpClient http, IOptions<ThreatInventoryOptions> options) : IIntelligenceFeed
{
    public const string FeedName = "cisa-kev";
    public string Name => FeedName;

    public Task<IntelligenceFeedResult> QueryAsync(IReadOnlyList<InstalledApp> apps, FeedCacheEntry? cache,
        CancellationToken cancellationToken = default) =>
        apps.Count == 0 ? Task.FromResult<IntelligenceFeedResult>(new([], cache)) : RefreshAsync(cache, cancellationToken);

    internal async Task<IntelligenceFeedResult> RefreshAsync(FeedCacheEntry? cache, CancellationToken cancellationToken)
    {
        var snapshot = await http.GetAsync(Name, options.Value.Intelligence.KevUrl, cache, cancellationToken)
            .ConfigureAwait(false);
        using var document = FeedHttpClient.Parse(snapshot);
        var ids = document.RootElement.RequiredArray("vulnerabilities").Select(item => item.Text("cveID"))
            .OfType<string>().ToHashSet(StringComparer.OrdinalIgnoreCase);
        return new([], snapshot) { KnownExploitedCves = ids };
    }
}
