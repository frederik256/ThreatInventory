using ThreatInventory.Core.Models;

namespace ThreatInventory.Core.Abstractions;

public interface IIntelligenceFeed
{
    string Name { get; }

    Task<IntelligenceFeedResult> QueryAsync(IReadOnlyList<InstalledApp> apps, FeedCacheEntry? cache,
        CancellationToken cancellationToken = default);
}

public sealed record IntelligenceFeedResult(IReadOnlyList<Finding> Findings, FeedCacheEntry? Cache);

public interface IEmailNotifier
{
    Task NotifyAsync(IReadOnlyList<ActionableUpdateSummary> updates, CancellationToken cancellationToken = default);
}
