using ThreatInventory.Core.Models;
using ThreatInventory.Core.Intelligence;

namespace ThreatInventory.Core.Abstractions;

public interface IIntelligenceFeed
{
    string Name { get; }

    Task<IntelligenceFeedResult> QueryAsync(IReadOnlyList<InstalledApp> apps, FeedCacheEntry? cache,
        CancellationToken cancellationToken = default);
}

public interface IVendorReleaseFeed : IIntelligenceFeed;

public sealed record IntelligenceFeedResult(IReadOnlyList<Finding> Findings, FeedCacheEntry? Cache)
{
    public IReadOnlyList<ProductRelease> Releases { get; init; } = [];
    public IReadOnlySet<string> KnownExploitedCves { get; init; } = new HashSet<string>();
    public bool IsComplete { get; init; } = true;
    public IReadOnlySet<string>? IncompleteAppIds { get; init; }
}

public interface IEmailNotifier
{
    Task NotifyAsync(IReadOnlyList<EmailAlert> updates, CancellationToken cancellationToken = default);
}

public sealed record EmailAlert(string ProductName, string InstalledVersion, string? RecommendedVersion,
    FindingType Type, FindingSeverity Severity, bool IsKnownExploited);
