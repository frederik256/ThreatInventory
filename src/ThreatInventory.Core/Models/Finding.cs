namespace ThreatInventory.Core.Models;

public enum FindingType
{
    Vulnerability,
    EndOfLife,
    Outdated
}

public enum FindingSeverity
{
    Low,
    Medium,
    High,
    Critical
}

public enum FindingStatus
{
    Active,
    Snoozed,
    Resolved
}

public sealed record FeedFreshness(string FeedName, DateTimeOffset RetrievedAtUtc)
{
    public DateTimeOffset? PublishedAtUtc { get; init; }
}

public sealed record Finding(string Id, string AppId, FindingType Type, FindingSeverity Severity)
{
    public FindingStatus Status { get; init; } = FindingStatus.Active;
    public bool IsKnownExploited { get; init; }
    public bool IsApproachingEndOfLife { get; init; }
    public bool RequiresManualUpdate { get; init; }
    public string? AffectedVersion { get; init; }
    public string? RecommendedVersion { get; init; }
    public string? MatchedProductKey { get; init; }
    public Uri? AdvisoryUrl { get; init; }
    public FeedFreshness? Freshness { get; init; }
    public DateTimeOffset? ResolvedAtUtc { get; init; }
    public string? VulnerabilityId { get; init; }
    public IReadOnlyList<string>? CveAliases { get; init; }
}

public sealed record FindingSnooze(string FindingId, DateTimeOffset UntilUtc, string Reason);

public sealed record FeedCacheEntry(string FeedName, DateTimeOffset RetrievedAtUtc)
{
    public string? ETag { get; init; }
    public DateTimeOffset? LastModifiedUtc { get; init; }
    public string? SourceUrl { get; init; }
    public byte[]? Payload { get; init; }
}
