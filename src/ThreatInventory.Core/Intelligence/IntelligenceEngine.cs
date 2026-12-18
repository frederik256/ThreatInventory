using System.Text.Json;
using Microsoft.Extensions.Logging;
using ThreatInventory.Core.Abstractions;
using ThreatInventory.Core.Control;
using ThreatInventory.Core.Models;

namespace ThreatInventory.Core.Intelligence;

public sealed class IntelligenceEngine(IStateStore store, IEnumerable<IIntelligenceFeed> feeds, TimeProvider clock,
    ILogger<IntelligenceEngine> logger)
{
    public Task RunAsync(CancellationToken cancellationToken = default) => RunAsync(null, cancellationToken);

    internal async Task RunAsync(ScanProgressTracker.Run? run, CancellationToken cancellationToken)
    {
        run?.StartPhase(0, 1);
        var original = await store.LoadAsync(cancellationToken).ConfigureAwait(false);
        run?.CompletePhase(0);
        if (original.Apps.Count == 0)
            return;

        var groups = original.Apps.Where(app => ProductIdentity.Key(app).Length != 0)
            .GroupBy(app => (ProductIdentity.Key(app), ProductIdentity.VersionKey(app.InstalledVersion)))
            .ToDictionary(group => group.First().Id, group => group.ToArray(), StringComparer.Ordinal);
        var batch = groups.Values.Select(group => group[0]).ToArray();
        var cache = original.FeedCache.ToDictionary(item => item.FeedName, StringComparer.Ordinal);
        var results = new List<IntelligenceFeedResult>();
        var completed = new HashSet<string>(StringComparer.Ordinal);
        var incompleteApps = new Dictionary<string, HashSet<string>>(StringComparer.Ordinal);
        var releaseFeeds = 0;
        var completedReleaseFeeds = 0;
        var configuredFeeds = feeds.ToArray();
        run?.StartPhase(1, configuredFeeds.Length);
        foreach (var feed in configuredFeeds)
        {
            var suppliesReleases = feed is IVendorReleaseFeed or EndOfLifeFeed;
            if (suppliesReleases)
                releaseFeeds++;
            try
            {
                var result = await feed.QueryAsync(batch, cache.GetValueOrDefault(feed.Name), cancellationToken)
                    .ConfigureAwait(false);
                results.Add(result);
                if (result.Cache is { } snapshot)
                    cache[feed.Name] = snapshot;
                if (result.IsComplete)
                {
                    completed.Add(feed.Name);
                    if (suppliesReleases)
                        completedReleaseFeeds++;
                }
                else if (result.IncompleteAppIds is { } ids)
                {
                    incompleteApps[feed.Name] = ids.Where(groups.ContainsKey)
                        .SelectMany(id => groups[id]).Select(app => app.Id).ToHashSet(StringComparer.Ordinal);
                }
            }
            catch (Exception exception) when (exception is HttpRequestException or IOException or InvalidDataException or JsonException ||
                                               exception is OperationCanceledException && !cancellationToken.IsCancellationRequested)
            {
                logger.LogWarning("Intelligence feed {Feed} could not be refreshed.", feed.Name);
            }
            run?.Advance(1);
        }
        run?.CompletePhase(1);

        run?.StartPhase(2, 1);
        var now = clock.GetUtcNow();
        var matches = results.SelectMany(result => result.Findings).Where(finding => groups.ContainsKey(finding.AppId))
            .SelectMany(finding => groups[finding.AppId].Select(app => finding with
            {
                AppId = app.Id,
                Id = FeedData.FindingKey(app.Id, finding.Type, finding.VulnerabilityId)
            }));
        var releases = results.SelectMany(result => result.Releases)
            .SelectMany(release => release.AppId is null ? [release] :
                groups.GetValueOrDefault(release.AppId, []).Select(app => release with { AppId = app.Id }))
            .GroupBy(release => (release.Product, release.AppId))
            .ToDictionary(group => group.Key, group => group.Aggregate(PreferRelease));
        var previous = original.Apps.ToDictionary(app => app.Id, StringComparer.Ordinal);
        var kev = new HashSet<string>(results.SelectMany(result => result.KnownExploitedCves),
            StringComparer.OrdinalIgnoreCase);
        await store.UpdateAsync(current => Reconcile(current, now, previous, kev, matches, releases, cache,
            completed, incompleteApps, releaseFeeds == completedReleaseFeeds, releaseFeeds > 0), cancellationToken).ConfigureAwait(false);
        run?.CompletePhase(2);
    }

    private static ThreatInventoryState Reconcile(ThreatInventoryState current, DateTimeOffset now,
        Dictionary<string, InstalledApp> previous, HashSet<string> kev, IEnumerable<Finding> matches,
        Dictionary<(string Product, string? AppId), ProductRelease> releases, Dictionary<string, FeedCacheEntry> cache,
        HashSet<string> completed, Dictionary<string, HashSet<string>> incompleteApps,
        bool releasesComplete, bool hasReleaseFeeds)
    {
        var evaluated = current.Apps.Where(app => previous.TryGetValue(app.Id, out var scanned) &&
                ProductIdentity.Key(app) == ProductIdentity.Key(scanned) &&
                ProductIdentity.VersionKey(app.InstalledVersion) == ProductIdentity.VersionKey(scanned.InstalledVersion))
            .ToDictionary(app => app.Id, StringComparer.Ordinal);
        var existing = current.Findings.ToDictionary(finding => finding.Id, StringComparer.Ordinal);
        var findings = matches.Concat(evaluated.Values.Select(app => Outdated(app, releases)).OfType<Finding>())
            .Where(finding => evaluated.ContainsKey(finding.AppId))
            .GroupBy(finding => finding.Id, StringComparer.Ordinal)
            .ToDictionary(group => group.Key, group => group.Aggregate(PreferFinding), StringComparer.Ordinal);
        var snoozed = current.Snoozes.Where(snooze => snooze.UntilUtc > now)
            .Select(snooze => snooze.FindingId).ToHashSet(StringComparer.Ordinal);

        foreach (var prior in existing.Values)
        {
            if (!findings.TryGetValue(prior.Id, out var replacement))
            {
                var canResolve = prior.Id.StartsWith("intel:", StringComparison.Ordinal)
                    && evaluated.ContainsKey(prior.AppId) && prior.Freshness is { } freshness
                    && (prior.Type == FindingType.Outdated
                        ? hasReleaseFeeds && releasesComplete
                        : completed.Contains(freshness.FeedName) ||
                          (incompleteApps.TryGetValue(freshness.FeedName, out var ids) && !ids.Contains(prior.AppId)));
                findings.Add(prior.Id, canResolve && prior.Status != FindingStatus.Resolved
                    ? prior with { Status = FindingStatus.Resolved, ResolvedAtUtc = now }
                    : prior);
            }
            else if (prior.Type == FindingType.Outdated && !releasesComplete &&
                     prior.Status != FindingStatus.Resolved && prior.Freshness?.PublishedAtUtc is { } previousDate &&
                     replacement.Freshness?.PublishedAtUtc is { } newDate && previousDate > newDate)
            {
                findings[prior.Id] = prior;
            }
        }

        foreach (var (id, finding) in findings.ToArray())
        {
            if (finding.Status == FindingStatus.Resolved || !id.StartsWith("intel:", StringComparison.Ordinal))
                continue;
            var isKev = finding.VulnerabilityId is { } reference && (kev.Contains(reference) ||
                finding.CveAliases?.Any(kev.Contains) == true ||
                (!completed.Contains(KevFeed.FeedName) &&
                 (finding.IsKnownExploited || existing.GetValueOrDefault(id)?.IsKnownExploited == true)));
            findings[id] = finding with
            {
                Status = snoozed.Contains(id) ? FindingStatus.Snoozed : FindingStatus.Active,
                IsKnownExploited = isKev,
                Severity = isKev && finding.Severity < FindingSeverity.High ? FindingSeverity.High : finding.Severity
            };
        }

        foreach (var snapshot in current.FeedCache)
            if (!cache.TryGetValue(snapshot.FeedName, out var staged) || staged.RetrievedAtUtc < snapshot.RetrievedAtUtc)
                cache[snapshot.FeedName] = snapshot;

        return current with
        {
            Findings = findings.Values.ToArray(),
            Snoozes = current.Snoozes.Where(snooze => snoozed.Contains(snooze.FindingId) &&
                (!findings.TryGetValue(snooze.FindingId, out var finding) || finding.Status != FindingStatus.Resolved)).ToArray(),
            FeedCache = cache.Values.ToArray(),
            LastIntelScanUtc = now
        };
    }

    private static Finding? Outdated(InstalledApp app,
        IReadOnlyDictionary<(string Product, string? AppId), ProductRelease> releases)
    {
        var product = ProductIdentity.Key(app);
        var release = releases.GetValueOrDefault((product, app.Id)) ?? releases.GetValueOrDefault((product, null));
        if (release is null || !(ProductIdentity.CompareVersions(app.InstalledVersion, release.Version) < 0))
            return null;
        return new(FeedData.FindingKey(app.Id, FindingType.Outdated), app.Id, FindingType.Outdated, FindingSeverity.Low)
        {
            RecommendedVersion = release.Version,
            AdvisoryUrl = release.AdvisoryUrl,
            Freshness = release.Freshness
        };
    }

    private static ProductRelease PreferRelease(ProductRelease first, ProductRelease second)
    {
        if (first.Freshness.PublishedAtUtc is { } firstDate && second.Freshness.PublishedAtUtc is { } secondDate &&
            firstDate != secondDate)
            return firstDate > secondDate ? first : second;
        if (first.IsVendor != second.IsVendor)
            return first.IsVendor ? first : second;
        return Freshness(first.Freshness) >= Freshness(second.Freshness) ? first : second;
    }

    private static Finding PreferFinding(Finding first, Finding second) =>
        Freshness(first.Freshness) >= Freshness(second.Freshness) ? first : second;

    private static DateTimeOffset Freshness(FeedFreshness? freshness) =>
        freshness?.PublishedAtUtc ?? freshness?.RetrievedAtUtc ?? DateTimeOffset.MinValue;
}
