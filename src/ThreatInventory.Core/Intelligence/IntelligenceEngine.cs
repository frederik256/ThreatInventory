using System.Text.Json;
using Microsoft.Extensions.Logging;
using ThreatInventory.Core.Abstractions;
using ThreatInventory.Core.Control;
using ThreatInventory.Core.Models;

namespace ThreatInventory.Core.Intelligence;

public sealed class IntelligenceEngine(IStateStore store, IEnumerable<IIntelligenceFeed> feeds, TimeProvider clock,
    ILogger<IntelligenceEngine> logger, ProductCatalog? catalog = null, NvdFeed? nvd = null)
{
    public Task RunAsync(CancellationToken cancellationToken = default) => RunAsync(null, cancellationToken);

    internal async Task RunAsync(ScanProgressTracker.Run? run, CancellationToken cancellationToken)
    {
        run?.StartPhase(0, 1);
        var original = await store.LoadAsync(cancellationToken).ConfigureAwait(false);
        run?.CompletePhase(0);
        if (original.Apps.Count == 0)
            return;

        var cache = original.FeedCache.ToDictionary(item => item.FeedName, StringComparer.Ordinal);
        var results = new List<IntelligenceFeedResult>();
        var withdrawnTargets = new HashSet<string>(StringComparer.Ordinal);
        var queried = new HashSet<string>(StringComparer.Ordinal);
        var completed = new HashSet<string>(StringComparer.Ordinal);
        var incompleteApps = new Dictionary<string, HashSet<string>>(StringComparer.Ordinal);
        var configuredFeeds = feeds.ToArray();
        var nvdEnabled = nvd is { Enabled: true };
        run?.StartPhase(1, configuredFeeds.Length + (nvdEnabled ? 1 : 0));
        var winget = catalog?.RefreshAsync(cache.GetValueOrDefault(ProductCatalog.FeedName), cancellationToken);
        var bulkRefresh = Task.WhenAll(configuredFeeds.Select(RefreshBulkAsync));
        var nvdRefresh = RefreshNvdAsync();
        await Task.WhenAll(bulkRefresh, nvdRefresh).ConfigureAwait(false);
        var bulkFeeds = await bulkRefresh.ConfigureAwait(false);
        var products = bulkFeeds.SelectMany(bulk => bulk.Products);
        ProductCatalog.WingetPackage[] packages = [];
        if (winget is not null)
        {
            var (entries, snapshot) = await winget.ConfigureAwait(false);
            packages = entries;
            if (snapshot is not null)
                cache[ProductCatalog.FeedName] = snapshot;
        }
        var lookup = catalog?.Build(products, packages) ?? new ProductCatalog.Lookup(products, packages);
        var resolvedVersions = original.Apps.SelectMany(app => ProductIdentity.Versions(app)
                .Select(version => app with { InstalledVersion = version })
                .Select(version => version with { IntelligenceProductKey = lookup.Resolve(version) ?? "" }))
            .ToArray();
        var evaluations = resolvedVersions.Where(version => ProductIdentity.Key(version).Length > 0).ToArray();
        var groups = new Dictionary<string, InstalledApp[]>(StringComparer.Ordinal);
        var batch = new List<InstalledApp>();
        var originalIds = original.Apps.Select(app => app.Id).ToHashSet(StringComparer.Ordinal);
        var ordinal = 0;
        foreach (var group in evaluations.GroupBy(app => (ProductIdentity.Key(app),
                     ProductIdentity.VersionKey(app.InstalledVersion), ProductIdentity.RawKey(app))))
        {
            var first = group.First();
            var id = first.Id;
            if (groups.ContainsKey(id))
            {
                do { id = $"intel-version:{ordinal++}"; }
                while (originalIds.Contains(id));
            }
            groups.Add(id, group.ToArray());
            batch.Add(first with { Id = id });
        }

        foreach (var (feed, refreshed, _) in bulkFeeds)
        {
            try
            {
                IntelligenceFeedResult result;
                if (feed is EndOfLifeFeed lifecycle)
                {
                    if (refreshed?.Cache is not { } lifecycleSnapshot)
                        continue;
                    var withdrawn = new HashSet<string>(StringComparer.Ordinal);
                    result = lifecycle.QueryResolved(batch, lifecycleSnapshot, withdrawn);
                    withdrawnTargets.UnionWith(withdrawn);
                }
                else if (feed is VendorReleaseFeed vendor)
                {
                    if (refreshed is null)
                        continue;
                    result = vendor.QueryResolved(batch, refreshed);
                }
                else if (feed is KevFeed)
                {
                    if (refreshed is null)
                        continue;
                    result = refreshed;
                }
                else
                    result = await feed.QueryAsync(batch, cache.GetValueOrDefault(feed.Name), cancellationToken)
                        .ConfigureAwait(false);
                results.Add(result);
                queried.Add(feed.Name);
                if (result.Cache is { } snapshot)
                    cache[feed.Name] = snapshot;
                if (result.IsComplete)
                    completed.Add(feed.Name);
                else if (result.IncompleteAppIds is { } ids)
                {
                    incompleteApps[feed.Name] = ids.Where(groups.ContainsKey)
                        .SelectMany(id => groups[id]).Select(app => app.Id).ToHashSet(StringComparer.Ordinal);
                }
            }
            catch (Exception exception) when (RefreshFailed(exception, cancellationToken))
            {
                logger.LogWarning("Intelligence feed {Feed} could not be refreshed.", feed.Name);
            }
            finally { run?.Advance(1); }
        }

        NvdAssessment? nvdAssessment = null;
        if (await nvdRefresh.ConfigureAwait(false) is { } nvdSnapshot)
        {
            try
            {
                var feedCovered = bulkFeeds.Where(bulk => bulk.Refreshed is not null && queried.Contains(bulk.Feed.Name))
                    .SelectMany(bulk => bulk.Products).Select(product => product.Key).ToHashSet(StringComparer.Ordinal);
                nvdAssessment = nvd!.Assess(nvdSnapshot, evaluations, feedCovered, original.Findings, cancellationToken);
                cache[NvdFeed.FeedName] = nvdAssessment.Freshness;
            }
            catch (Exception exception) when (RefreshFailed(exception, cancellationToken))
            {
                logger.LogWarning("Intelligence feed {Feed} could not assess installed versions.", NvdFeed.FeedName);
            }
        }
        if (nvdEnabled)
            run?.Advance(1);
        run?.CompletePhase(1);

        run?.StartPhase(2, 1);
        var now = clock.GetUtcNow();
        var previous = original.Apps.ToDictionary(app => app.Id, StringComparer.Ordinal);
        string? AffectedVersion(InstalledApp evaluated) =>
            ProductIdentity.VersionKey(evaluated.InstalledVersion) ==
            ProductIdentity.VersionKey(previous[evaluated.Id].InstalledVersion) ? null : evaluated.InstalledVersion;
        string ReleaseFindingId(InstalledApp app) =>
            FeedData.FindingKey(app.Id, FindingType.Outdated, affectedVersion: AffectedVersion(app));
        var resolvedProducts = resolvedVersions.ToDictionary(ReleaseFindingId, ProductIdentity.Key);
        var currentCoverage = bulkFeeds.Where(bulk => completed.Contains(bulk.Feed.Name))
            .SelectMany(bulk => bulk.Products.Select(product => (Feed: bulk.Feed.Name, Product: product.Key)))
            .ToLookup(item => item.Product, item => item.Feed, StringComparer.Ordinal);

        var failedReleaseFeeds = new HashSet<string>(StringComparer.Ordinal);
        var incompleteReleases = new HashSet<string>(StringComparer.Ordinal);
        foreach (var (feed, refreshed, feedProducts) in bulkFeeds)
        {
            if (feed is not (IVendorReleaseFeed or EndOfLifeFeed) || completed.Contains(feed.Name))
                continue;
            if (!queried.Contains(feed.Name))
                failedReleaseFeeds.Add(feed.Name);
            if (feed is VendorReleaseFeed vendor)
            {
                var missing = vendor.SupportedProducts.Except(refreshed?.Releases.Select(release => release.Product) ?? [])
                    .ToHashSet(StringComparer.Ordinal);
                if (missing.Count == 0)
                    continue;
                var coverage = new ProductCatalog.Lookup(products.Concat(VendorProducts(missing)), packages);
                incompleteReleases.UnionWith(evaluations.Where(app => coverage.Resolve(app) is { } key &&
                    missing.Contains(key)).Select(ReleaseFindingId));
            }
            else if (feed is EndOfLifeFeed)
            {
                var covered = feedProducts.Select(product => product.Key).ToHashSet(StringComparer.Ordinal);
                incompleteReleases.UnionWith(evaluations.Where(app => covered.Contains(ProductIdentity.Key(app)))
                    .Select(ReleaseFindingId));
            }
        }

        var matches = results.SelectMany(result => result.Findings).Where(finding => groups.ContainsKey(finding.AppId))
            .SelectMany(finding => groups[finding.AppId].Select(app =>
            {
                var affectedVersion = AffectedVersion(app);
                return finding with
                {
                    AppId = app.Id,
                    Id = FeedData.FindingKey(app.Id, finding.Type, finding.VulnerabilityId, affectedVersion),
                    AffectedVersion = affectedVersion
                };
            }));
        var releases = results.SelectMany(result => result.Releases)
            .SelectMany(release => release.AppId is null
                ? [(release, AppId: (string?)null, Version: (string?)null)]
                : groups.GetValueOrDefault(release.AppId, []).Select(app =>
                    (release, AppId: (string?)app.Id, Version: (string?)ProductIdentity.VersionKey(app.InstalledVersion))))
            .GroupBy(entry => (entry.release.Product, entry.AppId, entry.Version))
            .ToDictionary(group => group.Key, group => group.Select(entry => entry.release).Aggregate(PreferRelease));
        var kev = new HashSet<string>(results.SelectMany(result => result.KnownExploitedCves),
            StringComparer.OrdinalIgnoreCase);
        var currentReleases = new HashSet<string>(StringComparer.Ordinal);
        var outdatedPrimaryApps = new HashSet<string>(StringComparer.Ordinal);
        var withdrawnReleases = withdrawnTargets.SelectMany(id => groups[id]).Select(ReleaseFindingId)
            .ToHashSet(StringComparer.Ordinal);
        var outdated = new List<Finding>();
        foreach (var app in evaluations)
        {
            var product = ProductIdentity.Key(app);
            var release = releases.GetValueOrDefault((product, app.Id, ProductIdentity.VersionKey(app.InstalledVersion))) ??
                releases.GetValueOrDefault((product, null, null));
            if (release is not null)
                withdrawnReleases.Remove(ReleaseFindingId(app));
            if (release is null || ProductIdentity.CompareVersions(app.InstalledVersion, release.Version) is not { } comparison)
                continue;
            var affectedVersion = AffectedVersion(app);
            if (comparison < 0)
            {
                outdated.Add(Outdated(app, release, affectedVersion));
                if (affectedVersion is null)
                    outdatedPrimaryApps.Add(app.Id);
            }
            else
                currentReleases.Add(ReleaseFindingId(app));
        }
        await store.UpdateAsync(current => Reconcile(current, now, previous, kev,
            matches.Concat(outdated).Concat(nvdAssessment?.Findings ?? []), cache, completed, incompleteApps, currentReleases,
            failedReleaseFeeds, incompleteReleases, withdrawnReleases, outdatedPrimaryApps, resolvedProducts, currentCoverage,
            nvdAssessment?.NotAffected),
            cancellationToken).ConfigureAwait(false);
        run?.CompletePhase(2);

        async Task<NvdSnapshot?> RefreshNvdAsync()
        {
            if (!nvdEnabled)
                return null;
            try
            {
                return await nvd!.RefreshAsync(cancellationToken).ConfigureAwait(false);
            }
            catch (Exception exception) when (RefreshFailed(exception, cancellationToken) ||
                exception is UnauthorizedAccessException or System.Security.Cryptography.CryptographicException)
            {
                logger.LogWarning("Intelligence feed {Feed} could not be refreshed.", NvdFeed.FeedName);
                return null;
            }
        }

        async Task<(IIntelligenceFeed Feed, IntelligenceFeedResult? Refreshed, IEnumerable<ProductCatalog.Product> Products)>
            RefreshBulkAsync(IIntelligenceFeed feed)
        {
            var previousSnapshot = cache.GetValueOrDefault(feed.Name);
            try
            {
                if (feed is EndOfLifeFeed lifecycle)
                {
                    var snapshot = await lifecycle.RefreshAsync(previousSnapshot, cancellationToken).ConfigureAwait(false);
                    return (feed, new([], snapshot), EndOfLifeFeed.CatalogProducts(snapshot));
                }
                if (feed is VendorReleaseFeed vendor)
                {
                    var result = await vendor.RefreshAsync(previousSnapshot, cancellationToken).ConfigureAwait(false);
                    return (feed, result, VendorProducts(result.Releases.Select(release => release.Product)));
                }
                if (feed is KevFeed kevFeed)
                    return (feed, await kevFeed.RefreshAsync(previousSnapshot, cancellationToken).ConfigureAwait(false), []);
                return (feed, null, []);
            }
            catch (Exception exception) when (RefreshFailed(exception, cancellationToken))
            {
                logger.LogWarning("Intelligence feed {Feed} could not be refreshed.", feed.Name);
                try
                {
                    return (feed, null, feed switch
                    {
                        EndOfLifeFeed lifecycle => lifecycle.CachedProducts(previousSnapshot),
                        VendorReleaseFeed vendor =>
                            VendorProducts(vendor.CachedReleases(previousSnapshot).Select(release => release.Product)),
                        _ => []
                    });
                }
                catch (Exception fallback) when (RefreshFailed(fallback, cancellationToken)) { return (feed, null, []); }
            }
        }

        static IEnumerable<ProductCatalog.Product> VendorProducts(IEnumerable<string> keys) =>
            keys.Select(key => new ProductCatalog.Product(key, []));
    }

    private static bool RefreshFailed(Exception exception, CancellationToken cancellationToken) =>
        exception is HttpRequestException or IOException or InvalidDataException or JsonException ||
        exception is OperationCanceledException && !cancellationToken.IsCancellationRequested;

    private static ThreatInventoryState Reconcile(ThreatInventoryState current, DateTimeOffset now,
        Dictionary<string, InstalledApp> previous, HashSet<string> kev, IEnumerable<Finding> matches,
        Dictionary<string, FeedCacheEntry> cache,
        HashSet<string> completed, Dictionary<string, HashSet<string>> incompleteApps,
        HashSet<string> currentReleases, HashSet<string> failedReleaseFeeds, HashSet<string> incompleteReleases,
        HashSet<string> withdrawnReleases, HashSet<string> outdatedPrimaryApps,
        Dictionary<string, string> resolvedProducts, ILookup<string, string> currentCoverage,
        IReadOnlySet<string>? nvdNotAffected)
    {
        var evaluated = current.Apps.Where(app => previous.TryGetValue(app.Id, out var scanned) &&
                ProductIdentity.RawKey(app) == ProductIdentity.RawKey(scanned) &&
                ProductIdentity.VersionKey(app.InstalledVersion) == ProductIdentity.VersionKey(scanned.InstalledVersion) &&
                FuzzyProductMatcher.Publisher(app.Vendor) == FuzzyProductMatcher.Publisher(scanned.Vendor) &&
                FuzzyProductMatcher.Publisher(app.Signer) == FuzzyProductMatcher.Publisher(scanned.Signer) &&
                ProductIdentity.Versions(app).Select(ProductIdentity.VersionKey).ToHashSet(StringComparer.Ordinal)
                    .SetEquals(ProductIdentity.Versions(scanned).Select(ProductIdentity.VersionKey)))
            .ToDictionary(app => app.Id, StringComparer.Ordinal);
        var existing = current.Findings.ToDictionary(finding => finding.Id, StringComparer.Ordinal);
        var findings = matches.Where(finding => evaluated.TryGetValue(finding.AppId, out var app) &&
                (finding.Freshness?.FeedName != NvdFeed.FeedName || finding.AffectedVersion is { } version &&
                    NvdFeed.HasReleaseEvidence(app, version)))
            .GroupBy(finding => finding.Id, StringComparer.Ordinal)
            .ToDictionary(group => group.Key, group => group.Aggregate(PreferFinding), StringComparer.Ordinal);
        var snoozed = current.Snoozes.Where(snooze => snooze.UntilUtc > now)
            .Select(snooze => snooze.FindingId).ToHashSet(StringComparer.Ordinal);

        foreach (var prior in existing.Values)
        {
            var releaseIncomplete = incompleteReleases.Contains(prior.Id) ||
                (prior.Freshness is { } source && failedReleaseFeeds.Contains(source.FeedName));
            if (!findings.TryGetValue(prior.Id, out var replacement))
            {
                var primaryId = FeedData.FindingKey(prior.AppId, FindingType.Outdated);
                var primaryAssessed = outdatedPrimaryApps.Contains(prior.AppId) ||
                    (!releaseIncomplete && !incompleteReleases.Contains(primaryId) && currentReleases.Contains(primaryId));
                var canResolve = prior.Id.StartsWith("intel:", StringComparison.Ordinal)
                    && evaluated.TryGetValue(prior.AppId, out var app) && prior.Freshness is { } freshness
                    && (prior.Type == FindingType.Outdated
                        ? IsSupersededVersion(prior, app, primaryAssessed) ||
                          (completed.Contains(freshness.FeedName) && prior.MatchedProductKey is { } previousProduct &&
                              resolvedProducts.TryGetValue(prior.Id, out var product) && product != previousProduct &&
                              (currentCoverage.Contains(product) || currentCoverage[previousProduct].Contains(freshness.FeedName))) ||
                          (!releaseIncomplete && (currentReleases.Contains(prior.Id) ||
                              (freshness.FeedName == EndOfLifeFeed.FeedName && withdrawnReleases.Contains(prior.Id))))
                        : freshness.FeedName == NvdFeed.FeedName
                            ? prior.AffectedVersion is { } assessedVersion &&
                                (nvdNotAffected?.Contains(prior.Id) == true && NvdFeed.HasReleaseEvidence(app, assessedVersion) ||
                                 !ProductIdentity.Versions(app).Any(version => ProductIdentity.VersionKey(version) ==
                                     ProductIdentity.VersionKey(assessedVersion)))
                            : completed.Contains(freshness.FeedName) ||
                              (incompleteApps.TryGetValue(freshness.FeedName, out var ids) && !ids.Contains(prior.AppId)));
                findings.Add(prior.Id, canResolve && prior.Status != FindingStatus.Resolved
                    ? prior with { Status = FindingStatus.Resolved, ResolvedAtUtc = now }
                    : prior);
            }
            else if (prior.Type == FindingType.Outdated && releaseIncomplete &&
                     (prior.MatchedProductKey is null || prior.MatchedProductKey == replacement.MatchedProductKey) &&
                     prior.Status != FindingStatus.Resolved && prior.Freshness?.PublishedAtUtc is { } previousDate &&
                     replacement.Freshness?.PublishedAtUtc is { } newDate && previousDate > newDate)
            {
                findings[prior.Id] = prior;
            }
            else if (prior.Freshness is { FeedName: NvdFeed.FeedName, PublishedAtUtc: { } priorRevision } &&
                replacement.Freshness is { FeedName: NvdFeed.FeedName, PublishedAtUtc: { } revision } &&
                priorRevision > revision)
                findings[prior.Id] = prior;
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

    private static bool IsSupersededVersion(Finding finding, InstalledApp app, bool primaryAssessed) =>
        finding.AffectedVersion is { } version &&
        ((primaryAssessed && ProductIdentity.VersionKey(app.InstalledVersion) == ProductIdentity.VersionKey(version)) ||
         !ProductIdentity.Versions(app).Select(ProductIdentity.VersionKey)
             .Contains(ProductIdentity.VersionKey(version), StringComparer.Ordinal));

    private static Finding Outdated(InstalledApp app, ProductRelease release, string? affectedVersion)
    {
        return new(FeedData.FindingKey(app.Id, FindingType.Outdated, affectedVersion: affectedVersion),
            app.Id, FindingType.Outdated, FindingSeverity.Low)
        {
            AffectedVersion = affectedVersion,
            MatchedProductKey = release.Product,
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
        first.Type == FindingType.EndOfLife && first.Severity != second.Severity
            ? first.Severity > second.Severity ? first : second
            : Freshness(first.Freshness) >= Freshness(second.Freshness) ? first : second;

    private static DateTimeOffset Freshness(FeedFreshness? freshness) =>
        freshness?.PublishedAtUtc ?? freshness?.RetrievedAtUtc ?? DateTimeOffset.MinValue;
}
