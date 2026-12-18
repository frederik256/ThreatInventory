using System.Security.Cryptography;
using System.Text;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using ThreatInventory.Core.Abstractions;
using ThreatInventory.Core.Configuration;
using ThreatInventory.Core.Control;
using ThreatInventory.Core.Models;

namespace ThreatInventory.Core;

public sealed class DiscoveryCoordinator(IEnumerable<IInstalledAppCollector> collectors,
    IEnumerable<IFileSystemScanner> scanners, IStateStore stateStore, IOptions<ThreatInventoryOptions> options,
    TimeProvider clock, ILogger<DiscoveryCoordinator> logger, ScanProgressTracker? progress = null)
{
    private readonly IInstalledAppCollector[] _collectors = collectors.ToArray();
    private readonly IFileSystemScanner? _scanner = scanners.SingleOrDefault();
    private readonly SemaphoreSlim _scan = new(1, 1);
    private long? _lastFull;

    public bool IsAvailable => _collectors.Length > 0 || _scanner is not null;
    internal TimeSpan Interval => options.Value.Schedule.FullDiscoveryInterval;

    public Task<bool> TryTriggerDiscoveryAsync(CancellationToken cancellationToken = default) =>
        TryFullDiscoveryAsync(respectCooldown: true, cancellationToken);

    internal async Task<bool> TryFullDiscoveryAsync(bool respectCooldown, CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        if (!TryReserveFullDiscovery(respectCooldown))
            return false;
        await RunReservedFullDiscoveryAsync(cancellationToken);
        return true;
    }

    internal bool TryReserveFullDiscovery(bool respectCooldown)
    {
        if (!IsAvailable || !_scan.Wait(0))
            return false;
        if (!respectCooldown || _lastFull is not { } finished ||
            clock.GetElapsedTime(finished) >= options.Value.Schedule.TriggerCooldown)
            return true;
        _scan.Release();
        return false;
    }

    internal ScanProgressTracker.Run? QueueProgress() => progress?.QueueDiscovery();

    internal async Task RunReservedFullDiscoveryAsync(CancellationToken cancellationToken,
        ScanProgressTracker.Run? run = null)
    {
        try
        {
            await RunRefreshAsync(true, [], cancellationToken, run);
        }
        finally
        {
            _lastFull = clock.GetTimestamp();
            _scan.Release();
        }
    }

    public async Task ApplyInstallChangesAsync(IReadOnlyList<InstallChange> changes,
        CancellationToken cancellationToken = default)
    {
        if (changes.Count == 0)
            return;
        await _scan.WaitAsync(cancellationToken);
        try { await RunRefreshAsync(false, changes, cancellationToken); }
        finally { _scan.Release(); }
    }

    private Task RunRefreshAsync(bool full, IReadOnlyList<InstallChange> changes, CancellationToken token,
        ScanProgressTracker.Run? run = null)
    {
        run ??= QueueProgress();
        return run is null ? RefreshAsync(full, changes, token, null) :
            run.ExecuteAsync(() => RefreshAsync(full, changes, token, run), token);
    }

    private async Task RefreshAsync(bool full, IReadOnlyList<InstallChange> changes, CancellationToken token,
        ScanProgressTracker.Run? run)
    {
        var sources = changes.Where(change => change.Source is not null)
            .Select(change => change.Source!.Value).ToHashSet();
        if (sources.Contains(DiscoverySource.Registry) || sources.Contains(DiscoverySource.Msix))
            sources.Add(DiscoverySource.Winget);
        var paths = changes.Where(change => change.Source == DiscoverySource.FileSystem && change.Path is not null)
            .Select(change => change.Path!).Distinct(PathComparer).ToArray();
        var scanAllFiles = full || changes.Any(change => change.Source == DiscoverySource.FileSystem && change.Path is null);
        var removed = changes.Where(change => change is { Source: null, IsRemoval: true } &&
            !string.IsNullOrWhiteSpace(change.AppId)).Select(change => change.AppId).ToArray();

        var collectors = _collectors.Where(collector => full ||
            collector is IRegisteredAppSnapshot snapshot && sources.Contains(snapshot.Source)).ToArray();
        run?.StartPhase(0, collectors.Length);
        var registered = await Task.WhenAll(collectors.Select(async collector =>
        {
            var result = collector is IRegisteredAppSnapshot snapshot
                ? (Source: (DiscoverySource?)snapshot.Source, Apps: await snapshot.TryCollectSnapshotAsync(token))
                : (Source: (DiscoverySource?)null, Apps: await collector.CollectAsync(token));
            run?.Advance(0);
            return result;
        }));
        run?.CompletePhase(0);
        var scoped = _scanner as IScopedFileSystemScanner;
        FileSystemSnapshot? files = null;
        if (scoped is not null && (scanAllFiles || paths.Length != 0))
        {
            var scope = scanAllFiles ? null : paths;
            if (run is not null && scoped is IReportingFileSystemScanner reporting)
            {
                run.StartPhase(1, null);
                files = await reporting.ScanSnapshotAsync(options.Value.Discovery, scope, () => run.Advance(1), token);
            }
            else
            {
                run?.StartPhase(1, 1, "scans");
                files = await scoped.ScanSnapshotAsync(options.Value.Discovery, scope, token);
            }
        }
        else if (scanAllFiles && _scanner is not null)
        {
            run?.StartPhase(1, 1, "scans");
            files = new FileSystemSnapshot(await _scanner.ScanAsync(options.Value.Discovery, token), []);
        }
        if (files is not null)
            run?.CompletePhase(1);
        else
            run?.SkipPhase(1);

        if (registered.All(result => result.Apps is null) && files is null && removed.Length == 0 && !full)
            return;

        var updatedSources = registered.Where(result => result.Apps is not null && result.Source.HasValue)
            .Select(result => result.Source!.Value).ToHashSet();
        foreach (var result in registered.Where(result => result.Source is { } source &&
            (full || sources.Contains(source)) && result.Apps is null))
            logger.LogDebug("Discovery source {Source} was unavailable; retained its previous evidence.", result.Source);

        run?.StartPhase(2, 1);
        var discovered = registered.SelectMany(result => result.Apps ?? []).Concat(files?.Apps ?? []).ToArray();
        await stateStore.UpdateAsync(Reconcile, token);
        run?.CompletePhase(2);

        ThreatInventoryState Reconcile(ThreatInventoryState state)
        {
            var completed = clock.GetUtcNow();
            if (removed.Length > 0)
                state = StateReconciler.ReconcileRemovals(state, removed, completed);

            var intact = state.Apps.SelectMany(app => app.Evidence
                .Where(KeepEvidence)
                .GroupBy(evidence => (evidence.Source, evidence.Location))
                .Select(group =>
                {
                    var version = group.OrderBy(evidence => evidence.IsFileVersion)
                        .ThenByDescending(evidence => evidence.Version == app.InstalledVersion)
                        .ThenBy(evidence => Version.TryParse(evidence.Version, out var parsed) ? parsed : null)
                        .ThenBy(evidence => evidence.Version, StringComparer.Ordinal)
                        .First();
                    return app with
                    {
                        InstalledVersion = version.Version,
                        InstallDirectory = group.Key.Source == DiscoverySource.FileSystem &&
                            group.Key.Location is { } path ? Path.GetDirectoryName(path) : group.Key.Location,
                        Evidence = group.ToArray()
                    };
                }));
            var apps = MergeApps(discovered.Concat(intact));
            var reconciled = StateReconciler.ReconcileFullDiscovery(state, apps, completed);
            if (!full)
            {
                reconciled = reconciled with { LastDiscoveryScanUtc = state.LastDiscoveryScanUtc };
                if (removed.Length == 0 && SameApps(state.Apps, reconciled.Apps) &&
                    state.Findings.SequenceEqual(reconciled.Findings) && state.Snoozes.SequenceEqual(reconciled.Snoozes))
                    return state;
            }
            return reconciled;
        }

        bool KeepEvidence(VersionEvidence evidence)
        {
            if (updatedSources.Contains(evidence.Source))
                return false;
            if (evidence.Source == DiscoverySource.FileSystem && files is not null)
            {
                if (evidence.Location is not { } location)
                    return !scanAllFiles;
                if (scanAllFiles || paths.Any(path => Contains(path, location)))
                    return files.UnreadablePaths.Any(path => Contains(path, location));
            }
            return !full || evidence.Source == DiscoverySource.FileSystem ||
                _collectors.OfType<IRegisteredAppSnapshot>().Any(collector => collector.Source == evidence.Source);
        }
    }

    private static bool SameApps(IReadOnlyList<InstalledApp> before, IReadOnlyList<InstalledApp> after) =>
        before.Count == after.Count && before.Zip(after).All(pair =>
            pair.First == (pair.Second with { Evidence = pair.First.Evidence }) &&
            pair.First.Evidence.SequenceEqual(pair.Second.Evidence));

    private static InstalledApp[] MergeApps(IEnumerable<InstalledApp> apps) => apps
        .Where(app => !string.IsNullOrWhiteSpace(app.ProductName) && !string.IsNullOrWhiteSpace(app.InstalledVersion))
        .GroupBy(app => NormalizeProduct(app.ProductName), StringComparer.Ordinal)
        .SelectMany(product =>
        {
            var groups = product.GroupBy(app => NormalizeProduct(app.Vendor ?? ""), StringComparer.Ordinal).ToArray();
            var known = groups.Where(group => group.Key.Length > 0).ToArray();
            if (known.Length == 1)
                return new[] { (Product: product.Key, Vendor: known[0].Key, Apps: product.AsEnumerable()) };
            return groups.Select(group => (Product: product.Key, Vendor: group.Key, Apps: group.AsEnumerable()));
        })
        .Select(group =>
        {
            var preferred = group.Apps.OrderBy(app => app.Evidence.Select(evidence => evidence.Source).DefaultIfEmpty().Min())
                .ThenBy(app => Version.TryParse(app.InstalledVersion, out var version) ? version : null)
                .ThenBy(app => app.InstalledVersion, StringComparer.Ordinal)
                .ThenBy(app => app.ProductName, StringComparer.Ordinal)
                .ThenBy(app => app.Vendor, StringComparer.Ordinal)
                .ThenBy(app => app.InstallDirectory, StringComparer.Ordinal)
                .ThenBy(app => app.Id, StringComparer.Ordinal).ToArray();
            var key = $"{group.Product.Length}:{group.Product}{group.Vendor}";
            var id = Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(key)));
            return preferred[0] with
            {
                Id = id,
                Vendor = preferred.Select(app => app.Vendor).FirstOrDefault(vendor => !string.IsNullOrWhiteSpace(vendor)),
                InstallDirectory = preferred.Select(app => app.InstallDirectory)
                    .FirstOrDefault(directory => !string.IsNullOrWhiteSpace(directory)),
                Evidence = preferred.SelectMany(app => app.Evidence).Distinct()
                    .OrderBy(evidence => evidence.Source).ThenBy(evidence => evidence.Version, StringComparer.Ordinal)
                    .ThenBy(evidence => evidence.Location, StringComparer.Ordinal)
                    .ThenBy(evidence => evidence.IsFileVersion).ToArray()
            };
        }).OrderBy(app => app.Id, StringComparer.Ordinal).ToArray();

    private static string NormalizeProduct(string product)
    {
        try { product = product.Normalize(NormalizationForm.FormKC); }
        catch (ArgumentException) { }
        return string.Join(' ', product.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries)).ToUpperInvariant();
    }

    private static StringComparison PathComparison => OperatingSystem.IsWindows() ?
        StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal;
    private static StringComparer PathComparer => OperatingSystem.IsWindows() ?
        StringComparer.OrdinalIgnoreCase : StringComparer.Ordinal;

    private static bool Contains(string directory, string path)
    {
        directory = Path.TrimEndingDirectorySeparator(directory);
        return directory.Equals(path, PathComparison) || (path.Length > directory.Length &&
            path.StartsWith(directory, PathComparison) && (Path.EndsInDirectorySeparator(directory) ||
                path[directory.Length] == Path.DirectorySeparatorChar || path[directory.Length] == Path.AltDirectorySeparatorChar));
    }
}
