using System.Security.Cryptography;
using System.Text;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using ThreatInventory.Core.Abstractions;
using ThreatInventory.Core.Configuration;
using ThreatInventory.Core.Control;
using ThreatInventory.Core.Intelligence;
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
            run ??= QueueProgress();
            if (run is null)
                await RefreshAsync(cancellationToken, null);
            else
                await run.ExecuteAsync(() => RefreshAsync(cancellationToken, run), cancellationToken);
        }
        finally
        {
            _lastFull = clock.GetTimestamp();
            _scan.Release();
        }
    }

    private async Task RefreshAsync(CancellationToken token, ScanProgressTracker.Run? run)
    {
        run?.StartPhase(0, _collectors.Length);
        var registered = await Task.WhenAll(_collectors.Select(async collector =>
        {
            var result = collector is IRegisteredAppSnapshot snapshot
                ? (Source: (DiscoverySource?)snapshot.Source, Apps: await snapshot.TryCollectSnapshotAsync(token))
                : (Source: (DiscoverySource?)null, Apps: await collector.CollectAsync(token));
            run?.Advance(0);
            return result;
        }));
        run?.CompletePhase(0);
        FileSystemSnapshot? files = null;
        if (_scanner is IAppFirstFileSystemScanner appFirst)
        {
            var registeredRoots = registered
                .Where(result => result.Source is DiscoverySource.Registry or DiscoverySource.Msix or DiscoverySource.Winget)
                .SelectMany(result => result.Apps ?? [])
                .Select(app => InstallRoot(app.InstallDirectory)).OfType<string>()
                .Distinct(OperatingSystem.IsWindows() ? StringComparer.OrdinalIgnoreCase : StringComparer.Ordinal)
                .ToArray();
            run?.StartPhase(1, null);
            files = await appFirst.ScanSnapshotAsync(options.Value.Discovery, registeredRoots,
                run is null ? null : () => run.Advance(1), token);
        }
        else if (run is not null && _scanner is IReportingFileSystemScanner reporting)
        {
            run.StartPhase(1, null);
            files = await reporting.ScanSnapshotAsync(options.Value.Discovery, () => run.Advance(1), token);
        }
        else if (_scanner is not null)
        {
            run?.StartPhase(1, 1, "scans");
            files = _scanner is ISnapshotFileSystemScanner scanner
                ? await scanner.ScanSnapshotAsync(options.Value.Discovery, token)
                : new FileSystemSnapshot(await _scanner.ScanAsync(options.Value.Discovery, token), []);
        }
        if (files is not null)
            run?.CompletePhase(1);
        else
            run?.SkipPhase(1);

        var unavailable = registered.Where(result => result.Apps is null).Select(result => result.Source).ToHashSet();
        foreach (var source in unavailable)
            logger.LogDebug("Discovery source {Source} was unavailable; retained its previous evidence.", source);

        run?.StartPhase(2, 1);
        var observedFiles = files?.Apps.Select(app => new ScanManifestEntry(DiscoverySource.FileSystem, app,
            files.Fingerprints.GetValueOrDefault(app.Id))).ToArray() ?? [];
        var observed = registered.SelectMany(result => (result.Apps ?? [])
            .Select(app => new ScanManifestEntry(result.Source, app))).Concat(observedFiles).ToArray();
        await stateStore.UpdateAsync(Reconcile, token);
        run?.CompletePhase(2);

        ThreatInventoryState Reconcile(ThreatInventoryState state)
        {
            var completed = clock.GetUtcNow();
            var previous = state.DiscoveryManifest ?? new ScanManifest();
            var unreadablePaths = files?.UnreadablePaths ?? [];
            var unreadableExactPaths = unreadablePaths.ToHashSet(StringComparer.Ordinal);
            var prunedPaths = (files?.PrunedPaths ?? [])
                .ToHashSet(OperatingSystem.IsWindows() ? StringComparer.OrdinalIgnoreCase : StringComparer.Ordinal);
            string[] caseAmbiguousPaths = [];
            if (OperatingSystem.IsWindows() && unreadablePaths.Count > 0)
            {
                var previousPaths = previous.Entries.Where(entry => entry.Source == DiscoverySource.FileSystem)
                    .Select(entry => entry.KeyId).Concat(state.Apps.SelectMany(app => app.Evidence)
                        .Where(evidence => evidence.Source == DiscoverySource.FileSystem)
                        .Select(evidence => evidence.Location).OfType<string>())
                    .Distinct(StringComparer.Ordinal).ToArray();
                caseAmbiguousPaths = unreadablePaths.Where(unreadable => !previousPaths.Any(path =>
                    Contains(unreadable, path, StringComparison.Ordinal))).ToArray();
            }

            bool FileWasNotCovered(string path)
            {
                if (files is null)
                    return true;
                if (unreadableExactPaths.Contains(path) || caseAmbiguousPaths.Contains(path, StringComparer.OrdinalIgnoreCase))
                    return true;
                if (!unreadablePaths.Any(unreadable => Contains(unreadable, path, StringComparison.Ordinal)) &&
                    !caseAmbiguousPaths.Any(unreadable => Contains(unreadable, path, StringComparison.OrdinalIgnoreCase)))
                    return false;
                for (var parent = Path.GetDirectoryName(path); parent is not null && prunedPaths.Count > 0;
                    parent = Path.GetDirectoryName(parent))
                    if (prunedPaths.Contains(parent))
                        return false;
                return true;
            }

            bool IsCovered(ScanManifestEntry entry) => entry.Source == DiscoverySource.FileSystem
                ? !FileWasNotCovered(entry.KeyId) : !unavailable.Contains(entry.Source);

            var manifest = previous.Reconcile(observed, IsCovered);
            var manifestSources = manifest.Entries.Select(entry => entry.Source).ToHashSet();
            var manifestPaths = manifest.Entries.Where(entry => entry.Source == DiscoverySource.FileSystem)
                .Select(entry => entry.KeyId).ToHashSet(StringComparer.Ordinal);

            bool KeepLegacyEvidence(VersionEvidence evidence) => evidence.Source == DiscoverySource.FileSystem
                ? evidence.Location is { } path
                    ? !manifestPaths.Contains(path) && FileWasNotCovered(path)
                    : files is null
                : unavailable.Contains(evidence.Source) && !manifestSources.Contains(evidence.Source);

            var intact = state.Apps.SelectMany(app => app.Evidence
                .Where(KeepLegacyEvidence)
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
            var apps = MergeApps(manifest.Entries.Select(entry => entry.App).Concat(intact), state.Apps);
            return StateReconciler.ReconcileFullDiscovery(state, apps, completed) with { DiscoveryManifest = manifest };
        }
    }

    private static InstalledApp[] MergeApps(IEnumerable<InstalledApp> apps, IReadOnlyList<InstalledApp> previous)
    {
        var knownVendors = previous.Where(app => !string.IsNullOrWhiteSpace(app.Vendor))
            .ToLookup(app => NormalizeProduct(app.ProductName), StringComparer.Ordinal);
        return ClusterByInstallRoot(apps
            .Where(app => !string.IsNullOrWhiteSpace(app.ProductName) && !string.IsNullOrWhiteSpace(app.InstalledVersion)))
            .GroupBy(app => NormalizeProduct(app.ProductName), StringComparer.Ordinal)
            .SelectMany(product =>
            {
                var groups = product.GroupBy(app => NormalizeProduct(app.Vendor ?? ""), StringComparer.Ordinal).ToArray();
                var known = groups.Where(group => group.Key.Length > 0).ToArray();
                if (known.Length == 1)
                    return new[] { (Product: product.Key, Vendor: known[0].Key, Apps: product.AsEnumerable()) };
                if (known.Length == 0 && knownVendors[product.Key].ToArray() is [var prior] &&
                    product.SelectMany(app => app.Evidence)
                        .Where(evidence => evidence is { Source: DiscoverySource.FileSystem, Location: not null })
                        .Intersect(prior.Evidence).Any())
                {
                    return new[] { (Product: product.Key, Vendor: NormalizeProduct(prior.Vendor!),
                        Apps: product.Select(app => app with { Vendor = prior.Vendor })) };
                }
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
                    Signer = CommonSigner(preferred),
                    InstallDirectory = preferred.Select(app => app.InstallDirectory)
                        .FirstOrDefault(directory => !string.IsNullOrWhiteSpace(directory)),
                    Evidence = preferred.SelectMany(app => app.Evidence).Distinct()
                        .OrderBy(evidence => evidence.Source).ThenBy(evidence => evidence.Version, StringComparer.Ordinal)
                        .ThenBy(evidence => evidence.Location, StringComparer.Ordinal)
                        .ThenBy(evidence => evidence.IsFileVersion).ToArray()
                };
            }).OrderBy(app => app.Id, StringComparer.Ordinal).ToArray();
    }

    private static IEnumerable<InstalledApp> ClusterByInstallRoot(IEnumerable<InstalledApp> apps)
    {
        var sources = apps.ToLookup(app => app.Evidence.Count > 0 &&
            app.Evidence.All(evidence => evidence.Source == DiscoverySource.FileSystem));
        var registered = sources[false].ToArray();
        var paths = OperatingSystem.IsWindows() ? StringComparer.OrdinalIgnoreCase : StringComparer.Ordinal;
        var roots = registered.Select((app, index) => (Root: InstallRoot(app.InstallDirectory), Index: index))
            .Where(entry => entry.Root is not null).ToLookup(entry => entry.Root!, entry => entry.Index, paths);
        var children = new Dictionary<int, List<InstalledApp>>();
        var standalone = new List<(string? Root, InstalledApp App)>();
        foreach (var binary in sources[true])
        {
            var directory = FullDirectory(binary.InstallDirectory) ??
                FullDirectory(Path.GetDirectoryName(binary.Evidence.FirstOrDefault(e => e.Location is not null)?.Location));
            int? parent = null;
            var insideRegisteredRoot = false;
            for (var ancestor = directory; ancestor is not null; ancestor = Path.GetDirectoryName(ancestor))
            {
                var candidates = roots[ancestor].ToArray();
                if (candidates.Length == 0)
                    continue;
                insideRegisteredRoot = true;
                if ((candidates.Length == 1 || candidates.Select(candidate =>
                    (NormalizeProduct(registered[candidate].ProductName), NormalizeProduct(registered[candidate].Vendor ?? "")))
                    .Distinct().Count() == 1) && CompatiblePublisher(registered[candidates[0]], binary))
                    parent = candidates[0];
                break;
            }
            if (parent is { } index)
            {
                if (!children.TryGetValue(index, out var group))
                    children[index] = group = [];
                group.Add(binary);
            }
            else
                standalone.Add((insideRegisteredRoot ? null : InstallRoot(binary.InstallDirectory), binary));
        }

        for (var index = 0; index < registered.Length; index++)
            yield return children.TryGetValue(index, out var group)
                ? AttachEvidence(registered[index], group, keepVendor: true) : registered[index];

        foreach (var group in standalone.GroupBy(entry => entry.Root, paths))
        {
            var files = group.Select(entry => entry.App).ToArray();
            if (group.Key is null || files.Length == 1 || files.Select(app => NormalizeProduct(app.Vendor ?? ""))
                .Where(vendor => vendor.Length > 0).Distinct(StringComparer.Ordinal).Skip(1).Any())
            {
                foreach (var file in files)
                    yield return file;
                continue;
            }
            var preferred = files.OrderByDescending(app =>
                    paths.Equals(Path.GetFileName(group.Key), app.ProductName))
                .ThenBy(app => app.ProductName, StringComparer.Ordinal).ThenBy(app => app.Id, StringComparer.Ordinal).First();
            yield return AttachEvidence(preferred, files.Where(app => !ReferenceEquals(app, preferred)), keepVendor: false)
                with { InstallDirectory = group.Key };
        }
    }

    private static bool CompatiblePublisher(InstalledApp parent, InstalledApp binary)
    {
        var parentPublishers = new[] { parent.Vendor, parent.Signer }.Select(FuzzyProductMatcher.Publisher)
            .Where(name => name.Length > 0).ToArray();
        var binaryPublishers = new[] { binary.Vendor, binary.Signer }.Select(FuzzyProductMatcher.Publisher)
            .Where(name => name.Length > 0).ToArray();
        return parentPublishers.Length == 0 || binaryPublishers.Length == 0 ||
            parentPublishers.Intersect(binaryPublishers, StringComparer.Ordinal).Any();
    }

    private static InstalledApp AttachEvidence(InstalledApp app, IEnumerable<InstalledApp> children, bool keepVendor)
    {
        var files = children.ToArray();
        var members = files.Prepend(app).ToArray();
        return app with
        {
            Vendor = keepVendor ? app.Vendor : members.Select(member => member.Vendor)
                .FirstOrDefault(vendor => !string.IsNullOrWhiteSpace(vendor)),
            Signer = app.Signer ?? CommonSigner(members),
            Evidence = app.Evidence.Concat(files.SelectMany(file =>
                file.Evidence.Any(evidence => evidence.Version == file.InstalledVersion) ? file.Evidence :
                    file.Evidence.Append(new VersionEvidence(DiscoverySource.FileSystem, file.InstalledVersion)
                        { Location = file.Evidence[0].Location }))).ToArray()
        };
    }

    private static string? CommonSigner(IEnumerable<InstalledApp> apps)
    {
        var signers = apps.Select(app => app.Signer).OfType<string>().Where(signer => !string.IsNullOrWhiteSpace(signer))
            .Distinct(StringComparer.OrdinalIgnoreCase).Take(2).ToArray();
        return signers.Length == 1 ? signers[0] : null;
    }

    private static string? FullDirectory(string? directory)
    {
        if (string.IsNullOrWhiteSpace(directory))
            return null;
        directory = Environment.ExpandEnvironmentVariables(directory.Trim().Trim('"'));
        if (!Path.IsPathFullyQualified(directory))
            return null;
        try { return Path.TrimEndingDirectorySeparator(Path.GetFullPath(directory)); }
        catch (Exception ex) when (ex is ArgumentException or IOException or NotSupportedException) { return null; }
    }

    private static string? InstallRoot(string? directory)
    {
        if (FullDirectory(directory) is not { } root || Path.GetDirectoryName(root) is null)
            return null;
        var relative = root[Path.GetPathRoot(root)!.Length..].Replace('\\', '/').ToLowerInvariant();
        return relative is "program files" or "program files (x86)" or "programdata" or "users" or "windows" or
            "program files/common files" or "program files (x86)/common files" or "bin" or "sbin" or "lib" or
            "lib64" or "opt" or "usr" or "usr/bin" or "usr/sbin" or "usr/lib" or "usr/lib64" or "usr/local" or
            "usr/local/bin" or "usr/local/sbin" or "usr/local/lib" or "home" or "var" or "tmp"
            ? null : root;
    }

    private static string NormalizeProduct(string product)
    {
        try { product = product.Normalize(NormalizationForm.FormKC); }
        catch (ArgumentException) { }
        return string.Join(' ', product.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries)).ToUpperInvariant();
    }

    private static bool Contains(string directory, string path, StringComparison comparison)
    {
        directory = Path.TrimEndingDirectorySeparator(directory);
        return directory.Equals(path, comparison) || (path.Length > directory.Length &&
            path.StartsWith(directory, comparison) && (Path.EndsInDirectorySeparator(directory) ||
                path[directory.Length] == Path.DirectorySeparatorChar || path[directory.Length] == Path.AltDirectorySeparatorChar));
    }
}
