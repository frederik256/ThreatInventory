using ThreatInventory.Core.Configuration;
using ThreatInventory.Core.Models;

namespace ThreatInventory.Core.Abstractions;

public interface IInstalledAppCollector
{
    Task<IReadOnlyList<InstalledApp>> CollectAsync(CancellationToken cancellationToken = default);
}

public interface IRegisteredAppSnapshot : IInstalledAppCollector
{
    DiscoverySource Source { get; }
    Task<IReadOnlyList<InstalledApp>?> TryCollectSnapshotAsync(CancellationToken cancellationToken);
}

public interface IFileSystemScanner
{
    Task<IReadOnlyList<InstalledApp>> ScanAsync(DiscoveryOptions options, CancellationToken cancellationToken = default);
}

public interface ISnapshotFileSystemScanner : IFileSystemScanner
{
    Task<FileSystemSnapshot> ScanSnapshotAsync(DiscoveryOptions options, CancellationToken cancellationToken);
}

public interface IReportingFileSystemScanner : ISnapshotFileSystemScanner
{
    Task<FileSystemSnapshot> ScanSnapshotAsync(DiscoveryOptions options,
        Action? fileProcessed, CancellationToken cancellationToken);
}

public interface IAppFirstFileSystemScanner : IReportingFileSystemScanner
{
    Task<FileSystemSnapshot> ScanSnapshotAsync(DiscoveryOptions options, IReadOnlyCollection<string> registeredRoots,
        Action? fileProcessed, CancellationToken cancellationToken);
}

public sealed record FileSystemSnapshot(IReadOnlyList<InstalledApp> Apps, IReadOnlyList<string> UnreadablePaths)
{
    public IReadOnlyCollection<string> PrunedPaths { get; init; } = [];
    public IReadOnlyDictionary<string, BinaryFingerprint> Fingerprints { get; init; } =
        new Dictionary<string, BinaryFingerprint>();
}
