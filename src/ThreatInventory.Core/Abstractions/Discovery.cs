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

public interface IScopedFileSystemScanner : IFileSystemScanner
{
    Task<FileSystemSnapshot> ScanSnapshotAsync(DiscoveryOptions options, IReadOnlyList<string>? paths,
        CancellationToken cancellationToken);
}

public interface IReportingFileSystemScanner : IScopedFileSystemScanner
{
    Task<FileSystemSnapshot> ScanSnapshotAsync(DiscoveryOptions options, IReadOnlyList<string>? paths,
        Action? fileProcessed, CancellationToken cancellationToken);
}

public sealed record FileSystemSnapshot(IReadOnlyList<InstalledApp> Apps, IReadOnlyList<string> UnreadablePaths);

public interface IInstallWatcher
{
    IAsyncEnumerable<InstallChange> WatchAsync(CancellationToken cancellationToken = default);
}

public interface IInstallChangeBatchWatcher : IInstallWatcher
{
    IAsyncEnumerable<IReadOnlyList<InstallChange>> WatchBatchesAsync(CancellationToken cancellationToken = default);
}

public sealed record InstallChange(string AppId, bool IsRemoval)
{
    public DiscoverySource? Source { get; init; }
    public string? Path { get; init; }
}
