using ThreatInventory.Core.Configuration;
using ThreatInventory.Core.Models;

namespace ThreatInventory.Core.Abstractions;

public interface IInstalledAppCollector
{
    Task<IReadOnlyList<InstalledApp>> CollectAsync(CancellationToken cancellationToken = default);
}

public interface IFileSystemScanner
{
    Task<IReadOnlyList<InstalledApp>> ScanAsync(DiscoveryOptions options, CancellationToken cancellationToken = default);
}

public interface IInstallWatcher
{
    IAsyncEnumerable<InstallChange> WatchAsync(CancellationToken cancellationToken = default);
}

public sealed record InstallChange(string AppId, bool IsRemoval);
