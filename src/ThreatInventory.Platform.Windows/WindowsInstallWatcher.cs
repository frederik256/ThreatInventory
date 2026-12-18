using System.Runtime.CompilerServices;
using System.Threading.Channels;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using ThreatInventory.Core.Abstractions;
using ThreatInventory.Core.Configuration;
using ThreatInventory.Core.Models;

namespace ThreatInventory.Platform.Windows;

internal interface IInstallSignalSource
{
    IDisposable Subscribe(Action<InstallChange> publish, CancellationToken cancellationToken);
}

internal sealed class WindowsInstallWatcher(IEnumerable<IInstallSignalSource> sources, TimeProvider clock,
    TimeSpan debounce) : IInstallChangeBatchWatcher
{
    private const int SignalCapacity = 256;

    public async IAsyncEnumerable<InstallChange> WatchAsync(
        [EnumeratorCancellation] CancellationToken cancellationToken = default)
    {
        await foreach (var batch in WatchBatchesAsync(cancellationToken))
            foreach (var change in batch)
                yield return change;
    }

    public async IAsyncEnumerable<IReadOnlyList<InstallChange>> WatchBatchesAsync(
        [EnumeratorCancellation] CancellationToken cancellationToken = default)
    {
        var pending = Channel.CreateBounded<InstallChange>(new BoundedChannelOptions(SignalCapacity)
        {
            SingleReader = true
        });
        var overflow = 0;
        var subscriptions = new List<IDisposable>();
        void Publish(InstallChange change)
        {
            if (!pending.Writer.TryWrite(change))
            {
                var mask = change.Source is { } source ? 1 << (int)source : -1;
                Interlocked.Or(ref overflow, mask);
            }
        }

        try
        {
            foreach (var source in sources)
                subscriptions.Add(source.Subscribe(Publish, cancellationToken));
            while (await pending.Reader.WaitToReadAsync(cancellationToken))
            {
                await Task.Delay(debounce, clock, cancellationToken);
                var batch = new Dictionary<(DiscoverySource? Source, string Target), InstallChange>();
                for (var i = 0; i < SignalCapacity && pending.Reader.TryRead(out var change); i++)
                {
                    var target = change.Path is { } path && OperatingSystem.IsWindows()
                        ? path.ToUpperInvariant()
                        : change.Path ?? change.AppId;
                    batch[(change.Source, target)] = change;
                }
                var missed = Interlocked.Exchange(ref overflow, 0);
                foreach (var source in Enum.GetValues<DiscoverySource>())
                    if ((missed & (1 << (int)source)) != 0)
                        batch[(source, "")] = new InstallChange("", false) { Source = source };

                yield return batch.Values.Where(change => change.Path is null ||
                    !batch.ContainsKey((change.Source, ""))).ToArray();
            }
        }
        finally
        {
            pending.Writer.TryComplete();
            foreach (var subscription in subscriptions)
                subscription.Dispose();
        }
    }
}

internal sealed class FileSystemInstallSignals(IOptions<ThreatInventoryOptions> options,
    ILogger<FileSystemInstallSignals> logger) : IInstallSignalSource
{
    public IDisposable Subscribe(Action<InstallChange> publish, CancellationToken cancellationToken)
    {
        var policy = new ScanPaths(options.Value.Discovery);
        var subscriptions = new InstallSignalSubscriptions();
        void Signal(string path, bool removal)
        {
            if (policy.IsInScope(path))
                publish(new InstallChange("", removal) { Source = DiscoverySource.FileSystem, Path = path });
        }

        var roots = options.Value.Discovery.ScanRoots.Select(Path.GetFullPath).Select(Path.TrimEndingDirectorySeparator)
            .Distinct(ScanPaths.Comparer).ToArray();
        foreach (var root in roots.Where(root => !policy.IsExcluded(root) &&
            !roots.Any(other => !ScanPaths.Comparer.Equals(other, root) && ScanPaths.Contains(other, root))))
        {
            if (cancellationToken.IsCancellationRequested)
                break;
            FileSystemWatcher? watcher = null;
            try
            {
                if (!Directory.Exists(root))
                    continue;
                watcher = new FileSystemWatcher(root)
                {
                    IncludeSubdirectories = true, NotifyFilter = NotifyFilters.FileName | NotifyFilters.DirectoryName |
                        NotifyFilters.LastWrite
                };
                watcher.Created += (_, args) => Signal(args.FullPath, false);
                watcher.Changed += (_, args) =>
                {
                    if (ScanPaths.IsPeCandidate(args.FullPath))
                        Signal(args.FullPath, false);
                };
                watcher.Deleted += (_, args) => Signal(args.FullPath, true);
                watcher.Renamed += (_, args) => { Signal(args.OldFullPath, true); Signal(args.FullPath, false); };
                watcher.Error += (_, _) => publish(new InstallChange("", false) { Source = DiscoverySource.FileSystem });
                watcher.EnableRaisingEvents = true;
                subscriptions.Add(watcher);
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException)
            {
                watcher?.Dispose();
                logger.LogDebug(
                    "Could not subscribe to a discovery root ({ErrorType}).", ex.GetType().Name);
            }
        }
        return subscriptions;
    }
}

internal sealed class InstallSignalSubscriptions : IDisposable
{
    private readonly List<IDisposable> _subscriptions = [];

    public void Add(IDisposable subscription) => _subscriptions.Add(subscription);

    public void Dispose()
    {
        foreach (var subscription in _subscriptions)
            subscription.Dispose();
    }
}
