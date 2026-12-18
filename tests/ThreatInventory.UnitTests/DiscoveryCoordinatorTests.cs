using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using System.Threading.Channels;
using ThreatInventory.Core;
using ThreatInventory.Core.Abstractions;
using ThreatInventory.Core.Configuration;
using ThreatInventory.Core.Intelligence;
using ThreatInventory.Core.Models;
using ThreatInventory.Platform.Windows;
using Xunit;

namespace ThreatInventory.UnitTests;

public sealed class DiscoveryCoordinatorTests
{
    private static readonly string Executable = Path.Combine(Path.GetTempPath(), "Editor", "editor.exe");

    [Fact]
    public async Task WorkerWaitsForLongDiscoveryIntervalsInCancellableChunks()
    {
        var scanner = new Scanner();
        var store = new StateStore();
        var scheduler = new ScheduledClock();
        var settings = new ThreatInventoryOptions
        {
            Schedule = new ScheduleOptions { FullDiscoveryInterval = TimeSpan.FromDays(90) + TimeSpan.FromHours(1) }
        };
        var coordinator = new DiscoveryCoordinator([], [scanner], store, Options.Create(settings), scheduler,
            NullLogger<DiscoveryCoordinator>.Instance);
        using var worker = new InventoryWorker(NullLogger<InventoryWorker>.Instance, coordinator, clock: scheduler);
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(5));
        await worker.StartAsync(timeout.Token);

        for (var step = 0; step < 4; step++)
        {
            var timer = await scheduler.Timers.Reader.ReadAsync(timeout.Token);
            Assert.Equal(step < 3 ? TimeSpan.FromDays(30) : TimeSpan.FromHours(1), timer.Due);
            Assert.Equal(1, scanner.Calls);
            timer.Fire();
        }

        Assert.Equal(TimeSpan.FromDays(30), (await scheduler.Timers.Reader.ReadAsync(timeout.Token)).Due);
        Assert.Equal(2, scanner.Calls);
        await worker.StopAsync(timeout.Token);
        Assert.True(worker.ExecuteTask!.IsCanceled);
    }

    [Fact]
    public async Task IntelligenceDoesNotRestoreFindingsForAppsRemovedDuringItsRun()
    {
        var registry = new Collector { Snapshot = [App(DiscoverySource.Registry, "Editor", "1.2")] };
        var store = new StateStore();
        var clock = new Clock();
        var coordinator = Coordinator(registry, new Scanner(), store, clock);
        Assert.True(await coordinator.TryTriggerDiscoveryAsync());
        var installed = Assert.Single(store.State.Apps);
        store.State = WithFinding(store.State, installed.Id);

        var feed = new BlockingFeed();
        var engine = new IntelligenceEngine(store, [feed], clock, NullLogger<IntelligenceEngine>.Instance);
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(5));
        var pending = engine.RunAsync(timeout.Token);
        await feed.Started.Task.WaitAsync(timeout.Token);

        registry.Snapshot = [];
        await coordinator.ApplyInstallChangesAsync([new("", true) { Source = DiscoverySource.Registry }], timeout.Token);
        feed.Result.SetResult(new IntelligenceFeedResult(
            [new("new-finding", installed.Id, FindingType.Vulnerability, FindingSeverity.High)], null));
        await pending;

        Assert.Empty(store.State.Apps);
        Assert.Empty(store.State.Snoozes);
        var historical = Assert.Single(store.State.Findings);
        Assert.Equal("finding", historical.Id);
        Assert.Equal(FindingStatus.Resolved, historical.Status);
        Assert.NotNull(store.State.LastDiscoveryScanUtc);
        Assert.NotNull(store.State.LastIntelScanUtc);
    }

    [Fact]
    public async Task SameNameProductsFromDifferentVendorsGetDistinctIds()
    {
        var registry = new Collector { Snapshot =
            [App(DiscoverySource.Registry, "Editor", "1.2") with { Vendor = "Acme" },
             App(DiscoverySource.Registry, "Editor", "2.3") with { Vendor = "Other" }] };
        var scanner = new Scanner
        {
            Snapshot = new([App(DiscoverySource.FileSystem, "editor", "1.2", Executable) with { Vendor = " ACME " },
                App(DiscoverySource.FileSystem, "Editor", "3.4", Executable + ".bin")], [])
        };
        var store = new StateStore();
        var coordinator = Coordinator(registry, scanner, store, new Clock());
        Assert.True(await coordinator.TryTriggerDiscoveryAsync());
        Assert.Equal(3, store.State.Apps.Select(app => app.Id).Distinct().Count());
        Assert.Equal(2, Assert.Single(store.State.Apps, app => app.Vendor == "Acme").Evidence.Count);
        Assert.Single(Assert.Single(store.State.Apps, app => app.Vendor == "Other").Evidence);
        Assert.Single(Assert.Single(store.State.Apps, app => app.Vendor is null).Evidence);
    }

    [Fact]
    public async Task ScopedHooksKeepRemainingEvidenceThenReconcileTheLastRemoval()
    {
        var registry = new Collector { Snapshot = [App(DiscoverySource.Registry, "Example  Editor", "1.2") with
            { Vendor = "Vendor", InstallDirectory = Path.Combine(Path.GetTempPath(), "Uninstalled") }] };
        var portable = App(DiscoverySource.FileSystem, "example editor", "2.2.1", Executable) with
        {
            InstallDirectory = Path.GetDirectoryName(Executable),
            Evidence = [new(DiscoverySource.FileSystem, "1.0.0") { Location = Executable, IsFileVersion = true },
                new(DiscoverySource.FileSystem, "2.2.1") { Location = Executable }]
        };
        var scanner = new Scanner { Snapshot = new([portable], []) };
        var store = new StateStore();
        var coordinator = Coordinator(registry, scanner, store, new Clock());
        Assert.True(await coordinator.TryTriggerDiscoveryAsync());
        var installed = Assert.Single(store.State.Apps);
        Assert.Equal("1.2", installed.InstalledVersion);
        Assert.Equal(3, installed.Evidence.Count);
        var scannedAt = store.State.LastDiscoveryScanUtc;
        Assert.NotNull(scannedAt);
        store.State = WithFinding(store.State, installed.Id);

        registry.Snapshot = [];
        await coordinator.ApplyInstallChangesAsync([new("", true) { Source = DiscoverySource.Registry }]);
        var remaining = Assert.Single(store.State.Apps);
        Assert.Equal(installed.Id, remaining.Id);
        Assert.Equal("2.2.1", remaining.InstalledVersion);
        Assert.Equal(Path.GetDirectoryName(Executable), remaining.InstallDirectory);
        Assert.Equal(2, remaining.Evidence.Count);
        Assert.All(remaining.Evidence, evidence => Assert.Equal(DiscoverySource.FileSystem, evidence.Source));
        Assert.Equal(FindingStatus.Snoozed, Assert.Single(store.State.Findings).Status);
        Assert.Equal(1, scanner.Calls);

        scanner.Snapshot = new([], []);
        await coordinator.ApplyInstallChangesAsync([new("", true) { Source = DiscoverySource.FileSystem, Path = Executable }]);
        Assert.Equal(Executable, Assert.Single(scanner.Paths!));
        Assert.Empty(store.State.Apps);
        Assert.Equal(FindingStatus.Resolved, Assert.Single(store.State.Findings).Status);
        Assert.NotNull(Assert.Single(store.State.Findings).ResolvedAtUtc);
        Assert.Empty(store.State.Snoozes);
        Assert.Equal(scannedAt, store.State.LastDiscoveryScanUtc);
    }

    [Fact]
    public async Task FailedSourcesAndUnreadablePathsAreNotMistakenForAbsence()
    {
        var registry = new Collector { Snapshot = [App(DiscoverySource.Registry, "Registry Editor", "1.2")] };
        var scanner = new Scanner
        {
            Snapshot = new([App(DiscoverySource.FileSystem, "Portable Editor", "1.2", Executable)], [])
        };
        var store = new StateStore();
        var clock = new Clock();
        var coordinator = Coordinator(registry, scanner, store, clock);
        Assert.True(await coordinator.TryTriggerDiscoveryAsync());
        var firstIds = store.State.Apps.Select(app => app.Id).ToArray();

        registry.Snapshot = null;
        scanner.Snapshot = new([], [Path.GetDirectoryName(Executable)!]);
        clock.Advance(TimeSpan.FromMinutes(5));
        Assert.True(await coordinator.TryTriggerDiscoveryAsync());
        Assert.Equal(firstIds, store.State.Apps.Select(app => app.Id));

        registry.Snapshot = [];
        scanner.Snapshot = new([], []);
        clock.Advance(TimeSpan.FromMinutes(5));
        Assert.True(await coordinator.TryTriggerDiscoveryAsync());
        Assert.Empty(store.State.Apps);
    }

    [Fact]
    public async Task UnavailableAllUserMsixSnapshotDoesNotEraseOtherUsersApps()
    {
        var msix = new Collector(DiscoverySource.Msix)
        {
            Snapshot = [App(DiscoverySource.Msix, "Other user's Editor", "1.2")]
        };
        var store = new StateStore();
        var coordinator = Coordinator(msix, new Scanner(), store, new Clock());
        Assert.True(await coordinator.TryTriggerDiscoveryAsync());
        var installed = Assert.Single(store.State.Apps);

        msix.Snapshot = null;
        var signal = new InstallChange("", false) { Source = DiscoverySource.Msix };
        await coordinator.ApplyInstallChangesAsync([signal]);
        Assert.Equal(installed.Id, Assert.Single(store.State.Apps).Id);

        msix.Snapshot = [];
        await coordinator.ApplyInstallChangesAsync([signal]);
        Assert.Empty(store.State.Apps);
    }

    [Fact]
    public async Task ManualTriggersAreSingleFlightAndRespectCooldown()
    {
        var settle = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var registry = new Collector { BlockOn = settle.Task };
        var scanner = new Scanner();
        var store = new StateStore();
        var clock = new Clock();
        var coordinator = Coordinator(registry, scanner, store, clock);

        var first = coordinator.TryTriggerDiscoveryAsync();
        Assert.False(await coordinator.TryTriggerDiscoveryAsync());
        settle.SetResult();
        Assert.True(await first);
        Assert.False(await coordinator.TryTriggerDiscoveryAsync());
        Assert.Equal(1, registry.Calls);
        clock.Advance(TimeSpan.FromMinutes(5));
        Assert.True(await coordinator.TryTriggerDiscoveryAsync());
        Assert.Equal(2, registry.Calls);
    }

    [Fact]
    public async Task BackgroundTriggerRejectsRequestsDuringStartupCooldownAndAnInFlightScan()
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(5));
        var running = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var settle = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var registry = new Collector();
        var clock = new Clock();
        var schedule = new ScheduledClock();
        var coordinator = Coordinator(registry, new Scanner(), new StateStore(), clock);
        using var worker = new InventoryWorker(NullLogger<InventoryWorker>.Instance, coordinator, clock: schedule);
        await worker.StartAsync(timeout.Token);
        try
        {
            await schedule.Timers.Reader.ReadAsync(timeout.Token);
            Assert.False(worker.TryQueueDiscovery());
            registry.BlockOn = settle.Task;
            registry.OnCollect = () => running.SetResult();
            clock.Advance(TimeSpan.FromMinutes(5));

            Assert.True(worker.TryQueueDiscovery());
            await running.Task.WaitAsync(timeout.Token);
            Assert.False(worker.TryQueueDiscovery());
            Assert.Equal(2, registry.Calls);
        }
        finally
        {
            settle.TrySetResult();
            await worker.StopAsync(timeout.Token);
        }
    }

    [Fact]
    public async Task ExplicitAppRemovalResolvesItsFindingWithoutRunningScan()
    {
        var registry = new Collector();
        var scanner = new Scanner();
        var app = App(DiscoverySource.Registry, "Editor", "1.2");
        var store = new StateStore { State = WithFinding(new ThreatInventoryState { Apps = [app] }, app.Id) };
        await Coordinator(registry, scanner, store, new Clock()).ApplyInstallChangesAsync([new(app.Id, true)]);
        Assert.Empty(store.State.Apps);
        Assert.Equal(FindingStatus.Resolved, Assert.Single(store.State.Findings).Status);
        Assert.Empty(store.State.Snoozes);
        Assert.Equal(0, registry.Calls);
        Assert.Equal(0, scanner.Calls);
    }

    [Fact]
    public async Task NoOpFileNotificationsDoNotRewriteState()
    {
        var store = new StateStore();
        var coordinator = Coordinator(new Collector(), new Scanner(), store, new Clock());
        Assert.True(await coordinator.TryTriggerDiscoveryAsync());
        var previous = store.State;
        await coordinator.ApplyInstallChangesAsync([new("", false) { Source = DiscoverySource.FileSystem, Path = Executable }]);
        Assert.Same(previous, store.State);
    }

    [Fact]
    public async Task WatcherCoalescesRepeatedPathsAndEmitsInstallsAndRemovals()
    {
        var source = new SignalSource(
            [new("", false) { Source = DiscoverySource.FileSystem, Path = Executable },
             new("", true) { Source = DiscoverySource.FileSystem, Path = Executable },
             new("", false) { Source = DiscoverySource.Registry }]);
        var watcher = new WindowsInstallWatcher([source], TimeProvider.System, TimeSpan.FromMilliseconds(10));
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(5));
        await using (var batches = watcher.WatchBatchesAsync(timeout.Token).GetAsyncEnumerator())
        {
            Assert.True(await batches.MoveNextAsync());
            Assert.Equal(2, batches.Current.Count);
            Assert.True(Assert.Single(batches.Current, item => item.Path == Executable).IsRemoval);
            Assert.False(Assert.Single(batches.Current, item => item.Source == DiscoverySource.Registry).IsRemoval);
        }
        Assert.True(source.Disposed);
    }

    [Fact]
    public async Task WatcherOverflowRequestsOneFilesystemReconciliation()
    {
        var source = new SignalSource(Enumerable.Range(0, 400).Select(index =>
            new InstallChange("", false) { Source = DiscoverySource.FileSystem, Path = Executable + index }));
        var watcher = new WindowsInstallWatcher([source], TimeProvider.System, TimeSpan.FromMilliseconds(10));
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(5));
        await using var batches = watcher.WatchBatchesAsync(timeout.Token).GetAsyncEnumerator();
        Assert.True(await batches.MoveNextAsync());
        var change = Assert.Single(batches.Current);
        Assert.Equal(DiscoverySource.FileSystem, change.Source);
        Assert.Null(change.Path);
    }

    [Fact]
    public async Task WatcherOverflowRecoversEvenDuringManualCooldown()
    {
        var store = new StateStore();
        var scanner = new Scanner
        {
            Snapshot = new([App(DiscoverySource.FileSystem, "Editor", "1.2", Executable)], [])
        };
        var coordinator = Coordinator(new Collector(), scanner, store, new Clock());
        Assert.True(await coordinator.TryTriggerDiscoveryAsync());
        Assert.Single(store.State.Apps);
        Assert.False(await coordinator.TryTriggerDiscoveryAsync());

        scanner.Snapshot = new([], []);
        await coordinator.ApplyInstallChangesAsync([new("", false) { Source = DiscoverySource.FileSystem }]);
        Assert.Equal(2, scanner.Calls);
        Assert.Null(scanner.Paths);
        Assert.Empty(store.State.Apps);
    }

    [Fact]
    public async Task WatcherWithNoEventsStopsOnCancellation()
    {
        var source = new SignalSource([]);
        var watcher = new WindowsInstallWatcher([source], TimeProvider.System, TimeSpan.FromMilliseconds(10));
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(5));
        await using var batches = watcher.WatchBatchesAsync(timeout.Token).GetAsyncEnumerator();
        var next = batches.MoveNextAsync();
        Assert.False(next.IsCompleted);
        await timeout.CancelAsync();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => next.AsTask());
        Assert.True(source.Disposed);
    }

    private static DiscoveryCoordinator Coordinator(Collector collector, Scanner scanner, StateStore store, Clock clock) =>
        new([collector], [scanner], store, Options.Create(new ThreatInventoryOptions()), clock,
            NullLogger<DiscoveryCoordinator>.Instance);

    private static InstalledApp App(DiscoverySource source, string name, string version, string? path = null) =>
        new("source-id", name, version) { Evidence = [new(source, version) { Location = path }] };

    private static ThreatInventoryState WithFinding(ThreatInventoryState state, string appId) => state with
    {
        Findings = [new("finding", appId, FindingType.Vulnerability, FindingSeverity.High) { Status = FindingStatus.Snoozed }],
        Snoozes = [new("finding", DateTimeOffset.MaxValue, "Later")]
    };

    private sealed class StateStore : IStateStore
    {
        public ThreatInventoryState State { get; set; } = new();
        public Task<ThreatInventoryState> LoadAsync(CancellationToken cancellationToken = default) => Task.FromResult(State);
        public Task UpdateAsync(Func<ThreatInventoryState, ThreatInventoryState> update,
            CancellationToken cancellationToken = default) => SaveAsync(update(State), cancellationToken);
        public Task SaveAsync(ThreatInventoryState state, CancellationToken cancellationToken = default)
        {
            State = state;
            return Task.CompletedTask;
        }
    }

    private sealed class Collector(DiscoverySource source = DiscoverySource.Registry) : IRegisteredAppSnapshot
    {
        public DiscoverySource Source => source;
        public IReadOnlyList<InstalledApp>? Snapshot { get; set; } = [];
        public Task BlockOn { get; set; } = Task.CompletedTask;
        public Action? OnCollect { get; set; }
        public int Calls { get; private set; }
        public async Task<IReadOnlyList<InstalledApp>?> TryCollectSnapshotAsync(CancellationToken cancellationToken)
        {
            Calls++;
            OnCollect?.Invoke();
            await BlockOn.WaitAsync(cancellationToken);
            return Snapshot;
        }
        public async Task<IReadOnlyList<InstalledApp>> CollectAsync(CancellationToken cancellationToken = default) =>
            await TryCollectSnapshotAsync(cancellationToken) ?? [];
    }

    private sealed class BlockingFeed : IIntelligenceFeed
    {
        public string Name => "test";
        public TaskCompletionSource Started { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
        public TaskCompletionSource<IntelligenceFeedResult> Result { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);

        public Task<IntelligenceFeedResult> QueryAsync(IReadOnlyList<InstalledApp> apps, FeedCacheEntry? cache,
            CancellationToken cancellationToken = default)
        {
            Started.SetResult();
            return Result.Task.WaitAsync(cancellationToken);
        }
    }

    private sealed class Scanner : IScopedFileSystemScanner
    {
        public FileSystemSnapshot Snapshot { get; set; } = new([], []);
        public IReadOnlyList<string>? Paths { get; private set; }
        public int Calls { get; private set; }
        public Task<FileSystemSnapshot> ScanSnapshotAsync(DiscoveryOptions options, IReadOnlyList<string>? paths,
            CancellationToken cancellationToken)
        {
            Calls++;
            Paths = paths;
            return Task.FromResult(Snapshot);
        }
        public Task<IReadOnlyList<InstalledApp>> ScanAsync(DiscoveryOptions options, CancellationToken cancellationToken = default) =>
            Task.FromResult(Snapshot.Apps);
    }

    private sealed class Clock : TimeProvider
    {
        private TimeSpan _elapsed;
        public override long TimestampFrequency => TimeSpan.TicksPerSecond;
        public override long GetTimestamp() => _elapsed.Ticks;
        public override DateTimeOffset GetUtcNow() => DateTimeOffset.UnixEpoch + _elapsed;
        public void Advance(TimeSpan time) => _elapsed += time;
    }

    private sealed class ScheduledClock : TimeProvider
    {
        public Channel<ScheduledTimer> Timers { get; } = Channel.CreateUnbounded<ScheduledTimer>();

        public override ITimer CreateTimer(TimerCallback callback, object? state, TimeSpan dueTime, TimeSpan period)
        {
            var timer = new ScheduledTimer(dueTime, callback, state);
            Assert.True(Timers.Writer.TryWrite(timer));
            return timer;
        }
    }

    private sealed class ScheduledTimer(TimeSpan due, TimerCallback callback, object? state) : ITimer
    {
        public TimeSpan Due => due;
        public void Fire() => callback(state);
        public bool Change(TimeSpan dueTime, TimeSpan period) => throw new NotSupportedException();
        public void Dispose() { }
        public ValueTask DisposeAsync() => ValueTask.CompletedTask;
    }

    private sealed class SignalSource(IEnumerable<InstallChange> signals) : IInstallSignalSource, IDisposable
    {
        public bool Disposed { get; private set; }
        public IDisposable Subscribe(Action<InstallChange> publish, CancellationToken cancellationToken)
        {
            foreach (var signal in signals)
                publish(signal);
            return this;
        }
        public void Dispose() => Disposed = true;
    }
}
