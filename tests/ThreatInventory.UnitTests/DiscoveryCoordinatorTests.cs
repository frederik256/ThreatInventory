using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using System.Threading.Channels;
using ThreatInventory.Core;
using ThreatInventory.Core.Abstractions;
using ThreatInventory.Core.Configuration;
using ThreatInventory.Core.Intelligence;
using ThreatInventory.Core.Models;
using ThreatInventory.Core.Secrets;
using ThreatInventory.Core.State;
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
        clock.Advance(TimeSpan.FromMinutes(5));
        Assert.True(await coordinator.TryTriggerDiscoveryAsync(timeout.Token));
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
    public async Task InstallRootsUseDeepestRegistrationAndKeepBothBinaryVersions()
    {
        var container = OperatingSystem.IsWindows()
            ? Path.Combine(Path.GetPathRoot(Path.GetTempPath())!, "Program Files") : "/opt";
        var root = Path.Combine(container, "Suite");
        var nested = Path.Combine(root, "Child");
        var child = Path.Combine(nested, "bin", "service.exe");
        var sibling = Path.Combine(root + "Plus", "service.exe");
        var registry = new Collector { Snapshot = [
            Registered("Container", container), Registered("Suite", root), Registered("Child", nested)] };
        var scanner = new Scanner { Snapshot = new([
            App(DiscoverySource.FileSystem, "Worker Service", "1.1", child) with
            {
                Signer = "Acme Inc.",
                Evidence = [
                    new(DiscoverySource.FileSystem, "1.1") { Location = child },
                    new(DiscoverySource.FileSystem, "1.2") { Location = child, IsFileVersion = true }]
            },
            App(DiscoverySource.FileSystem, "Unrelated", "2.0", sibling)], []) };
        var store = new StateStore();

        Assert.True(await Coordinator(registry, scanner, store, new Clock()).TryTriggerDiscoveryAsync());

        var app = Assert.Single(store.State.Apps, app => app.ProductName == "Child");
        Assert.Equal("3.0", app.InstalledVersion);
        Assert.Equal("Acme Inc.", app.Signer);
        Assert.Equal(["1.1", "1.2"], app.Evidence.Where(evidence => evidence.Location == child)
            .Select(evidence => evidence.Version));
        Assert.Single(Assert.Single(store.State.Apps, app => app.ProductName == "Suite").Evidence);
        Assert.Single(Assert.Single(store.State.Apps, app => app.ProductName == "Container").Evidence);
        Assert.Single(Assert.Single(store.State.Apps, app => app.ProductName == "Unrelated").Evidence);

        static InstalledApp Registered(string name, string root) =>
            App(DiscoverySource.Registry, name, "3.0", root) with { Id = name, InstallDirectory = root };
    }

    [Fact]
    public async Task KeepsThirdPartyBinariesSeparateFromTheRegisteredAppAtTheirInstallRoot()
    {
        var root = Path.Combine(Path.GetTempPath(), "Editor");
        var parent = App(DiscoverySource.Registry, "Editor", "3.0", root) with
            { InstallDirectory = root, Vendor = "Acme Inc." };
        var helper = App(DiscoverySource.FileSystem, "Editor Helper", "2.0", Path.Combine(root, "helper.exe")) with
            { InstallDirectory = root, Vendor = "Acme" };
        var bundled = App(DiscoverySource.FileSystem, "Git", "1.0", Path.Combine(root, "git.exe")) with
            { InstallDirectory = root, Vendor = "The Git Development Community" };
        var scanner = new Scanner { Snapshot = new([helper, bundled], []) };
        var store = new StateStore();

        Assert.True(await Coordinator(new Collector { Snapshot = [parent] }, scanner, store, new Clock())
            .TryTriggerDiscoveryAsync());

        Assert.Equal(2, store.State.Apps.Count);
        var editor = Assert.Single(store.State.Apps, app => app.ProductName == "Editor");
        Assert.Contains(editor.Evidence, evidence => evidence.Version == "2.0");
        Assert.DoesNotContain(editor.Evidence, evidence => evidence.Version == "1.0");
        var git = Assert.Single(store.State.Apps, app => app.ProductName == "Git");
        Assert.Equal(bundled.Vendor, git.Vendor);
        Assert.Equal("1.0", Assert.Single(git.Evidence).Version);
    }

    [Theory]
    [InlineData("Acme", 1)]
    [InlineData(null, 1)]
    [InlineData("Other", 2)]
    public async Task StandaloneBinariesShareAnAppOnlyWhenPublishersDoNotConflict(string? publisher, int count)
    {
        var root = Path.Combine(Path.GetTempPath(), "Suite");
        var scanner = new Scanner { Snapshot = new([
            App(DiscoverySource.FileSystem, "Suite", "2.0", Path.Combine(root, "suite.exe")) with
                { Vendor = "Acme", InstallDirectory = root },
            App(DiscoverySource.FileSystem, "Helper", "1.0", Path.Combine(root, "helper.exe")) with
                { Vendor = publisher, InstallDirectory = root }], []) };
        var store = new StateStore();

        Assert.True(await Coordinator(new Collector(), scanner, store, new Clock()).TryTriggerDiscoveryAsync());

        Assert.Equal(count, store.State.Apps.Count);
        Assert.Equal(2, store.State.Apps.Sum(app => app.Evidence.Count));
        if (count == 1)
            Assert.Equal("Suite", Assert.Single(store.State.Apps).ProductName);
    }

    [Fact]
    public async Task RestartDiffsPersistedManifestForAdditionsChangesAndRemovals()
    {
        var directory = Directory.CreateTempSubdirectory("threatinventory-");
        try
        {
            var path = Path.Combine(directory.FullName, "state.json");
            var permissions = new FilePermissionEnforcer();
            var store = new JsonStateStore(path, permissions);
            var clock = new Clock();
            var registry = new Collector { Snapshot = [App(DiscoverySource.Registry, "Registry Editor", "1.0")] };
            var msix = new Collector(DiscoverySource.Msix)
            {
                Snapshot = [App(DiscoverySource.Msix, "Uninstalled App", "1.0")]
            };
            var winget = new Collector(DiscoverySource.Winget);
            var binary = App(DiscoverySource.FileSystem, "Portable Editor", "1.0", Executable) with { Id = Executable };
            var fingerprint = new BinaryFingerprint(4096, DateTime.UnixEpoch, new string('a', 32));
            var scanner = new Scanner { Snapshot = Files(fingerprint) };

            Assert.Null((await store.LoadAsync()).DiscoveryManifest);
            Assert.True(await Coordinator(store).TryTriggerDiscoveryAsync());
            var initial = await store.LoadAsync();
            Assert.Equal(3, initial.DiscoveryManifest!.Entries.Count);
            Assert.Equal(fingerprint, Assert.Single(initial.DiscoveryManifest.Entries,
                entry => entry.Source == DiscoverySource.FileSystem).Binary);
            var uninstalled = Assert.Single(initial.Apps, app => app.ProductName == "Uninstalled App");
            await store.UpdateAsync(state => WithFinding(state, uninstalled.Id));

            registry.Snapshot = [App(DiscoverySource.Registry, "Registry Editor", "2.0")];
            msix.Snapshot = [];
            winget.Snapshot = [App(DiscoverySource.Winget, "New App", "3.0")];
            var modified = fingerprint with { Md5 = new string('b', 32) };
            scanner.Snapshot = Files(modified);
            clock.Advance(TimeSpan.FromMinutes(5));
            var reopened = new JsonStateStore(path, permissions);
            Assert.True(await Coordinator(reopened).TryTriggerDiscoveryAsync());

            var updated = await reopened.LoadAsync();
            var entries = updated.DiscoveryManifest!.Entries;
            Assert.Equal(3, entries.Count);
            Assert.DoesNotContain(entries, entry => entry.Source == DiscoverySource.Msix);
            Assert.Equal("2.0", Assert.Single(entries, entry => entry.Source == DiscoverySource.Registry).App.InstalledVersion);
            Assert.Equal("3.0", Assert.Single(entries, entry => entry.Source == DiscoverySource.Winget).App.InstalledVersion);
            Assert.Equal(modified, Assert.Single(entries, entry => entry.Source == DiscoverySource.FileSystem).Binary);
            Assert.Equal("2.0", Assert.Single(updated.Apps, app => app.ProductName == "Registry Editor").InstalledVersion);
            Assert.Contains(updated.Apps, app => app.ProductName == "New App");
            Assert.DoesNotContain(updated.Apps, app => app.Id == uninstalled.Id);
            Assert.Equal(FindingStatus.Resolved, Assert.Single(updated.Findings).Status);
            Assert.Empty(updated.Snoozes);

            DiscoveryCoordinator Coordinator(IStateStore target) => new([registry, msix, winget], [scanner], target,
                Options.Create(new ThreatInventoryOptions()), clock, NullLogger<DiscoveryCoordinator>.Instance);
            FileSystemSnapshot Files(BinaryFingerprint metadata) => new([binary], [])
            {
                Fingerprints = new Dictionary<string, BinaryFingerprint> { [Executable] = metadata }
            };
        }
        finally { directory.Delete(recursive: true); }
    }

    [Fact]
    public async Task LaterScansKeepRemainingEvidenceThenReconcileTheLastRemoval()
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
        var clock = new Clock();
        var coordinator = Coordinator(registry, scanner, store, clock);
        Assert.True(await coordinator.TryTriggerDiscoveryAsync());
        var installed = Assert.Single(store.State.Apps);
        Assert.Equal("1.2", installed.InstalledVersion);
        Assert.Equal(3, installed.Evidence.Count);
        var scannedAt = store.State.LastDiscoveryScanUtc;
        Assert.NotNull(scannedAt);
        store.State = WithFinding(store.State, installed.Id);

        registry.Snapshot = [];
        clock.Advance(TimeSpan.FromMinutes(5));
        Assert.True(await coordinator.TryTriggerDiscoveryAsync());
        var remaining = Assert.Single(store.State.Apps);
        Assert.Equal(installed.Id, remaining.Id);
        Assert.Equal("2.2.1", remaining.InstalledVersion);
        Assert.Equal(Path.GetDirectoryName(Executable), remaining.InstallDirectory);
        Assert.Equal(2, remaining.Evidence.Count);
        Assert.All(remaining.Evidence, evidence => Assert.Equal(DiscoverySource.FileSystem, evidence.Source));
        Assert.Equal(FindingStatus.Snoozed, Assert.Single(store.State.Findings).Status);
        Assert.Equal(2, scanner.Calls);

        scanner.Snapshot = new([], []);
        clock.Advance(TimeSpan.FromMinutes(5));
        Assert.True(await coordinator.TryTriggerDiscoveryAsync());
        Assert.Empty(store.State.Apps);
        Assert.Equal(FindingStatus.Resolved, Assert.Single(store.State.Findings).Status);
        Assert.NotNull(Assert.Single(store.State.Findings).ResolvedAtUtc);
        Assert.Empty(store.State.Snoozes);
        Assert.True(store.State.LastDiscoveryScanUtc > scannedAt);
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
    public async Task UnreadableBinaryIsIndependentOfCaseDistinctSibling()
    {
        var otherPath = Path.Combine(Path.GetDirectoryName(Executable)!, "Editor.exe");
        var blocked = App(DiscoverySource.FileSystem, "Blocked Editor", "1.0", Executable);
        var readable = App(DiscoverySource.FileSystem, "Readable Editor", "1.0", otherPath);
        var scanner = new Scanner { Snapshot = new([blocked, readable], []) };
        var store = new StateStore();
        var clock = new Clock();
        var coordinator = Coordinator(new Collector(), scanner, store, clock);
        Assert.True(await coordinator.TryTriggerDiscoveryAsync());
        Assert.Equal(2, store.State.Apps.Count);

        scanner.Snapshot = new([App(DiscoverySource.FileSystem, "Readable Editor", "2.0", otherPath)], [Executable]);
        clock.Advance(TimeSpan.FromMinutes(5));
        Assert.True(await coordinator.TryTriggerDiscoveryAsync());
        Assert.Equal("1.0", Assert.Single(store.State.Apps, app => app.ProductName == "Blocked Editor").InstalledVersion);
        Assert.Equal("2.0", Assert.Single(store.State.Apps, app => app.ProductName == "Readable Editor").InstalledVersion);

        scanner.Snapshot = new([], [Executable]);
        clock.Advance(TimeSpan.FromMinutes(5));
        Assert.True(await coordinator.TryTriggerDiscoveryAsync());
        Assert.Equal("Blocked Editor", Assert.Single(store.State.Apps).ProductName);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task WindowsUnreadablePathWithDifferentCasingDoesNotConfirmRemoval(bool unreadableDirectory)
    {
        var directory = Path.GetDirectoryName(Executable)!;
        var unreadable = unreadableDirectory
            ? Path.Combine(Path.GetDirectoryName(directory)!, "EDITOR")
            : Path.Combine(directory, "EDITOR.EXE");
        var scanner = new Scanner
        {
            Snapshot = new([App(DiscoverySource.FileSystem, "Portable Editor", "1.0", Executable)], [])
        };
        var store = new StateStore();
        var clock = new Clock();
        var coordinator = Coordinator(new Collector(), scanner, store, clock);
        Assert.True(await coordinator.TryTriggerDiscoveryAsync());
        var installed = Assert.Single(store.State.Apps);

        scanner.Snapshot = new([], [unreadable]);
        clock.Advance(TimeSpan.FromMinutes(5));
        Assert.True(await coordinator.TryTriggerDiscoveryAsync());
        if (OperatingSystem.IsWindows())
            Assert.Equal(installed.Id, Assert.Single(store.State.Apps).Id);
        else
            Assert.Empty(store.State.Apps);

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
        var clock = new Clock();
        var coordinator = Coordinator(msix, new Scanner(), store, clock);
        Assert.True(await coordinator.TryTriggerDiscoveryAsync());
        var installed = Assert.Single(store.State.Apps);

        msix.Snapshot = null;
        clock.Advance(TimeSpan.FromMinutes(5));
        Assert.True(await coordinator.TryTriggerDiscoveryAsync());
        Assert.Equal(installed.Id, Assert.Single(store.State.Apps).Id);

        msix.Snapshot = [];
        clock.Advance(TimeSpan.FromMinutes(5));
        Assert.True(await coordinator.TryTriggerDiscoveryAsync());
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

    private sealed class Scanner : ISnapshotFileSystemScanner
    {
        public FileSystemSnapshot Snapshot { get; set; } = new([], []);
        public int Calls { get; private set; }
        public Task<FileSystemSnapshot> ScanSnapshotAsync(DiscoveryOptions options,
            CancellationToken cancellationToken)
        {
            Calls++;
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

}
