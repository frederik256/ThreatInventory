using System.Runtime.InteropServices;
using System.Security.Cryptography;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using ThreatInventory.Core.Abstractions;
using ThreatInventory.Core.Alerts;
using ThreatInventory.Core.Configuration;
using ThreatInventory.Core.Intelligence;
using ThreatInventory.Core.Models;
using Xunit;

namespace ThreatInventory.UnitTests;

public sealed class IntelligenceTests
{
    [Fact]
    public void DefaultChromeFeedUsesTheHostPlatform()
    {
        var segments = new Uri(new IntelligenceOptions().ChromeUrl).Segments;

        if (OperatingSystem.IsLinux())
            Assert.Equal("linux/", segments[4]);
        else if (OperatingSystem.IsWindows())
            Assert.Equal(RuntimeInformation.OSArchitecture switch
            {
                Architecture.Arm64 => "win_arm64/",
                Architecture.X64 => "win64/",
                _ => "win/"
            }, segments[4]);
    }

    [Fact]
    public async Task RejectsFeedWithOversizedContentLength()
    {
        var settings = Options.Create(new ThreatInventoryOptions { Intelligence = new() { MaxResponseBytes = 4 } });
        using var http = new FeedHttpClient(new HttpClient(new OversizedResponseHandler()), settings, TimeProvider.System);
        var feed = new MozillaReleaseFeed(http, settings);

        await Assert.ThrowsAsync<InvalidDataException>(() => feed.QueryAsync([new("a", "Firefox", "130.0")], null));
    }

    [Theory]
    [InlineData(" Mozilla Firefox ", "firefox")]
    [InlineData("Google Chrome", "chrome")]
    [InlineData("Node.js", "nodejs")]
    [InlineData("Microsoft .NET", "dotnet")]
    public void CanonicalizesProductAliases(string name, string expected) =>
        Assert.Equal(expected, ProductIdentity.CanonicalName(name));

    [Theory]
    [InlineData(0, "mozilla", "131.0")]
    [InlineData(-1, "mozilla", "131.0")]
    [InlineData(1, "endoflife.date", "132.0")]
    public async Task DeduplicatesVersionsAndUsesVendorUnlessOpenDataIsNewer(int openOffset,
        string expectedFeed, string expectedVersion)
    {
        var store = new MemoryStore
        {
            State = new() { Apps = [new("a", "Mozilla Firefox (x64 en-US)", "130.0"), new("b", "Firefox", "v130.0")] }
        };
        var date = DateTimeOffset.UnixEpoch;
        ProductRelease Release(string source, string version, bool vendor, int offset) =>
            new("firefox", version, new(source, date.AddDays(5)) { PublishedAtUtc = date.AddDays(offset) }, vendor, null);

        var vendor = new VendorFeed(MozillaReleaseFeed.FeedName, (apps, _) =>
        {
            Assert.Single(apps);
            return Task.FromResult<IntelligenceFeedResult>(new([], null)
            {
                Releases = [Release(MozillaReleaseFeed.FeedName, "131.0", true, 0)]
            });
        });
        var open = new TestFeed(EndOfLifeFeed.FeedName, (apps, _) =>
        {
            Assert.Single(apps);
            return Task.FromResult<IntelligenceFeedResult>(new([], null)
            {
                Releases = [Release(EndOfLifeFeed.FeedName, "132.0", false, openOffset)]
            });
        });

        await Engine(store, vendor, open).RunAsync();

        Assert.Equal(new[] { "a", "b" }, store.State.Findings.Select(finding => finding.AppId));
        Assert.All(store.State.Findings, finding =>
        {
            Assert.Equal(expectedVersion, finding.RecommendedVersion);
            Assert.Equal(expectedFeed, finding.Freshness?.FeedName);
        });
    }

    [Fact]
    public async Task OutdatedAndVulnerableEvidenceVersionsReportAgainstTheClusteredApp()
    {
        var store = new MemoryStore { State = new() { Apps = [new("suite", "Example Suite", "3.0")
        {
            Evidence = [new(DiscoverySource.Registry, "v3.0"), new(DiscoverySource.FileSystem, "1.0"),
                new(DiscoverySource.FileSystem, "v1.0"), new(DiscoverySource.FileSystem, "2.0")]
        }] } };
        var feed = new VendorFeed("updates", (apps, _) =>
        {
            Assert.Equal(["3.0", "1.0", "2.0"], apps.Select(app => app.InstalledVersion));
            Assert.Equal(3, apps.Select(app => app.Id).Distinct().Count());
            var old = Assert.Single(apps, app => app.InstalledVersion == "1.0");
            return Task.FromResult(new IntelligenceFeedResult(
                [new("vulnerability", old.Id, FindingType.Vulnerability, FindingSeverity.High)], null)
            {
                Releases = [new("example-suite", "3.0", new("updates", DateTimeOffset.UnixEpoch), true, null)]
            });
        });

        await Engine(store, feed).RunAsync();

        Assert.Equal(3, store.State.Findings.Count);
        Assert.All(store.State.Findings, finding => Assert.Equal("suite", finding.AppId));
        var outdated = store.State.Findings.Where(finding => finding.Type == FindingType.Outdated).ToArray();
        Assert.Equal(["1.0", "2.0"], outdated.Select(finding => finding.AffectedVersion));
        Assert.All(outdated, finding => Assert.Equal("3.0", finding.RecommendedVersion));
        Assert.Single(store.State.Findings, finding => finding.Type == FindingType.Vulnerability);
        Assert.Equal(3, store.State.Findings.Select(finding => finding.Id).Distinct().Count());
        Assert.Equal(["1.0", "1.0", "2.0"], ActionableUpdateProjection.List(store.State)
            .Select(update => update.InstalledVersion));
        Assert.All(store.State.Findings, finding =>
            Assert.Equal(finding.AffectedVersion, ActionableUpdateProjection.GetDetails(store.State, finding.Id)!
                .InstalledVersion));
    }

    [Fact]
    public async Task ResolvesOutdatedBundledVersionWhenDiscoveryReplacesIt()
    {
        var app = new InstalledApp("suite", "Example Suite", "3.0")
        {
            Evidence = [new(DiscoverySource.FileSystem, "1.0")]
        };
        var store = new MemoryStore { State = new() { Apps = [app] } };
        var now = DateTimeOffset.UnixEpoch;
        var feed = new VendorFeed("updates", (_, _) => Task.FromResult(new IntelligenceFeedResult([], null)
        {
            Releases = [new("example-suite", "3.0", new("updates", now), true, null)]
        }));
        var engine = Engine(store, feed);
        await engine.RunAsync();
        var retired = Assert.Single(store.State.Findings);
        Assert.Equal("1.0", retired.AffectedVersion);
        store.State = StateReconciler.ReconcileFullDiscovery(store.State,
            [app with { Evidence = [new(DiscoverySource.FileSystem, "2.0")] }], now);
        Assert.Equal(FindingStatus.Active, Assert.Single(store.State.Findings).Status);

        await engine.RunAsync();

        Assert.Equal(FindingStatus.Resolved, Assert.Single(store.State.Findings, finding => finding.Id == retired.Id).Status);
        Assert.Equal("2.0", Assert.Single(store.State.Findings, finding => finding.Status == FindingStatus.Active).AffectedVersion);
    }

    [Fact]
    public async Task ResolvesOutdatedSecondaryFindingWhenItsVersionBecomesPrimary()
    {
        var app = new InstalledApp("suite", "Example Suite", "3.0")
        {
            Evidence = [new(DiscoverySource.FileSystem, "1.0")]
        };
        var store = new MemoryStore { State = new() { Apps = [app] } };
        var now = DateTimeOffset.UnixEpoch;
        var feed = new VendorFeed("updates", (_, _) => Task.FromResult(new IntelligenceFeedResult([], null)
        {
            Releases = [new("example-suite", "3.0", new("updates", now), true, null)]
        }));
        var engine = Engine(store, feed);
        await engine.RunAsync();
        var secondary = Assert.Single(store.State.Findings);
        Assert.Equal("1.0", secondary.AffectedVersion);
        store.State = StateReconciler.ReconcileFullDiscovery(store.State, [app with { InstalledVersion = "v1.0" }], now);

        await engine.RunAsync();

        Assert.Equal(FindingStatus.Resolved, Assert.Single(store.State.Findings, item => item.Id == secondary.Id).Status);
        Assert.Null(Assert.Single(store.State.Findings, item => item.Status == FindingStatus.Active).AffectedVersion);
    }

    [Theory]
    [InlineData(FindingType.Vulnerability, "ADV", "intel:Vulnerability:ADV:suite")]
    [InlineData(FindingType.EndOfLife, null, "intel:EndOfLife:suite")]
    public async Task RetainsEachAffectedVersionAndItsRecommendedFix(FindingType type, string? reference, string primaryId)
    {
        var store = new MemoryStore { State = new() { Apps = [new("suite", "Example Suite", "3.0")
        {
            Evidence = [new(DiscoverySource.FileSystem, "v1.0"), new(DiscoverySource.FileSystem, "2.0")]
        }] } };
        var feed = new TestFeed("updates", (apps, _) => Task.FromResult(new IntelligenceFeedResult(
            apps.Select(app => new Finding("source", app.Id, type, FindingSeverity.High)
            {
                VulnerabilityId = reference,
                RecommendedVersion = ProductIdentity.VersionKey(app.InstalledVersion) + ".1"
            }).ToArray(), null)));

        await Engine(store, feed).RunAsync();

        Assert.Equal(3, store.State.Findings.Count);
        var findings = store.State.Findings.ToDictionary(finding => finding.Id, StringComparer.Ordinal);
        Assert.Null(findings[primaryId].AffectedVersion);
        Assert.Equal("3.0.1", findings[primaryId].RecommendedVersion);
        var suffix = primaryId["intel:".Length..];
        Assert.Equal("v1.0", findings[$"intel:version:1.0:{suffix}"].AffectedVersion);
        Assert.Equal("1.0.1", findings[$"intel:version:1.0:{suffix}"].RecommendedVersion);
        Assert.Equal("2.0", findings[$"intel:version:2.0:{suffix}"].AffectedVersion);
        Assert.Equal("2.0.1", findings[$"intel:version:2.0:{suffix}"].RecommendedVersion);
    }

    [Fact]
    public async Task OutdatedUsesTheBaselineForEachInstalledReleaseTrack()
    {
        var store = new MemoryStore { State = new()
        {
            Apps = [new("lts", "Jenkins", "2.580.3"), new("lts-copy", "Jenkins", "2.580.3"),
                new("weekly", "Jenkins", "2.594")]
        } };
        var now = DateTimeOffset.UtcNow;
        var feed = new TestFeed(EndOfLifeFeed.FeedName, (_, _) => Task.FromResult<IntelligenceFeedResult>(new([], null)
        {
            Releases = [
                new("jenkins", "2.580.3", new(EndOfLifeFeed.FeedName, now), false, null) { AppId = "lts" },
                new("jenkins", "2.595", new(EndOfLifeFeed.FeedName, now), false, null) { AppId = "weekly" }]
        }));

        await Engine(store, feed).RunAsync();

        var finding = Assert.Single(store.State.Findings);
        Assert.Equal("weekly", finding.AppId);
        Assert.Equal("2.595", finding.RecommendedVersion);
    }

    [Fact]
    public async Task KevMatchesAnUpstreamCveWithoutCreatingACveFinding()
    {
        var store = new MemoryStore { State = new() { Apps = [new("a", "App", "1.0")] } };
        var osv = new TestFeed(OsvFeed.FeedName, (_, _) => Task.FromResult<IntelligenceFeedResult>(new(
            [new("source", "a", FindingType.Vulnerability, FindingSeverity.Medium)
            {
                VulnerabilityId = "DISTRO-1", CveAliases = ["CVE-2025-1234", "CVE-2025-2345"]
            }], null)));
        var kev = new TestFeed(KevFeed.FeedName, (_, _) => Task.FromResult<IntelligenceFeedResult>(new([], null)
        {
            KnownExploitedCves = new HashSet<string> { "CVE-2025-2345" }
        }));

        await Engine(store, osv, kev).RunAsync();

        var finding = Assert.Single(store.State.Findings);
        Assert.Equal("DISTRO-1", finding.VulnerabilityId);
        Assert.True(finding.IsKnownExploited);
    }

    [Fact]
    public async Task ResolvesPatchedAppsWhenAnotherProductHasIncompleteAdvisoryDetails()
    {
        var now = DateTimeOffset.UtcNow;
        Finding Prior(string app) => new($"intel:Vulnerability:ADV:{app}", app, FindingType.Vulnerability, FindingSeverity.High)
        {
            Freshness = new(OsvFeed.FeedName, now)
        };
        var store = new MemoryStore { State = new()
        {
            Apps = [new("a", "Busy", "1.0"), new("b", "Busy", "1.0"), new("patched", "Patched", "2.0")],
            Findings = [Prior("a"), Prior("b"), Prior("patched")]
        } };
        var osv = new TestFeed(OsvFeed.FeedName, (_, _) => Task.FromResult<IntelligenceFeedResult>(new([], null)
        {
            IsComplete = false, IncompleteAppIds = new HashSet<string> { "a" }
        }));

        await Engine(store, osv).RunAsync();

        Assert.Equal("patched", Assert.Single(store.State.Findings, item => item.Status == FindingStatus.Resolved).AppId);
        Assert.Equal(2, store.State.Findings.Count(item => item.Status == FindingStatus.Active));
    }

    [Fact]
    public async Task PreservesSnoozeAndFailedFeedFindingsUntilACompleteScanClearsThem()
    {
        const string id = "intel:Vulnerability:CVE-2025-1234:a";
        var now = DateTimeOffset.UtcNow;
        var initial = new Finding(id, "a", FindingType.Vulnerability, FindingSeverity.Low)
        {
            Freshness = new(OsvFeed.FeedName, now), VulnerabilityId = "CVE-2025-1234"
        };
        var store = new MemoryStore
        {
            State = new() { Apps = [new("a", "App", "1.0")], Findings = [initial], Snoozes = [new(id, now.AddDays(1), "waiting")] }
        };
        var failed = new TestFeed(OsvFeed.FeedName, (_, _) => throw new HttpRequestException());
        var kev = new TestFeed(KevFeed.FeedName, (_, _) => Task.FromResult<IntelligenceFeedResult>(new([], null)
        {
            KnownExploitedCves = new HashSet<string> { "CVE-2025-1234" }
        }));
        await Engine(store, failed, kev).RunAsync();

        var finding = Assert.Single(store.State.Findings);
        Assert.Equal(FindingStatus.Snoozed, finding.Status);
        Assert.True(finding.IsKnownExploited);
        Assert.Equal(FindingSeverity.High, finding.Severity);

        var successful = new TestFeed(OsvFeed.FeedName, (_, _) => Task.FromResult<IntelligenceFeedResult>(new([], null)));
        await Engine(store, successful, kev).RunAsync();

        Assert.Equal(FindingStatus.Resolved, Assert.Single(store.State.Findings).Status);
        Assert.Empty(store.State.Snoozes);
    }

    [Fact]
    public async Task SchedulerCoalescesRunningAndPendingWorkAndEnforcesTriggerCooldown()
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        var scanStarted = new SemaphoreSlim(0);
        var allowScan = new SemaphoreSlim(0);
        var store = new MemoryStore { State = new() { Apps = [new("a", "App", "1.0")] } };
        var feed = new TestFeed("blocking", async (_, token) =>
        {
            scanStarted.Release();
            await allowScan.WaitAsync(token);
            return new([], null);
        });
        var clock = new TestClock();
        using var scheduler = new IntelligenceScheduler(Engine(store, feed), Options.Create(new ThreatInventoryOptions()),
            clock, NullLogger<IntelligenceScheduler>.Instance);

        Assert.True(scheduler.TryTrigger());
        Assert.False(scheduler.TryTrigger());
        await scheduler.StartAsync(timeout.Token);
        await scanStarted.WaitAsync(timeout.Token);
        clock.Timestamp = TimeSpan.FromHours(1).Ticks;
        Assert.False(scheduler.TryTrigger());
        allowScan.Release();
        await store.Saved.WaitAsync(timeout.Token);
        Assert.True(SpinWait.SpinUntil(scheduler.TryTrigger, TimeSpan.FromSeconds(5)));
        await scanStarted.WaitAsync(timeout.Token);
        allowScan.Release();
        await store.Saved.WaitAsync(timeout.Token);
        Assert.False(scheduler.TryTrigger());
        await scheduler.StopAsync(timeout.Token);
        Assert.False(scheduler.TryTrigger());
    }

    [Fact]
    public async Task SchedulerProcessesEmailAfterSavingEvaluation()
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        var store = new MemoryStore { State = new() { Apps = [new("a", "App", "1.0")] } };
        var settings = Options.Create(new ThreatInventoryOptions { Smtp = new() { Host = "smtp.example" } });
        var clock = TimeProvider.System;
        var notifier = new TestNotifier();
        var alerts = new ActionEmailAlerts(store, notifier, settings, clock);
        var feed = new TestFeed("test", (_, _) => Task.FromResult<IntelligenceFeedResult>(new(
            [new("source", "a", FindingType.Vulnerability, FindingSeverity.High)], null)));
        using var scheduler = new IntelligenceScheduler(Engine(store, feed), settings, clock,
            NullLogger<IntelligenceScheduler>.Instance, alerts);

        await scheduler.StartAsync(timeout.Token);
        var email = Assert.Single(await notifier.Sent.Task.WaitAsync(timeout.Token));
        await scheduler.StopAsync(timeout.Token);

        Assert.Equal("App", email.ProductName);
        Assert.Equal(FindingType.Vulnerability, email.Type);
        Assert.NotNull(store.State.LastIntelScanUtc);
        Assert.Single(store.State.EmailAlerts);
    }

    [Fact]
    public async Task SchedulerKeepsSavedFindingsAndRunsAgainAfterAlertDecryptionFailure()
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        var store = new MemoryStore { State = new() { Apps = [new("a", "App", "1.0")] } };
        var settings = Options.Create(new ThreatInventoryOptions
        {
            Smtp = new() { Host = "smtp.example" },
            Schedule = new() { IntelInterval = TimeSpan.FromMilliseconds(20) }
        });
        var notifier = new FailingNotifier();
        var clock = TimeProvider.System;
        var alerts = new ActionEmailAlerts(store, notifier, settings, clock);
        var feed = new TestFeed("test", (_, _) => Task.FromResult<IntelligenceFeedResult>(new(
            [new("source", "a", FindingType.Vulnerability, FindingSeverity.High)], null)));
        using var scheduler = new IntelligenceScheduler(Engine(store, feed), settings, clock,
            NullLogger<IntelligenceScheduler>.Instance, alerts);

        await scheduler.StartAsync(timeout.Token);
        await notifier.Attempted.Task.WaitAsync(timeout.Token);
        await store.Saved.WaitAsync(timeout.Token);
        await store.Saved.WaitAsync(timeout.Token);
        await scheduler.StopAsync(timeout.Token);

        Assert.Single(store.State.Findings);
        Assert.Empty(store.State.EmailAlerts);
    }

    [Fact]
    public async Task SchedulerRunsPeriodicallyWithoutATrigger()
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        var settings = new ThreatInventoryOptions();
        Assert.Equal(TimeSpan.FromHours(2), settings.Schedule.IntelInterval);
        settings.Schedule.IntelInterval = TimeSpan.FromMilliseconds(20);
        var store = new MemoryStore { State = new() { Apps = [new("a", "Example", "1.0")] } };
        using var scheduler = new IntelligenceScheduler(Engine(store), Options.Create(settings), TimeProvider.System,
            NullLogger<IntelligenceScheduler>.Instance);

        await scheduler.StartAsync(timeout.Token);
        await store.Saved.WaitAsync(timeout.Token);
        await store.Saved.WaitAsync(timeout.Token);
        await scheduler.StopAsync(timeout.Token);
    }

    private static IntelligenceEngine Engine(MemoryStore store, params IIntelligenceFeed[] feeds) =>
        new(store, feeds, TimeProvider.System, NullLogger<IntelligenceEngine>.Instance);

    private sealed class TestClock : TimeProvider
    {
        public long Timestamp { get; set; }
        public override long TimestampFrequency => TimeSpan.TicksPerSecond;
        public override long GetTimestamp() => Timestamp;
    }

    private sealed class OversizedResponseHandler : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            var content = new ByteArrayContent([1, 2, 3, 4, 5]);
            content.Headers.ContentLength = 5;
            return Task.FromResult(new HttpResponseMessage(System.Net.HttpStatusCode.OK) { Content = content });
        }
    }

    private sealed class FailingNotifier : IEmailNotifier
    {
        public TaskCompletionSource Attempted { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);

        public Task NotifyAsync(IReadOnlyList<EmailAlert> updates, CancellationToken cancellationToken = default)
        {
            Attempted.TrySetResult();
            throw new CryptographicException();
        }
    }

    private sealed class TestNotifier : IEmailNotifier
    {
        public TaskCompletionSource<IReadOnlyList<EmailAlert>> Sent { get; } =
            new(TaskCreationOptions.RunContinuationsAsynchronously);

        public Task NotifyAsync(IReadOnlyList<EmailAlert> updates, CancellationToken cancellationToken = default)
        {
            Sent.TrySetResult(updates);
            return Task.CompletedTask;
        }
    }

    private class TestFeed(string name, Func<IReadOnlyList<InstalledApp>, CancellationToken, Task<IntelligenceFeedResult>> query)
        : IIntelligenceFeed
    {
        public string Name => name;
        public Task<IntelligenceFeedResult> QueryAsync(IReadOnlyList<InstalledApp> apps, FeedCacheEntry? cache,
            CancellationToken cancellationToken = default) => query(apps, cancellationToken);
    }

    private sealed class VendorFeed(string name, Func<IReadOnlyList<InstalledApp>, CancellationToken,
        Task<IntelligenceFeedResult>> query) : TestFeed(name, query), IVendorReleaseFeed;

    private sealed class MemoryStore : IStateStore
    {
        public ThreatInventoryState State { get; set; } = new();
        public SemaphoreSlim Saved { get; } = new(0);
        public Task<ThreatInventoryState> LoadAsync(CancellationToken cancellationToken = default) => Task.FromResult(State);
        public Task UpdateAsync(Func<ThreatInventoryState, ThreatInventoryState> update,
            CancellationToken cancellationToken = default) => SaveAsync(update(State), cancellationToken);
        public Task SaveAsync(ThreatInventoryState state, CancellationToken cancellationToken = default)
        {
            State = state;
            Saved.Release();
            return Task.CompletedTask;
        }
    }
}
