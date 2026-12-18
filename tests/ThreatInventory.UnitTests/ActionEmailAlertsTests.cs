using Microsoft.Extensions.Options;
using ThreatInventory.Core.Abstractions;
using ThreatInventory.Core.Alerts;
using ThreatInventory.Core.Configuration;
using ThreatInventory.Core.Models;
using ThreatInventory.Core.Secrets;
using ThreatInventory.Core.State;
using Xunit;

namespace ThreatInventory.UnitTests;

public sealed class ActionEmailAlertsTests : IDisposable
{
    private static readonly InstalledApp App = new("app", "Example Editor", "1.0");
    private readonly DirectoryInfo _directory = Directory.CreateTempSubdirectory("threatinventory-alerts-");
    private readonly TestClock _clock = new();
    private readonly RecordingNotifier _notifier = new();

    private JsonStateStore GetStore() => new(Path.Combine(_directory.FullName, "state.json"),
        new FilePermissionEnforcer());

    [Fact]
    public async Task SendsOnlyNewPressingFindingsAndPersistsDeduplicationAcrossRestart()
    {
        var store = GetStore();
        var high = new Finding("high", App.Id, FindingType.Vulnerability, FindingSeverity.High);
        var eol = new Finding("eol", App.Id, FindingType.EndOfLife, FindingSeverity.Low);
        var stale = new Finding("stale", App.Id, FindingType.Outdated, FindingSeverity.Low);
        await store.SaveAsync(new()
        {
            Apps = [App],
            Findings = [
                high, high,
                high with { Id = "low", Severity = FindingSeverity.Low },
                high with { Id = "kev", Severity = FindingSeverity.Low, IsKnownExploited = true },
                high with { Id = "resolved", Status = FindingStatus.Resolved },
                high with { Id = "snoozed-status", Status = FindingStatus.Snoozed },
                high with { Id = "live-snooze" },
                high with { Id = "missing-app", AppId = "uninstalled" },
                eol, eol with { Id = "approaching", IsApproachingEndOfLife = true },
                stale, stale with { Id = "manual", RequiresManualUpdate = true }
            ],
            Snoozes = [new("live-snooze", _clock.GetUtcNow().AddDays(1), "Planned")]
        });

        await CreateProcessor(store).ProcessAsync();
        await CreateProcessor(GetStore()).ProcessAsync();

        var sent = Assert.Single(_notifier.Messages);
        Assert.Equal(4, sent.Count);
        Assert.True(sent[0].IsKnownExploited);
        Assert.Equal(new[] { "eol", "high", "kev", "manual" },
            (await store.LoadAsync()).EmailAlerts.Select(item => item.FindingId).Order());
    }

    [Fact]
    public async Task SendsTheAffectedBinaryVersionInsteadOfTheAppVersion()
    {
        var store = GetStore();
        var finding = new Finding("finding", App.Id, FindingType.Vulnerability, FindingSeverity.High)
            { AffectedVersion = "0.9" };
        await store.SaveAsync(new() { Apps = [App], Findings = [finding] });

        await CreateProcessor(store).ProcessAsync();

        Assert.Equal("0.9", Assert.Single(Assert.Single(_notifier.Messages)).InstalledVersion);
    }

    [Fact]
    public async Task AlertsOnThresholdCrossingEscalationAndKevOnlyOnceEach()
    {
        var store = GetStore();
        var processor = CreateProcessor(store, minimum: FindingSeverity.High);
        var finding = new Finding("finding", App.Id, FindingType.Vulnerability, FindingSeverity.Medium);
        await store.SaveAsync(new() { Apps = [App], Findings = [finding] });
        await processor.ProcessAsync();
        Assert.Empty(_notifier.Messages);

        async Task Evaluate(FindingSeverity severity, bool knownExploited = false)
        {
            _clock.Advance(TimeSpan.FromHours(2));
            await store.UpdateAsync(state => state with
            {
                Findings = [finding with { Severity = severity, IsKnownExploited = knownExploited }]
            });
            await processor.ProcessAsync();
        }

        await Evaluate(FindingSeverity.High);
        await Evaluate(FindingSeverity.Critical);
        await Evaluate(FindingSeverity.High);
        await Evaluate(FindingSeverity.Critical);
        await Evaluate(FindingSeverity.Critical, knownExploited: true);
        await Evaluate(FindingSeverity.Critical);
        await Evaluate(FindingSeverity.Critical, knownExploited: true);

        Assert.Equal(new[] { FindingSeverity.High, FindingSeverity.Critical, FindingSeverity.Critical },
            _notifier.Messages.Select(message => Assert.Single(message).Severity));
        Assert.True(Assert.Single(_notifier.Messages.Last()).IsKnownExploited);
    }

    [Fact]
    public async Task CombinesConflictingVulnerabilityEntriesBeforeSendingAndDeduplicating()
    {
        var store = GetStore();
        var processor = CreateProcessor(store);
        var finding = new Finding("finding", App.Id, FindingType.Vulnerability, FindingSeverity.Critical);
        await store.SaveAsync(new()
        {
            Apps = [App],
            Findings = [finding, finding with { Severity = FindingSeverity.Low, IsKnownExploited = true }]
        });

        await processor.ProcessAsync();
        _clock.Advance(TimeSpan.FromHours(2));
        await processor.ProcessAsync();

        var alert = Assert.Single(Assert.Single(_notifier.Messages));
        Assert.True(alert.IsKnownExploited);
        Assert.Equal(FindingSeverity.Critical, alert.Severity);
    }

    [Fact]
    public async Task FailuresAreNotRecordedAndAreRetriedAfterCooldown()
    {
        var store = GetStore();
        var processor = CreateProcessor(store);
        await store.SaveAsync(new()
        {
            Apps = [App],
            Findings = [new("finding", App.Id, FindingType.Vulnerability, FindingSeverity.High)]
        });
        _notifier.OnNotify = () => throw new IOException("not delivered");

        await Assert.ThrowsAsync<IOException>(() => processor.ProcessAsync());
        Assert.Empty((await store.LoadAsync()).EmailAlerts);
        _notifier.OnNotify = () => store.UpdateAsync(state => state with { LastDiscoveryScanUtc = _clock.GetUtcNow() });
        await processor.ProcessAsync();
        Assert.Empty(_notifier.Messages);

        _clock.Advance(TimeSpan.FromMinutes(5));
        await processor.ProcessAsync();

        Assert.Single(_notifier.Messages);
        var state = await store.LoadAsync();
        Assert.Equal("finding", Assert.Single(state.EmailAlerts).FindingId);
        Assert.Equal(_clock.GetUtcNow(), state.LastDiscoveryScanUtc);
    }

    [Fact]
    public async Task ConcurrentEvaluationIsBoundedAndDefersOverflow()
    {
        var store = GetStore();
        var processor = CreateProcessor(store);
        await store.SaveAsync(new()
        {
            Apps = [App],
            Findings = Enumerable.Range(0, 26)
                .Select(id => new Finding(id.ToString(), App.Id, FindingType.EndOfLife, FindingSeverity.High))
                .ToArray()
        });
        await Task.WhenAll(processor.ProcessAsync(), processor.ProcessAsync());
        Assert.Equal(25, Assert.Single(_notifier.Messages).Count);

        _clock.Advance(TimeSpan.FromMinutes(5));
        await processor.ProcessAsync();

        Assert.Equal(2, _notifier.Messages.Count);
        Assert.Single(_notifier.Messages[1]);
    }

    [Fact]
    public async Task DisabledSmtpDoesNotSend()
    {
        var store = GetStore();
        await store.SaveAsync(new()
        {
            Apps = [App],
            Findings = [new("finding", App.Id, FindingType.EndOfLife, FindingSeverity.High)]
        });

        await CreateProcessor(store, host: null).ProcessAsync();

        Assert.Empty(_notifier.Messages);
        Assert.Empty((await store.LoadAsync()).EmailAlerts);
    }

    private ActionEmailAlerts CreateProcessor(JsonStateStore store, string? host = "relay.example",
        FindingSeverity minimum = FindingSeverity.High) =>
        new(store, _notifier, Options.Create(new ThreatInventoryOptions
        {
            Smtp = new() { Host = host, MinimumVulnerabilitySeverity = minimum }
        }), _clock);

    public void Dispose() => _directory.Delete(recursive: true);

    private sealed class TestClock : TimeProvider
    {
        private long _ticks;
        public override long TimestampFrequency => TimeSpan.TicksPerSecond;
        public override long GetTimestamp() => _ticks;
        public override DateTimeOffset GetUtcNow() => DateTimeOffset.UnixEpoch.AddTicks(_ticks);
        public void Advance(TimeSpan interval) => _ticks += interval.Ticks;
    }

    private sealed class RecordingNotifier : IEmailNotifier
    {
        public List<IReadOnlyList<EmailAlert>> Messages { get; } = [];
        public Func<Task> OnNotify { get; set; } = () => Task.CompletedTask;

        public async Task NotifyAsync(IReadOnlyList<EmailAlert> updates, CancellationToken cancellationToken = default)
        {
            await OnNotify();
            Messages.Add(updates);
        }
    }
}
