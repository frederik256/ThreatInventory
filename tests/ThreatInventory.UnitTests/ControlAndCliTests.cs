using System.Text.Json;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Spectre.Console;
using ThreatInventory.Cli;
using ThreatInventory.Core;
using ThreatInventory.Core.Abstractions;
using ThreatInventory.Core.Configuration;
using ThreatInventory.Core.Control;
using ThreatInventory.Core.Intelligence;
using ThreatInventory.Core.Models;
using ThreatInventory.Core.Secrets;
using Xunit;

namespace ThreatInventory.UnitTests;

public sealed class ControlAndCliTests
{
    private static readonly DateTimeOffset Now = new(2030, 1, 1, 12, 0, 0, TimeSpan.Zero);
    private static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web);
    private static readonly Finding Active = new("a", "one", FindingType.Vulnerability, FindingSeverity.High);
    private static readonly Finding Resolved = new("b", "two", FindingType.Outdated, FindingSeverity.Low)
    {
        Status = FindingStatus.Resolved
    };
    private static readonly Finding Expired = new("c", "one", FindingType.EndOfLife, FindingSeverity.Medium)
    {
        Status = FindingStatus.Snoozed
    };

    [Fact]
    public void LinuxControlSocketConfigurationCannotOverlapDataFiles()
    {
        if (!OperatingSystem.IsLinux())
            return;

        var options = new ThreatInventoryOptions { DataDirectory = "/var/lib/threatinv" };
        var validator = new ThreatInventoryOptionsValidator();
        Assert.True(validator.Validate(null, options).Succeeded);
        options.ControlPipe.UnixSocketPath = "relative.sock";
        Assert.False(validator.Validate(null, options).Succeeded);
        options.ControlPipe.UnixSocketPath = "/var/lib/threatinv/state.json";
        Assert.False(validator.Validate(null, options).Succeeded);
        options.ControlPipe.UnixSocketPath = "/var/lib/threatinv/admin.sock";
        options.SecretsPath = options.ControlPipe.UnixSocketPath + ".lock";
        Assert.False(validator.Validate(null, options).Succeeded);
    }

    [Fact]
    public async Task StatusCountsEffectiveFindingStates()
    {
        using var fixture = new Fixture();
        var response = await fixture.Send("status");
        var data = JsonSerializer.SerializeToElement(response.Data, Json);
        Assert.Equal("running", data.GetProperty("service").GetString());
        Assert.Equal(2, data.GetProperty("inventoryCount").GetInt32());
        Assert.Equal(2, data.GetProperty("activeFindings").GetInt32());
        Assert.Equal(0, data.GetProperty("snoozedFindings").GetInt32());
        Assert.Equal(1, data.GetProperty("resolvedFindings").GetInt32());
        Assert.Equal(Now.AddHours(2), data.GetProperty("nextIntelScanUtc").GetDateTimeOffset());
        Assert.Empty(data.GetProperty("activity").EnumerateArray());
        fixture.State.State = new();
        data = JsonSerializer.SerializeToElement((await fixture.Send("status")).Data, Json);
        Assert.Equal(0, data.GetProperty("inventoryCount").GetInt32());
        Assert.Equal(JsonValueKind.Null, data.GetProperty("nextIntelScanUtc").ValueKind);
        fixture.State.Fail = true;
        Assert.False((await fixture.Send("status")).Ok);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task DiscoveryActivityReportsFileCountsAndRetainsTheResult(bool fail)
    {
        using var fixture = new Fixture(new ReportingScanner(fail));
        var scan = fixture.Discovery.TryTriggerDiscoveryAsync();
        var status = JsonSerializer.SerializeToElement((await fixture.Send("status")).Data, Json);
        var activity = Assert.Single(status.GetProperty("activity").EnumerateArray());
        var id = activity.GetProperty("id").GetGuid();
        Assert.Equal("running", activity.GetProperty("state").GetString());
        Assert.Equal(Now, activity.GetProperty("startedAtUtc").GetDateTimeOffset());
        var phase = activity.GetProperty("phases")[1];
        Assert.Equal("running", phase.GetProperty("state").GetString());
        Assert.Equal("files", phase.GetProperty("unit").GetString());
        Assert.Equal(128, phase.GetProperty("processed").GetInt32());
        Assert.Equal(JsonValueKind.Null, phase.GetProperty("total").ValueKind);
        Assert.False((await fixture.Send("scan.progress")).Ok);

        fixture.Scanner!.Finish.SetResult();
        if (fail)
            await Assert.ThrowsAsync<IOException>(() => scan);
        else
            Assert.True(await scan);
        status = JsonSerializer.SerializeToElement((await fixture.Send("status")).Data, Json);
        Assert.Empty(status.GetProperty("activity").EnumerateArray());
        var result = await fixture.Handler.HandleAsync(new("scan.progress") { ScanIds = [id] });
        var recorded = Assert.Single(Assert.IsType<ScanProgressSnapshot[]>(result.Data));
        Assert.Equal(fail ? "failed" : "completed", recorded.State);
        Assert.Equal(128, recorded.Phases[1].Processed);
        Assert.Equal(fail ? "skipped" : "completed", recorded.Phases[2].State);
    }

    [Fact]
    public async Task InventoryAndFindingsApplyCombinedFilters()
    {
        using var fixture = new Fixture();
        var inventory = await fixture.Handler.HandleAsync(new("inventory") { Name = "[APP]", Vendor = "ven", Path = "/scan" });
        Assert.Equal("one", Assert.Single(Assert.IsAssignableFrom<IEnumerable<InstalledApp>>(inventory.Data)).Id);
        inventory = await fixture.Handler.HandleAsync(new("inventory") { Path = "/other" });
        Assert.Empty(Assert.IsAssignableFrom<IEnumerable<InstalledApp>>(inventory.Data));

        var findings = await fixture.Handler.HandleAsync(new("findings") { Severity = "high", Type = "cve", Status = "all" });
        Assert.Equal(Active, Assert.Single(Assert.IsAssignableFrom<IEnumerable<Finding>>(findings.Data)));
        findings = await fixture.Handler.HandleAsync(new("findings") { Status = "resolved", Type = "outdated" });
        Assert.Equal(Resolved, Assert.Single(Assert.IsAssignableFrom<IEnumerable<Finding>>(findings.Data)));
        findings = await fixture.Handler.HandleAsync(new("findings") { Status = "snoozed" });
        Assert.Empty(Assert.IsAssignableFrom<IEnumerable<Finding>>(findings.Data));
        findings = await fixture.Handler.HandleAsync(new("findings") { Type = "eol" });
        Assert.Equal(FindingStatus.Active, Assert.Single(Assert.IsAssignableFrom<IEnumerable<Finding>>(findings.Data)).Status);

        Assert.False((await fixture.Handler.HandleAsync(new("findings") { Status = "bad" })).Ok);
        Assert.False((await fixture.Handler.HandleAsync(new("findings") { Severity = "bad" })).Ok);
        Assert.False((await fixture.Handler.HandleAsync(new("findings") { Type = "bad" })).Ok);
        Assert.False((await fixture.Send("unknown")).Ok);
    }

    [Fact]
    public async Task ScanReportsAcceptanceOrAnErrorWithoutRunningUnavailableDiscovery()
    {
        using var fixture = new Fixture();
        var response = await fixture.Send("scan");
        var data = JsonSerializer.SerializeToElement(response.Data, Json);
        Assert.True(response.Ok);
        Assert.False(data.GetProperty("discoveryQueued").GetBoolean());
        Assert.True(data.GetProperty("intelQueued").GetBoolean());
        Assert.Equal("Discovery is not available on this platform.", data.GetProperty("discoveryRejectionReason").GetString());
        Assert.Equal(JsonValueKind.Null, data.GetProperty("intelRejectionReason").ValueKind);
        Assert.False((await fixture.Handler.HandleAsync(new("scan") { Target = "discovery" })).Ok);
        Assert.False((await fixture.Handler.HandleAsync(new("scan") { Target = "bad" })).Ok);
        fixture.Intelligence.Accept = false;
        Assert.False((await fixture.Handler.HandleAsync(new("scan") { Target = "intel" })).Ok);
    }

    [Fact]
    public async Task SnoozeTransitionsAreAtomicAndValidateIdReasonAndExpiry()
    {
        using var fixture = new Fixture();
        var request = new ControlRequest("snooze") { FindingId = "a", Reason = "maintenance", UntilUtc = Now.AddDays(7) };
        Assert.True((await fixture.Handler.HandleAsync(request)).Ok);
        Assert.Contains(new FindingSnooze("a", Now.AddDays(7), "maintenance"), fixture.State.State.Snoozes);
        var list = await fixture.Handler.HandleAsync(new("findings") { Status = "snoozed" });
        Assert.Equal("a", Assert.Single(Assert.IsAssignableFrom<IEnumerable<Finding>>(list.Data)).Id);

        var unsnooze = new ControlRequest("unsnooze") { FindingId = "a" };
        Assert.True((await fixture.Handler.HandleAsync(unsnooze)).Ok);
        Assert.True((await fixture.Handler.HandleAsync(unsnooze)).Ok);
        Assert.DoesNotContain(fixture.State.State.Snoozes, s => s.FindingId == "a");
        Assert.Equal(FindingStatus.Active, fixture.State.State.Findings.Single(f => f.Id == "a").Status);
        Assert.False((await fixture.Handler.HandleAsync(unsnooze with { FindingId = "unknown" })).Ok);
        Assert.False((await fixture.Handler.HandleAsync(request with { FindingId = "b" })).Ok);
        Assert.False((await fixture.Handler.HandleAsync(request with { FindingId = "" })).Ok);
        Assert.False((await fixture.Handler.HandleAsync(request with { Reason = "" })).Ok);
        Assert.False((await fixture.Handler.HandleAsync(request with { UntilUtc = Now })).Ok);
    }

    [Fact]
    public async Task SecretRotationPreservesOtherValuesAndConfigNeverEchoesSecrets()
    {
        using var fixture = new Fixture();
        var config = JsonSerializer.SerializeToElement((await fixture.Send("config")).Data, Json);
        Assert.False(config.GetProperty("hasSmtpPassword").GetBoolean());
        Assert.True(config.GetProperty("validation").GetProperty("valid").GetBoolean());
        Assert.False((await fixture.Send("secret.set")).Ok);

        var first = new ControlRequest("secret.set") { SmtpPassword = "smtp-test-value" };
        const string bearerToken = "mcp-test-value-with-enough-characters";
        var second = new ControlRequest("secret.set") { McpBearerToken = bearerToken };
        var results = await Task.WhenAll(fixture.Handler.HandleAsync(first), fixture.Handler.HandleAsync(second));
        Assert.All(results, result =>
        {
            Assert.True(result.Ok);
            Assert.DoesNotContain("-test-value", JsonSerializer.Serialize(result, Json));
        });
        Assert.Equal("smtp-test-value", fixture.Secrets.Secrets.SmtpPassword);
        Assert.Equal(bearerToken, fixture.Secrets.Secrets.McpBearerToken);
        Assert.Equal(Now, fixture.Secrets.Secrets.UpdatedAtUtc);

        fixture.Options.Value.Schedule.IntelInterval = TimeSpan.Zero;
        config = JsonSerializer.SerializeToElement((await fixture.Send("config")).Data, Json);
        Assert.True(config.GetProperty("hasSmtpPassword").GetBoolean());
        Assert.True(config.GetProperty("hasMcpBearerToken").GetBoolean());
        Assert.False(config.GetProperty("validation").GetProperty("valid").GetBoolean());
        Assert.DoesNotContain("-test-value", config.GetRawText());
        fixture.Secrets.ReadOnly = true;
        Assert.Contains("read-only", (await fixture.Handler.HandleAsync(first)).Error);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task ConfigReportsNvdKeyPresenceWithoutEchoingItsValue(bool clear)
    {
        using var fixture = new Fixture();
        const string key = "11111111-2222-3333-4444-555555555555";
        var initial = JsonSerializer.SerializeToElement((await fixture.Send("config")).Data, Json);
        Assert.False(initial.GetProperty("hasNvdApiKey").GetBoolean());

        Assert.True((await fixture.Handler.HandleAsync(new("secret.set") { NvdApiKey = key })).Ok);
        if (clear)
            Assert.True((await fixture.Handler.HandleAsync(new("secret.set") { ClearNvdApiKey = true })).Ok);

        var config = JsonSerializer.SerializeToElement((await fixture.Send("config")).Data, Json);
        Assert.Equal(!clear, config.GetProperty("hasNvdApiKey").GetBoolean());
        Assert.DoesNotContain(key, config.GetRawText());
    }

    [Theory]
    [InlineData("")]
    [InlineData("too-short")]
    [InlineData("invalid-mcp-token-with-a-space here")]
    public async Task SecretRotationRejectsInvalidMcpTokenWithoutPersistingEitherSecret(string invalidToken)
    {
        using var fixture = new Fixture();
        var previous = new ControlRequest("secret.set")
        {
            SmtpPassword = "previous-password",
            McpBearerToken = "previous-mcp-token-with-enough-characters"
        };
        Assert.True((await fixture.Handler.HandleAsync(previous)).Ok);
        var stored = fixture.Secrets.Secrets;

        var result = await fixture.Handler.HandleAsync(previous with
        {
            SmtpPassword = "replacement-password",
            McpBearerToken = invalidToken
        });

        Assert.False(result.Ok);
        Assert.Contains("MCP bearer token", result.Error);
        Assert.Same(stored, fixture.Secrets.Secrets);
    }

    [Theory]
    [InlineData("inventory", "[]", "No matching applications.")]
    [InlineData("findings", "[]", "No matching findings.")]
    [InlineData("inventory", """[{"productName":"[bold]App\u001b","installedVersion":"1.0"}]""", "[bold]App")]
    [InlineData("findings", """[{"id":"finding-example","severity":"critical"}]""", "finding-example")]
    [InlineData("config", """{"validation":{"valid":false,"errors":["Invalid setting"]}}""", "Invalid setting")]
    [InlineData("status", """{"service":"running","activity":[]}""", "No scans running.")]
    [InlineData("status", """{"activity":[{"target":"intel","state":"running","elapsedSeconds":65,"phases":[{"name":"Refresh intelligence feeds","unit":"feeds","processed":2,"total":4,"state":"running"}]}]}""", "50%")]
    [InlineData("status", """{"activity":[{"target":"discovery","state":"running","elapsedSeconds":65,"phases":[{"name":"Scan filesystem","unit":"files","processed":75,"state":"running"}]}]}""", "75 files")]
    public void HumanOutputDisplaysTablesOrAnEmptyMessageWithoutInterpretingMarkup(string command, string json, string visible)
    {
        using var output = new StringWriter();
        var console = AnsiConsole.Create(new AnsiConsoleSettings { Ansi = AnsiSupport.No, Out = new AnsiConsoleOutput(output) });
        using var document = JsonDocument.Parse(json);
        ControlOutput.Write(console, command, document.RootElement);
        Assert.Contains(visible, output.ToString());
        Assert.DoesNotContain('\u001b', output.ToString());
    }

    [Fact]
    public void IdleStatusShowsScanColumnsWithoutInventingProgress()
    {
        using var output = new StringWriter();
        var console = AnsiConsole.Create(new AnsiConsoleSettings { Ansi = AnsiSupport.No, Out = new AnsiConsoleOutput(output) });
        using var document = JsonDocument.Parse("""{"service":"running","activity":[]}""");

        ControlOutput.Write(console, "status", document.RootElement);

        var text = output.ToString();
        Assert.Contains("Current phase", text);
        Assert.Contains("Elapsed", text);
        Assert.Contains("Items processed", text);
        Assert.Contains("Phase progress", text);
        Assert.Contains("Idle", text);
        Assert.DoesNotContain('%', text);
    }

    [Theory]
    [InlineData(false, "==========----------", "----===-------------")]
    [InlineData(true, "━━━━━━━━━━──────────", "────━━━─────────────")]
    public void ScanPanelRendersDeterminateAndIndeterminateBarsForConsoleEncoding(bool unicode, string determinate,
        string indeterminate)
    {
        using var output = new StringWriter();
        var console = AnsiConsole.Create(new AnsiConsoleSettings { Ansi = AnsiSupport.No, Out = new AnsiConsoleOutput(output) });
        console.Profile.Width = 120;
        ScanProgressSnapshot[] runs =
        [
            new(Guid.NewGuid(), "intel", "running", Now, 2, [new("Refresh feeds", "feeds", 2, 4, "running")]),
            new(Guid.NewGuid(), "discovery", "running", Now, 2, [new("Scan filesystem", "files", 75, null, "running")])
        ];

        console.Write(LiveScanOutput.ScanPanel(runs, [], frame: 4, unicode: unicode));
        var text = output.ToString();
        Assert.Contains($"{determinate} 50%", text);
        Assert.Contains($"{indeterminate} Unknown total", text);
        Assert.Contains("75 files", text);
    }

    private sealed class Fixture : IDisposable
    {
        public StateStore State { get; } = new();
        public SecretsStore Secrets { get; } = new();
        public IntelTrigger Intelligence { get; } = new();
        public IOptions<ThreatInventoryOptions> Options { get; } = Microsoft.Extensions.Options.Options.Create(new ThreatInventoryOptions());
        public ControlCommandHandler Handler { get; }
        public DiscoveryCoordinator Discovery { get; }
        public ReportingScanner? Scanner { get; }
        private readonly InventoryWorker _worker;

        public Fixture(ReportingScanner? scanner = null)
        {
            var clock = new FixedClock();
            var progress = new ScanProgressTracker(clock);
            Scanner = scanner;
            Discovery = new DiscoveryCoordinator([], scanner is null ? [] : [scanner], State, Options, clock,
                NullLogger<DiscoveryCoordinator>.Instance, progress);
            _worker = new InventoryWorker(NullLogger<InventoryWorker>.Instance, Discovery);
            Handler = new ControlCommandHandler(State, Secrets, Options, clock, Intelligence, _worker, Discovery, progress);
        }

        public Task<ControlResult> Send(string command) => Handler.HandleAsync(new(command));
        public void Dispose() => _worker.Dispose();
    }

    private sealed class ReportingScanner(bool fail) : IReportingFileSystemScanner
    {
        public TaskCompletionSource Finish { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);

        public Task<IReadOnlyList<InstalledApp>> ScanAsync(DiscoveryOptions options, CancellationToken token) =>
            throw new NotSupportedException();

        public Task<FileSystemSnapshot> ScanSnapshotAsync(DiscoveryOptions options,
            CancellationToken token) => throw new NotSupportedException();

        public async Task<FileSystemSnapshot> ScanSnapshotAsync(DiscoveryOptions options,
            Action? fileProcessed, CancellationToken token)
        {
            Parallel.For(0, 128, _ => fileProcessed?.Invoke());
            await Finish.Task.WaitAsync(token);
            return fail ? throw new IOException("Test scanner failed.") : new([], []);
        }
    }

    private sealed class StateStore : IStateStore
    {
        public bool Fail { get; set; }
        public ThreatInventoryState State { get; set; } = new()
        {
            LastIntelScanUtc = Now,
            Apps = [new("one", "[App]", "1")
            {
                Vendor = "Vendor",
                Evidence = [new(DiscoverySource.FileSystem, "1") { Location = "/scan/app" }]
            }, new("two", "Another", "2")],
            Findings = [Active, Resolved, Expired],
            Snoozes = [new("c", Now.AddDays(-1), "expired")]
        };

        public Task<ThreatInventoryState> LoadAsync(CancellationToken cancellationToken) =>
            Fail ? throw new IOException() : Task.FromResult(State);
        public Task SaveAsync(ThreatInventoryState state, CancellationToken cancellationToken)
        {
            State = state;
            return Task.CompletedTask;
        }
        public Task UpdateAsync(Func<ThreatInventoryState, ThreatInventoryState> update, CancellationToken token) =>
            SaveAsync(update(State), token);
    }

    private sealed class SecretsStore : ISecretsStore
    {
        public bool ReadOnly { get; set; }
        public ThreatInventorySecrets Secrets { get; private set; } = new();
        public Task<ThreatInventorySecrets> LoadAsync(CancellationToken cancellationToken) => Task.FromResult(Secrets);
        public async Task SaveAsync(ThreatInventorySecrets secrets, CancellationToken cancellationToken)
        {
            if (ReadOnly)
                throw new InvalidOperationException();
            await Task.Yield();
            Secrets = secrets;
        }
    }

    private sealed class IntelTrigger : IIntelligenceScanTrigger
    {
        public bool Accept { get; set; } = true;
        public bool TryTrigger() => Accept;
    }

    private sealed class FixedClock : TimeProvider
    {
        public override DateTimeOffset GetUtcNow() => Now;
    }
}
