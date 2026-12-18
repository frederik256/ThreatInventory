using System.Globalization;
using System.Net;
using ThreatInventory.Core;
using ThreatInventory.Core.Abstractions;
using ThreatInventory.Core.Configuration;
using ThreatInventory.Core.Intelligence;
using ThreatInventory.Core.Models;
using ThreatInventory.Worker;
using Xunit;

namespace ThreatInventory.UnitTests;

public sealed class McpUpdateToolsTests
{
    [Theory]
    [InlineData("100.63.255.255", false)]
    [InlineData("100.64.0.0", true)]
    [InlineData("100.127.255.255", true)]
    [InlineData("100.128.0.0", false)]
    [InlineData("127.0.0.1", false)]
    [InlineData("::1", false)]
    [InlineData("::ffff:100.64.0.1", false)]
    [InlineData(null, false)]
    public void OverlayAcceptsOnlyAnOverlaySocketSource(string? address, bool allowed)
    {
        var source = address is null ? null : IPAddress.Parse(address);
        Assert.Equal(allowed, McpHosting.IsAllowedSource(new() { EnableNetBirdOverlay = true }, source));
        Assert.True(McpHosting.IsAllowedSource(new McpOptions(), source));
    }

    [Theory]
    [InlineData("Node.js")]
    [InlineData("Rocket.Chat")]
    public async Task ListUpdatesPreservesPublicDottedProduct(string product)
    {
        var tools = CreateTools(new("app", product, "1.0"));
        Assert.Equal(product, Assert.Single((await tools.ListUpdatesAsync()).Updates).ProductName);
    }

    [Fact]
    public async Task ListUpdatesRedactsLocalMachineFqdn()
    {
        var tools = CreateTools(new("app", $"Editor ({Environment.MachineName}.example.com)", "1.0"));
        Assert.Null(Assert.Single((await tools.ListUpdatesAsync()).Updates).ProductName);
    }

    [Theory]
    [InlineData("Editor({0})")]
    [InlineData("Editor({0}.example.com)")]
    [InlineData("Editor [corp.example.local]")]
    [InlineData("Editor(192.0.2.1)")]
    public async Task ListUpdatesRedactsPrivateProductLabelsInsideDelimiters(string product)
    {
        var tools = CreateTools(new("app", string.Format(CultureInfo.InvariantCulture, product, Environment.MachineName), "1.0"));
        Assert.Null(Assert.Single((await tools.ListUpdatesAsync()).Updates).ProductName);
    }

    [Fact]
    public async Task ListUpdatesPreservesSqlServerVersionBuildLabel()
    {
        const string version = "17.0.5075.4 CU11+GDR";
        var tools = CreateTools(new("app", "SQL Server", version), new("finding", "app",
            FindingType.EndOfLife, FindingSeverity.High) { RecommendedVersion = version });
        var update = Assert.Single((await tools.ListUpdatesAsync()).Updates);
        Assert.Equal(version, update.InstalledVersion);
        Assert.Equal(version, update.RecommendedVersion);
    }

    [Theory]
    [InlineData("1.2.3+{0}", false)]
    [InlineData("1.2.3-preview.{0}.example.com", false)]
    [InlineData("1.2.3-corp.example.local", false)]
    [InlineData("1.2.3+192.0.2.1", true)]
    [InlineData("1.2.3+C:\\private", false)]
    [InlineData("1.2.3-beta+build.4", true)]
    [InlineData("1.0.0.0", true)]
    [InlineData("10.0.19041.1", true)]
    public async Task ListUpdatesRedactsPrivateVersionMetadata(string label, bool isPublic)
    {
        var version = string.Format(CultureInfo.InvariantCulture, label, Environment.MachineName);
        var tools = CreateTools(new("app", "Editor", version), new("finding", "app",
            FindingType.Outdated, FindingSeverity.Low) { RecommendedVersion = version });
        var update = Assert.Single((await tools.ListUpdatesAsync()).Updates);
        Assert.Equal(isPublic ? version : null, update.InstalledVersion);
        Assert.Equal(isPublic ? version : null, update.RecommendedVersion);
    }

    [Fact]
    public async Task NvdFindingWithoutAFixedVersionIsNotPublishedThroughMcp()
    {
        var tools = CreateTools(new("app", "Google Chrome", "120.0"),
            new("finding", "app", FindingType.Vulnerability, FindingSeverity.High)
            {
                VulnerabilityId = "CVE-2026-1234", Freshness = new(NvdFeed.FeedName, DateTimeOffset.UtcNow),
                IsKnownExploited = true
            });
        Assert.Empty((await tools.ListUpdatesAsync()).Updates);
        Assert.Empty((await tools.ListUpdatesAsync(type: "KEV")).Updates);
    }

    [Fact]
    public async Task ListsAndDetailsTheAffectedBinaryVersionInsteadOfTheAppVersion()
    {
        var tools = CreateTools(new("app", "Example Suite", "3.0"), new("finding", "app",
            FindingType.Vulnerability, FindingSeverity.High) { AffectedVersion = "1.2.3" });

        var listed = Assert.Single((await tools.ListUpdatesAsync()).Updates);
        Assert.Equal("1.2.3", listed.InstalledVersion);
        var details = await tools.GetUpdateDetailsAsync(listed.FindingId, CancellationToken.None);
        Assert.Equal("1.2.3", details.Update.InstalledVersion);
    }

    [Theory]
    [InlineData("2026-12-19T10:00")]
    [InlineData("2026-12-19T10:00Z")]
    [InlineData("2026-12-19T16:00+06:00")]
    [InlineData("2026-12-19T10:00:00")]
    [InlineData("2026-12-19T10:00:00Z")]
    [InlineData("2026-12-19T16:00:00+06:00")]
    public async Task SnoozeNormalizesTimestampsToUtc(string timestamp)
    {
        var expected = new DateTimeOffset(2026, 12, 19, 10, 0, 0, TimeSpan.Zero);
        var tools = CreateTools(new("app", "Editor", "1.0"), clock: new FixedClock(expected.AddDays(-1)));
        var update = Assert.Single((await tools.ListUpdatesAsync()).Updates);
        var result = await tools.SnoozeFindingAsync(update.FindingId, timestamp, "maintenance", CancellationToken.None);
        Assert.Equal(expected, result.UntilUtc);
        Assert.Equal(TimeSpan.Zero, result.UntilUtc.Offset);
    }

    [Theory]
    [InlineData("openSUSE-SU:2026:0001-1", "https://osv.dev/vulnerability/openSUSE-SU%3A2026%3A0001-1")]
    [InlineData("openSUSE-SU%3A2026%3A0001-1", "https://osv.dev/vulnerability/openSUSE-SU%3A2026%3A0001-1")]
    [InlineData("openSUSE-SU%3A2026%2F0001-1", null)]
    public async Task ListUpdatesEncodesSafeOsvIdsAndRejectsEncodedSeparators(string id, string? expected)
    {
        var tools = CreateTools(new("app", "Editor", "1.0"), new("finding", "app",
            FindingType.Vulnerability, FindingSeverity.High)
        {
            AdvisoryUrl = new("https://osv.dev/vulnerability/" + id + "?secret=discard")
        });
        var update = Assert.Single((await tools.ListUpdatesAsync()).Updates);
        Assert.Equal(expected, update.AdvisoryUrl?.AbsoluteUri);
    }

    private static McpUpdateTools CreateTools(InstalledApp app, Finding? finding = null, TimeProvider? clock = null)
    {
        var trigger = new UnusedScanTrigger();
        return new(new TestState(new()
        {
            Apps = [app],
            Findings = [finding ?? new("finding", app.Id, FindingType.Outdated, FindingSeverity.Low)]
        }), clock ?? TimeProvider.System, trigger, trigger);
    }

    private sealed class TestState(ThreatInventoryState state) : IStateStore
    {
        public Task<ThreatInventoryState> LoadAsync(CancellationToken cancellationToken = default) =>
            Task.FromResult(state);

        public Task SaveAsync(ThreatInventoryState value, CancellationToken cancellationToken = default)
        {
            state = value;
            return Task.CompletedTask;
        }

        public Task UpdateAsync(Func<ThreatInventoryState, ThreatInventoryState> update,
            CancellationToken cancellationToken = default) => SaveAsync(update(state), cancellationToken);
    }

    private sealed class UnusedScanTrigger : IIntelligenceScanTrigger, IDiscoveryScanTrigger
    {
        public bool TryTrigger() => throw new NotSupportedException();
        public bool TryQueueDiscovery() => throw new NotSupportedException();
    }

    private sealed class FixedClock(DateTimeOffset now) : TimeProvider
    {
        public override DateTimeOffset GetUtcNow() => now;
    }
}
