using ThreatInventory.Core;
using ThreatInventory.Core.Abstractions;
using ThreatInventory.Core.Intelligence;
using ThreatInventory.Core.Models;
using ThreatInventory.Worker;
using Xunit;

namespace ThreatInventory.UnitTests;

public sealed class McpUpdateToolsTests
{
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
    }
}
