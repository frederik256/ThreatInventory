using System.Text.Json;
using ThreatInventory.Core.Models;
using Xunit;

namespace ThreatInventory.UnitTests;

public sealed class StateModelTests
{
    private static readonly DateTimeOffset Now = DateTimeOffset.Parse("2026-01-01T00:00:00Z");
    private static readonly InstalledApp App = new("private-app-id", "Example Editor", "1.0")
    {
        InstallDirectory = "/home/private-user/example",
        Evidence = [new(DiscoverySource.Registry, "1.0") { Location = "HKLM/private-key" }]
    };
    private static readonly Finding Finding = new("private-finding-id", App.Id, FindingType.Vulnerability, FindingSeverity.High)
    {
        RecommendedVersion = "1.1",
        AdvisoryUrl = new Uri("https://vendor.example/advisory"),
        Freshness = new("Vendor advisory", Now)
    };

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void RemovalResolvesOpenFindingsAndDropsStaleSnoozes(bool fullScan)
    {
        var otherApp = new InstalledApp("other", "Another Editor", "2.0");
        var history = Finding with { Id = "history", Status = FindingStatus.Resolved, ResolvedAtUtc = Now.AddDays(-1) };
        var snoozed = Finding with { Id = "snoozed", Status = FindingStatus.Snoozed };
        var retained = Finding with { Id = "retained", AppId = otherApp.Id, Status = FindingStatus.Snoozed };
        var state = new ThreatInventoryState
        {
            Apps = [App, otherApp],
            Findings = [Finding, history, snoozed, retained],
            Snoozes = [new(snoozed.Id, Now.AddDays(1), "Later"), new(retained.Id, Now.AddDays(1), "Later"),
                new("orphan", Now.AddDays(1), "Later")]
        };

        var result = fullScan
            ? StateReconciler.ReconcileFullDiscovery(state, [otherApp], Now)
            : StateReconciler.ReconcileRemovals(state, [App.Id], Now);

        Assert.Equal(otherApp, Assert.Single(result.Apps));
        Assert.Equal(Finding with { Status = FindingStatus.Resolved, ResolvedAtUtc = Now }, result.Findings[0]);
        Assert.Equal(history, result.Findings[1]);
        Assert.Equal(snoozed with { Status = FindingStatus.Resolved, ResolvedAtUtc = Now }, result.Findings[2]);
        Assert.Equal(retained, result.Findings[3]);
        Assert.Equal(retained.Id, Assert.Single(result.Snoozes).FindingId);
        Assert.Equal(fullScan ? Now : (DateTimeOffset?)null, result.LastDiscoveryScanUtc);
        Assert.Equal(2, state.Apps.Count);
    }

    [Fact]
    public void ProjectionExposesOnlyActionablePublicFields()
    {
        var state = new ThreatInventoryState
        {
            Apps = [App],
            Findings = [Finding, Finding with { Id = "resolved", Status = FindingStatus.Resolved },
                Finding with { Id = "snoozed", Status = FindingStatus.Snoozed },
                Finding with { Id = "uninstalled", AppId = "missing" }]
        };

        var summary = Assert.Single(ActionableUpdateProjection.List(state));
        Assert.Equal("Example Editor", summary.ProductName);
        Assert.Equal("1.0", summary.InstalledVersion);
        Assert.Equal("1.1", summary.RecommendedVersion);
        Assert.Equal(Finding.AdvisoryUrl, summary.AdvisoryUrl);
        var detail = ActionableUpdateProjection.GetDetails(state, Finding.Id);
        Assert.NotNull(detail);
        Assert.Equal(Finding.Freshness, detail.Freshness);
        Assert.Equal(new[] { "AdvisoryUrl", "InstalledVersion", "ProductName", "RecommendedVersion", "Severity", "Type" },
            JsonSerializer.SerializeToElement(summary).EnumerateObject().Select(property => property.Name).Order());
        Assert.Equal(new[] { "AdvisoryUrl", "Freshness", "InstalledVersion", "ProductName", "RecommendedVersion", "Severity", "Type" },
            JsonSerializer.SerializeToElement(detail).EnumerateObject().Select(property => property.Name).Order());
        Assert.Null(ActionableUpdateProjection.GetDetails(state, "resolved"));
        Assert.Null(ActionableUpdateProjection.GetDetails(state, "snoozed"));
        Assert.Null(ActionableUpdateProjection.GetDetails(state, "uninstalled"));
        Assert.Empty(ActionableUpdateProjection.List(new()));
        Assert.Null(ActionableUpdateProjection.GetDetails(new(), Finding.Id));
    }

    [Theory]
    [InlineData("file:///home/private-user/advisory")]
    [InlineData("http://127.0.0.1/advisory")]
    [InlineData("https://private-user:password@vendor.example/advisory")]
    [InlineData("https://private-machine.local/advisory")]
    public void ProjectionOmitsNonPublicAdvisoryLinks(string url)
    {
        var state = new ThreatInventoryState { Apps = [App], Findings = [Finding with { AdvisoryUrl = new Uri(url) }] };

        Assert.Null(Assert.Single(ActionableUpdateProjection.List(state)).AdvisoryUrl);
        Assert.Null(ActionableUpdateProjection.GetDetails(state, Finding.Id)!.AdvisoryUrl);
    }
}
