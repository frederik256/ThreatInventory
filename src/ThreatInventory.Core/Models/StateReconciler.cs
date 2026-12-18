namespace ThreatInventory.Core.Models;

public static class StateReconciler
{
    public static ThreatInventoryState ReconcileFullDiscovery(
        ThreatInventoryState state, IEnumerable<InstalledApp> discoveredApps, DateTimeOffset completedAtUtc)
    {
        var apps = discoveredApps.ToArray();
        return Reconcile(state, apps, completedAtUtc) with { LastDiscoveryScanUtc = completedAtUtc };
    }

    public static ThreatInventoryState ReconcileRemovals(
        ThreatInventoryState state, IEnumerable<string> removedAppIds, DateTimeOffset removedAtUtc)
    {
        var removed = removedAppIds.ToHashSet(StringComparer.Ordinal);
        return Reconcile(state, state.Apps.Where(app => !removed.Contains(app.Id)).ToArray(), removedAtUtc);
    }

    private static ThreatInventoryState Reconcile(
        ThreatInventoryState state, IReadOnlyList<InstalledApp> apps, DateTimeOffset atUtc)
    {
        var present = apps.Select(app => app.Id).ToHashSet(StringComparer.Ordinal);
        var findings = state.Findings.Select(finding =>
            finding.Status == FindingStatus.Resolved || present.Contains(finding.AppId)
                ? finding
                : finding with { Status = FindingStatus.Resolved, ResolvedAtUtc = atUtc }).ToArray();
        var openIds = findings.Where(finding => finding.Status != FindingStatus.Resolved)
            .Select(finding => finding.Id).ToHashSet(StringComparer.Ordinal);

        return state with
        {
            Apps = apps,
            Findings = findings,
            Snoozes = state.Snoozes.Where(snooze => openIds.Contains(snooze.FindingId)).ToArray()
        };
    }
}
