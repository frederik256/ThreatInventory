namespace ThreatInventory.Core.Models;

public sealed record ActionableUpdateSummary(
    string ProductName, string InstalledVersion, string? RecommendedVersion,
    FindingType Type, FindingSeverity Severity, Uri? AdvisoryUrl);

public sealed record ActionableUpdateDetails(
    string ProductName, string InstalledVersion, string? RecommendedVersion,
    FindingType Type, FindingSeverity Severity, Uri? AdvisoryUrl, FeedFreshness? Freshness);

public static class ActionableUpdateProjection
{
    public static IReadOnlyList<ActionableUpdateSummary> List(ThreatInventoryState state)
    {
        var apps = state.Apps.ToLookup(app => app.Id, StringComparer.Ordinal);
        return state.Findings.Where(finding => finding.Status == FindingStatus.Active)
            .SelectMany(finding => apps[finding.AppId].Take(1).Select(app => new ActionableUpdateSummary(
                app.ProductName, finding.AffectedVersion ?? app.InstalledVersion, finding.RecommendedVersion, finding.Type,
                finding.Severity, PublicAdvisory(finding.AdvisoryUrl))))
            .ToArray();
    }

    public static ActionableUpdateDetails? GetDetails(ThreatInventoryState state, string findingId)
    {
        var finding = state.Findings.FirstOrDefault(item =>
            item.Id == findingId && item.Status == FindingStatus.Active);
        var app = finding is null ? null : state.Apps.FirstOrDefault(item => item.Id == finding.AppId);
        return finding is null || app is null ? null : new(
            app.ProductName, finding.AffectedVersion ?? app.InstalledVersion, finding.RecommendedVersion, finding.Type,
            finding.Severity, PublicAdvisory(finding.AdvisoryUrl), finding.Freshness);
    }

    private static Uri? PublicAdvisory(Uri? url) =>
        url is { IsAbsoluteUri: true, HostNameType: UriHostNameType.Dns, IsLoopback: false }
        && (url.Scheme == Uri.UriSchemeHttps || url.Scheme == Uri.UriSchemeHttp)
        && url.Host.Contains('.') && string.IsNullOrEmpty(url.UserInfo)
        && !url.Host.EndsWith(".local", StringComparison.OrdinalIgnoreCase)
        ? url
        : null;
}
