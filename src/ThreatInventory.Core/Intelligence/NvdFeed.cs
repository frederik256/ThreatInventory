using ThreatInventory.Core.Configuration;
using ThreatInventory.Core.Models;

namespace ThreatInventory.Core.Intelligence;

public sealed class NvdFeed
{
    public const string FeedName = "nvd";
    public const string Attribution = "This product uses data from the NVD API but is not endorsed or certified by the NVD.";
    private const int MaxAssessments = 200_000;
    private readonly NvdSync _sync;
    private readonly IntelligenceOptions _options;

    internal NvdFeed(NvdSync sync, IntelligenceOptions options)
    {
        _sync = sync;
        _options = options;
    }

    internal bool Enabled => _options.EnableNvd;

    internal Task<NvdSnapshot?> RefreshAsync(CancellationToken token) => _sync.RefreshAsync(token);

    internal static bool HasReleaseEvidence(InstalledApp app, string version)
    {
        var key = ProductIdentity.VersionKey(version);
        return app.Evidence.Count == 0 ? ProductIdentity.VersionKey(app.InstalledVersion) == key
            : app.Evidence.Any(evidence => !evidence.IsFileVersion && ProductIdentity.VersionKey(evidence.Version) == key);
    }

    internal NvdAssessment Assess(NvdSnapshot snapshot, IEnumerable<InstalledApp> versions,
        IReadOnlySet<string> coveredProducts, IEnumerable<Finding> existing, CancellationToken token)
    {
        var osv = _options.OsvPackages.Keys.Select(ProductIdentity.CanonicalName).ToHashSet(StringComparer.Ordinal);
        var targets = versions.Where(app => !osv.Contains(ProductIdentity.Key(app)) &&
                !osv.Contains(ProductIdentity.RawKey(app)))
            .Select(app => app with { IntelligenceProductKey = CpeDesktopIdentity.CatalogKey(app) })
            .Where(app => coveredProducts.Contains(ProductIdentity.Key(app)) && HasReleaseEvidence(app, app.InstalledVersion))
            .Select(app => (App: app, Identity: CpeDesktopIdentity.Resolve(app)))
            .Where(pair => pair.Identity is not null)
            .ToLookup(pair => pair.Identity!, pair => pair.App);
        var findings = new List<Finding>();
        var notAffected = new HashSet<string>(StringComparer.Ordinal);
        var prior = existing.Where(finding => finding is
            { Type: FindingType.Vulnerability, Freshness.FeedName: FeedName, AffectedVersion: not null,
                Status: not FindingStatus.Resolved }).ToDictionary(finding => finding.Id, StringComparer.Ordinal);
        if (targets.Count * (long)snapshot.Records.Count > MaxAssessments)
            throw new InvalidDataException("NVD assessment exceeded its work limit.");

        foreach (var group in targets)
        {
            foreach (var entry in snapshot.Records.Values)
            {
                token.ThrowIfCancellationRequested();
                var assessment = entry.Rejected ? CpeAssessment.NotApplicable : entry.Configurations is { } configurations
                    ? CpeApplicability.Assess(configurations, group.Key) : CpeAssessment.Unknown;
                if (assessment == CpeAssessment.Applicable)
                {
                    foreach (var app in group)
                    {
                        if (findings.Count >= MaxAssessments)
                            throw new InvalidDataException("NVD assessment exceeded its finding limit.");
                        findings.Add(CreateFinding(entry, app, snapshot.Through));
                    }
                }
                else if (assessment == CpeAssessment.NotApplicable && prior.Count > 0)
                {
                    foreach (var app in group)
                    {
                        var id = FindingId(app, entry.Id);
                        if (prior.TryGetValue(id, out var finding) &&
                            finding.MatchedProductKey == ProductIdentity.Key(app) &&
                            (finding.Freshness!.PublishedAtUtc is not { } last || last <= entry.Modified))
                            notAffected.Add(id);
                    }
                }
            }
        }
        return new(findings, notAffected, new(FeedName, snapshot.Through));
    }

    private static string FindingId(InstalledApp app, string cve) =>
        FeedData.FindingKey(app.Id, FindingType.Vulnerability, FeedName + ":" + cve, app.InstalledVersion);

    private static Finding CreateFinding(NvdCve entry, InstalledApp app, DateTimeOffset through) =>
        new(FindingId(app, entry.Id), app.Id, FindingType.Vulnerability, entry.Score switch
        {
            >= 9 => FindingSeverity.Critical,
            >= 7 => FindingSeverity.High,
            >= 4 or null => FindingSeverity.Medium,
            _ => FindingSeverity.Low
        })
        {
            AffectedVersion = app.InstalledVersion,
            MatchedProductKey = ProductIdentity.Key(app),
            VulnerabilityId = entry.Id,
            AdvisoryUrl = new("https://nvd.nist.gov/vuln/detail/" + Uri.EscapeDataString(entry.Id)),
            Freshness = new(FeedName, through) { PublishedAtUtc = entry.Modified }
        };
}

internal sealed record NvdAssessment(IReadOnlyList<Finding> Findings, IReadOnlySet<string> NotAffected,
    FeedCacheEntry Freshness);
