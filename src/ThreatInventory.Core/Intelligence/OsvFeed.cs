using System.Net.Http.Json;
using System.Text.Json;
using System.Text.RegularExpressions;
using Cvss.Suite;
using Microsoft.Extensions.Options;
using ThreatInventory.Core.Abstractions;
using ThreatInventory.Core.Configuration;
using ThreatInventory.Core.Models;

namespace ThreatInventory.Core.Intelligence;

public sealed partial class OsvFeed(FeedHttpClient http, IOptions<ThreatInventoryOptions> options, TimeProvider timeProvider)
    : IIntelligenceFeed
{
    public const string FeedName = "osv";
    private const int BatchSize = 100;
    private const int MaxPagesPerBatch = 10;
    private const int MaxAdvisoryLookups = 128;
    public string Name => FeedName;

    public async Task<IntelligenceFeedResult> QueryAsync(IReadOnlyList<InstalledApp> apps, FeedCacheEntry? cache,
        CancellationToken cancellationToken = default)
    {
        var settings = options.Value.Intelligence;
        var mappings = settings.OsvPackages.ToLookup(item => ProductIdentity.CanonicalName(item.Key), item => item.Value);
        var groups = apps.SelectMany(app =>
            mappings[ProductIdentity.Key(app)].Concat(mappings[ProductIdentity.RawKey(app)]).Distinct()
            .Select(mapping => new
            {
                App = app,
                Query = new PackageQuery(mapping.Ecosystem, mapping.Name, ProductIdentity.VersionKey(app.InstalledVersion))
            }))
            .Where(item => PackageVersion().IsMatch(item.Query.Version))
            .GroupBy(item => item.Query, item => item.App).ToArray();

        var baseUri = new Uri(settings.OsvBaseUrl.TrimEnd('/') + "/");
        var matches = new Dictionary<string, List<IGrouping<PackageQuery, InstalledApp>>>(StringComparer.Ordinal);
        var incomplete = new HashSet<string>(StringComparer.Ordinal);
        foreach (var batch in groups.Chunk(BatchSize))
        {
            var pending = batch.Select(group => (Group: group, Page: (string?)null)).ToArray();
            for (var page = 0; pending.Length != 0; page++)
            {
                if (page == MaxPagesPerBatch)
                    throw new InvalidDataException("OSV batch exceeded the page limit.");
                using var request = new HttpRequestMessage(HttpMethod.Post, new Uri(baseUri, "querybatch"))
                {
                    Content = JsonContent.Create(new
                    {
                        queries = pending.Select(item => new
                        {
                            package = new { ecosystem = item.Group.Key.Ecosystem, name = item.Group.Key.Name },
                            version = item.Group.Key.Version,
                            page_token = item.Page ?? ""
                        })
                    })
                };
                using var document = JsonDocument.Parse(await http.ReadJsonAsync(request, cancellationToken)
                    .ConfigureAwait(false));
                var results = document.RootElement.RequiredArray("results").ToArray();
                if (results.Length != pending.Length)
                    throw new InvalidDataException("OSV batch result count did not match the request.");
                var next = new List<(IGrouping<PackageQuery, InstalledApp> Group, string? Page)>();
                for (var i = 0; i < results.Length; i++)
                {
                    if (results[i].ValueKind != JsonValueKind.Object)
                        throw new InvalidDataException("OSV batch contained an invalid result.");
                    foreach (var vulnerability in results[i].Array("vulns"))
                    {
                        if (vulnerability.Text("id") is not { } id || id is "." or ".." || !AdvisoryId().IsMatch(id))
                        {
                            MarkIncomplete(pending[i].Group);
                            continue;
                        }
                        if (!matches.TryGetValue(id, out var affected))
                            matches.Add(id, affected = []);
                        if (!affected.Contains(pending[i].Group))
                            affected.Add(pending[i].Group);
                    }
                    if (results[i].Text("next_page_token") is { Length: > 0 } token)
                        next.Add((pending[i].Group, token));
                }
                pending = next.ToArray();
            }
        }

        var findings = new List<Finding>();
        foreach (var chunk in matches.Take(MaxAdvisoryLookups).Chunk(8))
        {
            var advisoryResults = await Task.WhenAll(chunk.Select(item => QueryAdvisoryAsync(item.Key, item.Value)))
                .ConfigureAwait(false);
            for (var i = 0; i < chunk.Length; i++)
            {
                findings.AddRange(advisoryResults[i].Findings);
                if (!advisoryResults[i].IsComplete)
                    MarkIncomplete(chunk[i].Value.SelectMany(group => group));
            }
        }
        var batchFreshness = new FeedFreshness(Name, timeProvider.GetUtcNow());
        foreach (var (id, affected) in matches.Skip(MaxAdvisoryLookups))
        {
            var link = AdvisoryLink(Uri.EscapeDataString(id));
            MarkIncomplete(affected.SelectMany(group => group));
            foreach (var app in affected.SelectMany(group => group))
                findings.Add(new(FeedData.FindingKey(app.Id, FindingType.Vulnerability, id), app.Id,
                    FindingType.Vulnerability, FindingSeverity.Medium)
                {
                    VulnerabilityId = id,
                    AdvisoryUrl = link,
                    Freshness = batchFreshness
                });
        }
        return new(findings, null) { IsComplete = incomplete.Count == 0, IncompleteAppIds = incomplete };

        void MarkIncomplete(IEnumerable<InstalledApp> affected)
        {
            foreach (var app in affected)
                incomplete.Add(app.Id);
        }

        async Task<IntelligenceFeedResult> QueryAdvisoryAsync(string id, List<IGrouping<PackageQuery, InstalledApp>> affected)
        {
            var advisoryFindings = new List<Finding>();
            try
            {
                var encodedId = Uri.EscapeDataString(id);
                using var request = new HttpRequestMessage(HttpMethod.Get, new Uri(baseUri, "vulns/" + encodedId));
                using var document = JsonDocument.Parse(await http.ReadJsonAsync(request, cancellationToken)
                    .ConfigureAwait(false));
                var advisory = document.RootElement;
                if (advisory.Text("id") != id)
                    throw new InvalidDataException("OSV advisory ID did not match the request.");
                if (advisory.Text("withdrawn") is not null)
                    return new([], null);
                var upstreamCves = advisory.Array("upstream")
                    .Where(alias => alias.ValueKind == JsonValueKind.String)
                    .Select(alias => alias.GetString()!).Where(cve => CveId().IsMatch(cve))
                    .Distinct(StringComparer.Ordinal).ToArray();
                var cves = advisory.Array("aliases")
                    .Where(alias => alias.ValueKind == JsonValueKind.String)
                    .Select(alias => alias.GetString()!).Append(id).Where(cve => CveId().IsMatch(cve))
                    .Distinct(StringComparer.Ordinal).ToArray();
                var bundled = upstreamCves.Length > 0;
                var aliases = bundled ? cves.Concat(upstreamCves).Distinct(StringComparer.Ordinal).ToArray() : null;
                var link = AdvisoryLink(encodedId);
                var freshness = new FeedFreshness(Name, timeProvider.GetUtcNow())
                {
                    PublishedAtUtc = advisory.Date("modified") ?? advisory.Date("published")
                };
                var severity = Severity(advisory);
                foreach (var group in affected)
                {
                    var fixedVersion = FixedVersion(advisory, group.Key);
                    foreach (var app in group)
                    foreach (var reference in bundled || cves.Length == 0 ? [id] : cves)
                        advisoryFindings.Add(new(FeedData.FindingKey(app.Id, FindingType.Vulnerability, reference),
                            app.Id, FindingType.Vulnerability, severity)
                        {
                            VulnerabilityId = reference,
                            CveAliases = aliases,
                            AdvisoryUrl = link,
                            Freshness = freshness,
                            RecommendedVersion = fixedVersion
                        });
                }
            }
            catch (Exception exception) when (exception is HttpRequestException or IOException or InvalidDataException or JsonException ||
                                               exception is OperationCanceledException && !cancellationToken.IsCancellationRequested)
            {
                return new([], null) { IsComplete = false };
            }
            return new(advisoryFindings, null);
        }
    }

    private static Uri AdvisoryLink(string encodedId) => new("https://osv.dev/vulnerability/" + encodedId);

    private static string? FixedVersion(JsonElement advisory, PackageQuery query)
    {
        string? earliestFix = null;
        foreach (var affected in advisory.Array("affected"))
        {
            if (affected.ValueKind != JsonValueKind.Object || !affected.TryGetProperty("package", out var package) ||
                package.Text("ecosystem") != query.Ecosystem || package.Text("name") != query.Name)
                continue;
            foreach (var range in affected.Array("ranges").Where(range => range.Text("type") is "SEMVER" or "ECOSYSTEM"))
            {
                var matches = false;
                foreach (var entry in range.Array("events"))
                {
                    if (entry.Text("introduced") is { } start)
                        matches = start == "0" || ProductIdentity.CompareVersions(query.Version, start) >= 0;
                    else if (entry.Text("fixed") is { } fix)
                    {
                        if (matches && ProductIdentity.CompareVersions(query.Version, fix) < 0 &&
                            (earliestFix is null || ProductIdentity.CompareVersions(fix, earliestFix) < 0))
                            earliestFix = fix;
                        matches = false;
                    }
                    else if (entry.Text("last_affected") is not null || entry.Text("limit") is not null)
                        matches = false;
                }
            }
        }
        return earliestFix;
    }

    private static FindingSeverity Severity(JsonElement advisory)
    {
        FindingSeverity? highest = null;
        foreach (var entry in advisory.Array("severity"))
        {
            if (entry.Text("type") is not ("CVSS_V2" or "CVSS_V3" or "CVSS_V4") ||
                entry.Text("score") is not { Length: > 0 and <= 512 } vector)
                continue;
            try
            {
                var cvss = CvssSuite.Create(vector);
                if (!cvss.IsValid())
                    continue;
                var score = cvss is Cvss.Suite.Cvss40.Cvss ? cvss.Score() : cvss.BaseScore();
                var severity = score switch
                {
                    >= 9 => FindingSeverity.Critical,
                    >= 7 => FindingSeverity.High,
                    >= 4 => FindingSeverity.Medium,
                    _ => FindingSeverity.Low
                };
                if (highest is null || severity > highest)
                    highest = severity;
            }
            catch (Exception exception) when (exception is ArgumentException or FormatException or InvalidOperationException)
            {
                continue;
            }
        }
        if (highest is { } result)
            return result;

        var value = advisory.TryGetProperty("database_specific", out var database) ?
            database.Text("severity")?.ToUpperInvariant() : null;
        return value switch
        {
            "CRITICAL" => FindingSeverity.Critical,
            "HIGH" => FindingSeverity.High,
            "LOW" => FindingSeverity.Low,
            _ => FindingSeverity.Medium
        };
    }

    private sealed record PackageQuery(string Ecosystem, string Name, string Version);

    [GeneratedRegex(@"\A[A-Za-z0-9:_.-]+\z", RegexOptions.CultureInvariant)]
    private static partial Regex AdvisoryId();

    [GeneratedRegex("^CVE-[0-9]{4}-[0-9]{4,}$", RegexOptions.CultureInvariant)]
    private static partial Regex CveId();

    [GeneratedRegex(@"\A[0-9][a-zA-Z0-9._+~:-]{0,127}\z", RegexOptions.CultureInvariant)]
    private static partial Regex PackageVersion();
}
