using System.ComponentModel;
using System.Globalization;
using System.Net;
using System.Net.NetworkInformation;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using ModelContextProtocol;
using ModelContextProtocol.Server;
using ThreatInventory.Core;
using ThreatInventory.Core.Abstractions;
using ThreatInventory.Core.Intelligence;
using ThreatInventory.Core.Models;

namespace ThreatInventory.Worker;

internal sealed partial class McpUpdateTools(IStateStore stateStore, TimeProvider clock,
    IIntelligenceScanTrigger intelligence, IDiscoveryScanTrigger discovery)
{
    private static readonly string LocalDomain = ReadLocalDomain();

    [McpServerTool(Name = "list_updates", ReadOnly = true, OpenWorld = false, UseStructuredContent = true)]
    [Description("List actionable updates only. Filter by type (Vulnerability, EndOfLife, Outdated, or KEV) or minimum severity (Low, Medium, High, Critical).")]
    public async Task<UpdatePage> ListUpdatesAsync(string? type = null, string? minimumSeverity = null,
        int offset = 0, int limit = 25, CancellationToken cancellationToken = default)
    {
        if (offset < 0 || limit is < 1 or > 100)
            throw new McpException("Use a non-negative offset and a limit between 1 and 100.");
        var kevOnly = string.Equals(type, "KEV", StringComparison.OrdinalIgnoreCase);
        var findingType = kevOnly ? null : ParseFilter<FindingType>(type);
        var severity = ParseFilter<FindingSeverity>(minimumSeverity);
        var state = await stateStore.LoadAsync(cancellationToken);
        var page = Actionable(state, clock.GetUtcNow()).Where(pair =>
                (!kevOnly || pair.Finding.IsKnownExploited) &&
                (findingType is null || pair.Finding.Type == findingType) &&
                (severity is null || pair.Finding.Severity >= severity))
            .Skip(offset).Take(limit + 1).Select(pair => Project(pair.Finding, pair.App)).ToArray();
        return new(page.Take(limit).ToArray(), page.Length > limit ? offset + limit : null);
    }

    [McpServerTool(Name = "get_update_details", ReadOnly = true, OpenWorld = false, UseStructuredContent = true)]
    [Description("Get the public details and feed freshness of an actionable update by its ID from list_updates.")]
    public async Task<UpdateDetails> GetUpdateDetailsAsync(string findingId, CancellationToken cancellationToken)
    {
        ValidateId(findingId);
        var state = await stateStore.LoadAsync(cancellationToken);
        foreach (var (finding, app) in Actionable(state, clock.GetUtcNow()))
        {
            if (PublicId(finding.Id) != findingId)
                continue;
            var freshness = finding.Freshness is { } source &&
                source.FeedName is MozillaReleaseFeed.FeedName or ChromeReleaseFeed.FeedName or
                    EndOfLifeFeed.FeedName or OsvFeed.FeedName or KevFeed.FeedName ? source : null;
            return new(Project(finding, app), freshness);
        }
        throw new McpException("Actionable finding not found.");
    }

    [McpServerTool(Name = "trigger_scan", Destructive = false, OpenWorld = true, UseStructuredContent = true)]
    [Description("Request a background intelligence or discovery refresh. Requests are coalesced and cooldown-limited; acceptance is not a completion guarantee.")]
    public ScanRequest TriggerScan(string kind = "intelligence") =>
        kind?.ToLowerInvariant() switch
        {
            "intelligence" => new(intelligence.TryTrigger()),
            "discovery" => new(discovery.TryQueueDiscovery()),
            _ => throw new McpException("Scan kind must be intelligence or discovery.")
        };

    [McpServerTool(Name = "snooze_finding", Destructive = false, OpenWorld = false, UseStructuredContent = true)]
    [Description("Acknowledge an actionable finding until an ISO 8601 timestamp within 30 days. A missing offset means UTC.")]
    public async Task<SnoozeResult> SnoozeFindingAsync(string findingId, string untilUtc, string reason,
        CancellationToken cancellationToken)
    {
        ValidateId(findingId);
        if (string.IsNullOrWhiteSpace(reason) || reason.Length > 256 || reason.Any(char.IsControl))
            throw new McpException("A snooze reason must contain 1 to 256 characters and no control characters.");
        if (!DateTimeOffset.TryParseExact(untilUtc,
            ["yyyy-MM-dd'T'HH:mmK", "yyyy-MM-dd'T'HH:mm:ssK", "yyyy-MM-dd'T'HH:mm:ss.FFFFFFFK"],
            CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal, out var expiry))
            throw new McpException("Use an ISO 8601 timestamp for untilUtc.");
        var saved = false;
        await stateStore.UpdateAsync(state =>
        {
            var now = clock.GetUtcNow();
            if (expiry <= now || expiry > now.AddDays(30))
                throw new McpException("Snooze expiry must be in the future and within 30 days.");
            var match = Actionable(state, now).FirstOrDefault(pair => PublicId(pair.Finding.Id) == findingId).Finding;
            if (match is null)
                return state;
            saved = true;
            return state with
            {
                Findings = state.Findings.Select(finding => finding.Id == match.Id
                    ? finding with { Status = FindingStatus.Snoozed } : finding).ToArray(),
                Snoozes = state.Snoozes.Where(snooze => snooze.FindingId != match.Id)
                    .Append(new(match.Id, expiry, reason.Trim())).ToArray()
            };
        }, cancellationToken);
        if (!saved)
            throw new McpException("Actionable finding not found.");
        return new(expiry);
    }

    private static IEnumerable<(Finding Finding, InstalledApp App)> Actionable(ThreatInventoryState state, DateTimeOffset now)
    {
        var apps = state.Apps.ToLookup(app => app.Id, StringComparer.Ordinal);
        var snoozes = state.Snoozes.ToLookup(snooze => snooze.FindingId, StringComparer.Ordinal);
        foreach (var finding in state.Findings)
        {
            if (finding.Status == FindingStatus.Resolved || finding.Freshness?.FeedName == NvdFeed.FeedName)
                continue;
            var acknowledgements = snoozes[finding.Id];
            if (acknowledgements.Any(snooze => snooze.UntilUtc > now) ||
                (finding.Status == FindingStatus.Snoozed && !acknowledgements.Any()))
                continue;
            if (apps[finding.AppId].FirstOrDefault() is { } app)
                yield return (finding, app);
        }
    }

    private static Update Project(Finding finding, InstalledApp app) => new(
        PublicId(finding.Id), PublicProduct(app.ProductName), PublicVersion(finding.AffectedVersion ?? app.InstalledVersion),
        PublicVersion(finding.RecommendedVersion), finding.Type.ToString(), finding.Severity.ToString(),
        finding.IsKnownExploited, finding.IsApproachingEndOfLife, PublicAdvisory(finding.AdvisoryUrl),
        (finding.CveAliases ?? []).Append(finding.VulnerabilityId)
            .OfType<string>().Where(id => id.Length <= 32 && CvePattern().IsMatch(id))
            .Distinct(StringComparer.Ordinal).Take(20).ToArray());

    private static string? PublicProduct(string name)
    {
        if (name.Length > 128 || ProductLabelPattern().Matches(name).Any(match => IsPrivateProductLabel(match.Value)) ||
            !ProductPattern().IsMatch(name))
            return null;
        return string.Join(' ', name.Split(' ', StringSplitOptions.RemoveEmptyEntries));
    }

    private static bool IsPrivateProductLabel(string word)
    {
        var label = word.Trim('.');
        return IsPrivateHostLabel(label) ||
            (label.Count(character => character == '.') == 3 && IPAddress.TryParse(label, out _));
    }

    private static bool IsPrivateHostLabel(string word)
    {
        var label = word.Trim('.');
        var machine = Environment.MachineName;
        if (label.Equals(machine, StringComparison.OrdinalIgnoreCase) ||
            label.StartsWith(machine + ".", StringComparison.OrdinalIgnoreCase) ||
            label.Equals(Environment.UserName, StringComparison.OrdinalIgnoreCase))
            return true;
        return IsWithinDomain(label, "localhost") || IsWithinDomain(label, "local") ||
            IsWithinDomain(label, "internal") || IsWithinDomain(label, "home.arpa") ||
            (LocalDomain.Length != 0 && IsWithinDomain(label, LocalDomain));
    }

    private static bool IsWithinDomain(string label, string domain) =>
        label.Equals(domain, StringComparison.OrdinalIgnoreCase) ||
        label.EndsWith("." + domain, StringComparison.OrdinalIgnoreCase);

    private static string ReadLocalDomain()
    {
        try { return IPGlobalProperties.GetIPGlobalProperties().DomainName.Trim('.'); }
        catch (NetworkInformationException) { return ""; }
    }

    private static string? PublicVersion(string? value) =>
        value is { Length: > 0 and <= 64 } && VersionPattern().IsMatch(value) &&
        !ProductLabelPattern().Matches(value).Any(match => IsPrivateVersionLabel(match.Value)) ? value : null;

    private static bool IsPrivateVersionLabel(string label)
    {
        if (IsPrivateHostLabel(label))
            return true;
        for (var index = 0; index < label.Length - 1; index++)
            if (label[index] is '.' or '-' && IsPrivateHostLabel(label[(index + 1)..]))
                return true;
        return false;
    }

    private static Uri? PublicAdvisory(Uri? url)
    {
        if (url is not { IsAbsoluteUri: true, Scheme: "https", IsDefaultPort: true, UserInfo.Length: 0 })
            return null;
        var path = url.AbsolutePath;
        if (path.Length > 256)
            return null;
        if (url.Host == "osv.dev")
            return PublicOsvAdvisory(path);
        var publicPath = url.Host switch
        {
            "www.firefox.com" => path is "/en-US/firefox/releases/" or "/en-US/firefox/enterprise/",
            "chromereleases.googleblog.com" => path == "/",
            "endoflife.date" => EolPathPattern().IsMatch(path),
            _ => false
        };
        return publicPath ? new(url.GetLeftPart(UriPartial.Path)) : null;
    }

    private static Uri? PublicOsvAdvisory(string path)
    {
        const string prefix = "/vulnerability/";
        if (!path.StartsWith(prefix, StringComparison.Ordinal))
            return null;
        var id = Uri.UnescapeDataString(path[prefix.Length..]);
        return id is not ("." or "..") && OsvIdPattern().IsMatch(id)
            ? new("https://osv.dev" + prefix + Uri.EscapeDataString(id)) : null;
    }

    private static T? ParseFilter<T>(string? input) where T : struct, Enum
    {
        if (input is null)
            return null;
        if (Enum.GetNames<T>().Any(name => name.Equals(input, StringComparison.OrdinalIgnoreCase)))
            return Enum.Parse<T>(input, ignoreCase: true);
        throw new McpException("Unrecognized update type or severity filter.");
    }

    private static string PublicId(string id) => Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(id)));

    private static void ValidateId(string? id)
    {
        if (id is not { Length: 64 } || id.Any(c => !char.IsAsciiHexDigitLower(c)))
            throw new McpException("Use a finding ID from list_updates.");
    }

    [GeneratedRegex(@"\A[\p{L}\p{N}.][\p{L}\p{N} .()+_-]*\z", RegexOptions.CultureInvariant)]
    private static partial Regex ProductPattern();

    [GeneratedRegex(@"[\p{L}\p{N}_.-]+", RegexOptions.CultureInvariant)]
    private static partial Regex ProductLabelPattern();

    [GeneratedRegex(@"\A[vV]?[0-9][0-9A-Za-z.+_-]*(?: +[0-9A-Za-z][0-9A-Za-z.+_-]*)*\z", RegexOptions.CultureInvariant)]
    private static partial Regex VersionPattern();

    [GeneratedRegex(@"\ACVE-[0-9]{4}-[0-9]{4,}\z", RegexOptions.CultureInvariant)]
    private static partial Regex CvePattern();

    [GeneratedRegex(@"\A/[a-z0-9][a-z0-9-]*/?\z", RegexOptions.CultureInvariant)]
    private static partial Regex EolPathPattern();

    [GeneratedRegex(@"\A[A-Za-z0-9:_.-]+\z", RegexOptions.CultureInvariant)]
    private static partial Regex OsvIdPattern();

    public sealed record Update(string FindingId, string? ProductName, string? InstalledVersion,
        string? RecommendedVersion, string Type, string Severity, bool IsKnownExploited,
        bool IsApproachingEndOfLife, Uri? AdvisoryUrl, string[] Cves);
    public sealed record UpdatePage(Update[] Updates, int? NextOffset);
    public sealed record UpdateDetails(Update Update, FeedFreshness? Freshness);
    public sealed record ScanRequest(bool Accepted);
    public sealed record SnoozeResult(DateTimeOffset UntilUtc);
}
