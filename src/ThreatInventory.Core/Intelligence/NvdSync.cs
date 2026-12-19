using System.Globalization;
using System.Net;
using System.Text.Json;
using System.Text.RegularExpressions;
using ThreatInventory.Core.Abstractions;

namespace ThreatInventory.Core.Intelligence;

internal sealed partial class NvdSync(FeedHttpClient http, ISecretsStore secrets, NvdIndex index, TimeProvider clock,
    int firstFeedYear = 2002)
{
    internal static readonly TimeSpan Interval = TimeSpan.FromHours(2);
    private static readonly TimeSpan Overlap = TimeSpan.FromMinutes(10);
    private const int PageSize = 250;
    private const int PageBytes = 16 * 1024 * 1024;
    private const int MaxPages = 120;
    private const string Api = "https://services.nvd.nist.gov/rest/json/cves/2.0";
    private const string Feeds = "https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-";
    private readonly SemaphoreSlim _gate = new(1, 1);
    private DateTimeOffset _nextAttempt;
    private long? _lastApiRequestCompleted;
    private TimeSpan _lastApiSpacing;

    internal static TimeSpan ApiSpacing(string? key) =>
        TimeSpan.FromMilliseconds(string.IsNullOrWhiteSpace(key) ? 6100 : 625);

    internal async Task<NvdSnapshot?> RefreshAsync(CancellationToken token)
    {
        await _gate.WaitAsync(token).ConfigureAwait(false);
        try
        {
            NvdSnapshot? prior;
            try { prior = await index.LoadAsync(token).ConfigureAwait(false); }
            catch (JsonException) { prior = null; }

            var now = clock.GetUtcNow();
            if (_nextAttempt > now || (prior is not null && now - prior.Through < Interval))
                return prior is not null && prior.Through <= now && now - prior.Through < Interval ? prior : null;
            _nextAttempt = now + Interval;

            using var budget = CancellationTokenSource.CreateLinkedTokenSource(token);
            budget.CancelAfter(TimeSpan.FromMinutes(45));
            var ct = budget.Token;
            var key = (await secrets.LoadAsync(ct).ConfigureAwait(false)).NvdApiKey;
            if (string.IsNullOrWhiteSpace(key))
                key = null;
            if (key is not null && (key.Length != 36 || !Guid.TryParseExact(key, "D", out _)))
                throw new InvalidDataException("Stored NVD API key has invalid format.");

            var bootstrap = prior is null || now - prior.Baseline >= TimeSpan.FromDays(30);
            var next = bootstrap
                ? new NvdSnapshot(NvdIndex.Version, CpeDesktopIdentity.MappingRevision, now, now, new(StringComparer.Ordinal))
                : prior! with { Records = new(prior.Records, StringComparer.Ordinal) };
            var stage = new Stage(next.Records);
            if (bootstrap)
            {
                for (var year = firstFeedYear; year <= now.Year; year++)
                    await DownloadYearAsync(year, stage, prior?.Records, ct).ConfigureAwait(false);
            }

            // Yearly feeds refresh nightly; replay a wider window after bootstrap.
            var start = bootstrap ? now.AddDays(-3) : next.Through - Overlap;
            var through = clock.GetUtcNow();
            if (through < now)
                throw new InvalidDataException("Clock moved backwards during NVD refresh.");
            await DownloadChangesAsync(start, through, key, stage, ct).ConfigureAwait(false);
            next = next with { Through = through };
            await index.SaveAsync(next, ct).ConfigureAwait(false);
            return next;
        }
        finally { _gate.Release(); }
    }

    private async Task DownloadYearAsync(int year, Stage stage,
        Dictionary<string, NvdCve>? previous, CancellationToken token)
    {
        using var metadataRequest = new HttpRequestMessage(HttpMethod.Get, Feeds + year + ".meta");
        var meta = await http.SendAsync(metadataRequest,
            (response, ct) => FeedHttpClient.ReadAsync(response, ct, 4096), token).ConfigureAwait(false);
        var fields = System.Text.Encoding.ASCII.GetString(meta).Split('\n', StringSplitOptions.TrimEntries);
        var sizes = fields.Where(line => line.StartsWith("size:", StringComparison.Ordinal)).ToArray();
        var hashes = fields.Where(line => line.StartsWith("sha256:", StringComparison.Ordinal)).ToArray();
        if (sizes.Length != 1 || !long.TryParse(sizes[0].AsSpan(5), NumberStyles.None, CultureInfo.InvariantCulture, out var size) ||
            size <= 0 || size > NvdAnnualFeed.MaxUncompressedBytes ||
            hashes.Length != 1 || hashes[0].Length != 71 || !hashes[0][7..].All(char.IsAsciiHexDigit))
            throw new InvalidDataException("Invalid NVD annual feed metadata.");
        var hash = Convert.FromHexString(hashes[0].AsSpan(7));

        using var archiveRequest = new HttpRequestMessage(HttpMethod.Get, Feeds + year + ".json.gz");
        await http.SendAsync(archiveRequest, async (response, ct) =>
        {
            response.EnsureSuccessStatusCode();
            await using var stream = await response.Content.ReadAsStreamAsync(ct).ConfigureAwait(false);
            await NvdAnnualFeed.ReadAsync(stream, size, hash, record => Apply(record, stage, previous), ct)
                .ConfigureAwait(false);
            return true;
        }, token, TimeSpan.FromMinutes(3)).ConfigureAwait(false);
    }

    private async Task DownloadChangesAsync(DateTimeOffset start, DateTimeOffset through, string? key,
        Stage stage, CancellationToken token)
    {
        var pages = 0;
        while (start < through)
        {
            var end = through - start <= TimeSpan.FromDays(120) ? through : start.AddDays(120);
            var offset = 0;
            int? total = null;
            var seen = new HashSet<string>(StringComparer.Ordinal);
            do
            {
                if (++pages > MaxPages)
                    throw new InvalidDataException("NVD incremental sync exceeded its page budget.");
                using var page = await ReadPageAsync(start, end, offset, key, token).ConfigureAwait(false);
                var root = page.RootElement;
                if (root.ValueKind != JsonValueKind.Object ||
                    !IntProperty(root, "startIndex", out var startIndex) || startIndex != offset ||
                    !IntProperty(root, "totalResults", out var reportedTotal) || reportedTotal < 0 ||
                    !root.TryGetProperty("vulnerabilities", out var vulnerabilities) ||
                    vulnerabilities.ValueKind != JsonValueKind.Array)
                    throw new InvalidDataException("Invalid NVD incremental page.");
                var count = vulnerabilities.GetArrayLength();
                if ((total is not null && total != reportedTotal) || offset > reportedTotal || count > PageSize ||
                    count != Math.Min(PageSize, reportedTotal - offset))
                    throw new InvalidDataException("NVD incremental page is incomplete or changed during paging.");
                total = reportedTotal;
                foreach (var record in vulnerabilities.EnumerateArray())
                {
                    token.ThrowIfCancellationRequested();
                    if (!seen.Add(Apply(record, stage, null)))
                        throw new InvalidDataException("NVD incremental window contains a duplicate CVE.");
                }
                offset += count;
            } while (offset < total);
            start = end;
        }
    }

    private static bool IntProperty(JsonElement element, string name, out int value)
    {
        value = 0;
        return element.TryGetProperty(name, out var field) && field.ValueKind == JsonValueKind.Number &&
            field.TryGetInt32(out value);
    }

    private async Task<JsonDocument> ReadPageAsync(DateTimeOffset start, DateTimeOffset end, int offset, string? key,
        CancellationToken token)
    {
        var spacing = ApiSpacing(key);
        if (_lastApiRequestCompleted is { } last)
        {
            var remaining = (spacing > _lastApiSpacing ? spacing : _lastApiSpacing) - clock.GetElapsedTime(last);
            if (remaining > TimeSpan.Zero)
                await Task.Delay(remaining, clock, token).ConfigureAwait(false);
        }
        using var request = new HttpRequestMessage(HttpMethod.Get, FormattableString.Invariant(
            $"{Api}?lastModStartDate={Iso(start)}&lastModEndDate={Iso(end)}&startIndex={offset}&resultsPerPage={PageSize}"));
        if (key is not null)
            request.Headers.Add("apiKey", key);
        try
        {
            var bytes = await http.SendAsync(request, (response, ct) =>
            {
                if (response.StatusCode is HttpStatusCode.TooManyRequests or HttpStatusCode.ServiceUnavailable &&
                    response.Headers.RetryAfter is { } retry)
                {
                    var now = clock.GetUtcNow();
                    var retryAt = retry.Date ?? now + (retry.Delta ?? TimeSpan.Zero);
                    if (retryAt > _nextAttempt)
                        _nextAttempt = retryAt;
                }
                return FeedHttpClient.ReadAsync(response, ct, PageBytes);
            }, token).ConfigureAwait(false);
            return JsonDocument.Parse(bytes);
        }
        finally
        {
            _lastApiRequestCompleted = clock.GetTimestamp();
            _lastApiSpacing = spacing;
        }

        static string Iso(DateTimeOffset value) => Uri.EscapeDataString(value.UtcDateTime.ToString("O", CultureInfo.InvariantCulture));
    }

    private static string Apply(JsonElement wrapper, Stage stage,
        Dictionary<string, NvdCve>? previous)
    {
        if (wrapper.ValueKind != JsonValueKind.Object || !wrapper.TryGetProperty("cve", out var cve) ||
            cve.ValueKind != JsonValueKind.Object || cve.Text("id") is not { } id || !CveId().IsMatch(id) ||
            cve.Text("lastModified") is not { } modifiedText ||
            !DateTimeOffset.TryParse(modifiedText, CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal, out var modified))
            throw new InvalidDataException("Invalid NVD CVE identity or revision timestamp.");
        if (stage.Records.TryGetValue(id, out var current) && current.Modified > modified)
            return id;
        var configurations = cve.TryGetProperty("configurations", out var config) &&
            config.ValueKind == JsonValueKind.Array ? config : (JsonElement?)null;
        if (current is not null || previous?.ContainsKey(id) == true ||
            (configurations is { } tree && ContainsCandidate(tree)))
        {
            stage.Put(id, modified, cve.Text("vulnStatus") == "Rejected", configurations, Score(cve), current);
        }
        return id;
    }

    private sealed class Stage(Dictionary<string, NvdCve> records)
    {
        private long _bytes = records.Values.Sum(record => EstimatedSize(record.Configurations));
        internal Dictionary<string, NvdCve> Records { get; } = records;

        internal void Put(string id, DateTimeOffset modified, bool rejected, JsonElement? configurations,
            double? score, NvdCve? current)
        {
            _bytes += EstimatedSize(configurations) - (current is null ? 0 : EstimatedSize(current.Configurations));
            if (_bytes > NvdIndex.MaxIndexBytes || (current is null && Records.Count >= NvdIndex.MaxRecords))
                throw new InvalidDataException("NVD index exceeded its staging limit.");
            Records[id] = new(id, modified, rejected, configurations?.Clone(), score);
        }

        private static long EstimatedSize(JsonElement? configurations) =>
            256 + 3L * (configurations?.GetRawText().Length ?? 0);
    }

    private static bool ContainsCandidate(JsonElement value)
    {
        if (value.ValueKind == JsonValueKind.Array)
            return value.EnumerateArray().Any(ContainsCandidate);
        if (value.ValueKind != JsonValueKind.Object)
            return false;
        if (value.Text("criteria") is { } criteria)
            return CpeApplicability.MightContainCuratedProduct(criteria);
        return value.EnumerateObject().Any(property => ContainsCandidate(property.Value));
    }

    private static double? Score(JsonElement cve)
    {
        if (!cve.TryGetProperty("metrics", out var metrics) || metrics.ValueKind != JsonValueKind.Object)
            return null;
        foreach (var name in new[] { "cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2" })
        {
            var values = metrics.Array(name).Where(metric => metric.ValueKind == JsonValueKind.Object &&
                metric.TryGetProperty("cvssData", out var data) && data.ValueKind == JsonValueKind.Object &&
                data.TryGetProperty("baseScore", out var score) && score.ValueKind == JsonValueKind.Number &&
                score.TryGetDouble(out var number) && number is >= 0 and <= 10);
            var primary = values.FirstOrDefault(metric => metric.Text("type") == "Primary");
            var preferred = primary.ValueKind == JsonValueKind.Undefined ? values.FirstOrDefault() : primary;
            if (preferred.ValueKind != JsonValueKind.Undefined)
                return preferred.GetProperty("cvssData").GetProperty("baseScore").GetDouble();
        }
        return null;
    }

    [GeneratedRegex(@"\ACVE-[0-9]{4}-[0-9]{4,19}\z", RegexOptions.CultureInvariant | RegexOptions.NonBacktracking)]
    private static partial Regex CveId();
}
