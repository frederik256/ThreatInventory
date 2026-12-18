using System.Net.Http.Json;
using DotNet.Testcontainers.Builders;
using DotNet.Testcontainers.Containers;
using Microsoft.Extensions.Options;
using ThreatInventory.Core.Abstractions;
using ThreatInventory.Core.Configuration;
using ThreatInventory.Core.Intelligence;
using ThreatInventory.Core.Models;
using Xunit;

namespace ThreatInventory.IntegrationTests;

public sealed class IntelligenceHttpTests : IClassFixture<IntelligenceHttpTests.WireMock>
{
    private const string Modified = "Wed, 01 Jan 2025 00:00:00 GMT";
    private const string Tag = "\"snapshot\"";
    private readonly WireMock _wireMock;

    public IntelligenceHttpTests(WireMock wireMock) => _wireMock = wireMock;

    [Theory]
    [InlineData("mozilla", """{"LATEST_FIREFOX_VERSION":"131.0","LAST_RELEASE_DATE":"2024-10-02"}""")]
    [InlineData("chrome", """{"releases":[{"version":"130.0.1","serving":{"startTime":"2024-10-02"}}]}""")]
    [InlineData("eol", """
        {"result":[{"name":"firefox","releases":[{"name":"131","isEol":false,"latest":{"name":"131.0"}},
        {"name":"130","isEol":true,"eolFrom":"2024-10-01","latest":{"name":"130.0"}}]}]}
        """)]
    [InlineData("kev", """{"vulnerabilities":[{"cveID":"CVE-2025-1234"}]}""")]
    public async Task BulkFeedsReuseValidatedSnapshotsAndRejectOversizedResponses(string adapter, string json)
    {
        var path = "/" + adapter;
        await _wireMock.StubAsync("GET", path, json, headers: new() { ["ETag"] = Tag, ["Last-Modified"] = Modified });
        await _wireMock.StubAsync("GET", path, "", status: 304, priority: 1,
            requestHeaders: new() { ["If-None-Match"] = new { equalTo = Tag }, ["If-Modified-Since"] = new { equalTo = Modified } });
        await _wireMock.StubAsync("GET", path + "-large", new string('a', 2048),
            headers: new() { ["Transfer-Encoding"] = "chunked" });

        var options = Settings(path);
        using var http = new FeedHttpClient(new HttpClient(), options, TimeProvider.System);
        var feed = Feed(adapter, http, options);
        var apps = new InstalledApp[] { new("firefox", "Mozilla Firefox", "130.0"), new("chrome", "Google Chrome", "129.0") };
        var initial = await feed.QueryAsync(apps, null);
        var cache = Assert.IsType<FeedCacheEntry>(initial.Cache);
        var conditional = await feed.QueryAsync(apps, cache);
        Assert.Same(cache, conditional.Cache);
        Assert.Equal(initial.Findings.Select(finding => finding.Id), conditional.Findings.Select(finding => finding.Id));
        Assert.Equal(initial.Releases.Select(release => release.Version), conditional.Releases.Select(release => release.Version));
        switch (adapter)
        {
            case "mozilla": Assert.Equal("131.0", Assert.Single(initial.Releases).Version); break;
            case "chrome": Assert.Equal("130.0.1", Assert.Single(initial.Releases).Version); break;
            case "eol": Assert.Equal(FindingType.EndOfLife, Assert.Single(initial.Findings).Type); break;
            case "kev": Assert.Contains("CVE-2025-1234", initial.KnownExploitedCves); break;
        }

        var limited = Settings(path + "-large");
        using var limitedHttp = new FeedHttpClient(new HttpClient(), limited, TimeProvider.System);
        await Assert.ThrowsAsync<InvalidDataException>(() => Feed(adapter, limitedHttp, limited).QueryAsync(apps, null));
    }

    [Fact]
    public async Task FirefoxStableSupportEndsAtTheNextMajorEvenWhenItsEsrIsStillSupported()
    {
        const string path = "/eol-firefox-shared-major";
        await _wireMock.StubAsync("GET", path, """
            {"result":[{"name":"firefox","releases":[
            {"name":"141","isLts":false,"isEol":false,"releaseDate":"2025-07-22","latest":{"name":"141.0"}},
            {"name":"140","isLts":true,"isEol":false,"releaseDate":"2025-06-24","latest":{"name":"140.17.0"}}]}]}
            """);
        var options = Settings(path);
        using var http = new FeedHttpClient(new HttpClient(), options, TimeProvider.System);
        var result = await new EndOfLifeFeed(http, options, TimeProvider.System).QueryAsync(
            [new("stable", "Firefox", "140.0"), new("esr", "Firefox ESR", "140.0esr")], null);

        var finding = Assert.Single(result.Findings);
        Assert.Equal("stable", finding.AppId);
        Assert.Equal("141.0", finding.RecommendedVersion);
        Assert.False(finding.IsApproachingEndOfLife);
    }

    [Fact]
    public async Task EndOfLifePrefersTheSpecificRetiredJenkinsLtsCycleOverWeekly()
    {
        const string path = "/eol-jenkins";
        await _wireMock.StubAsync("GET", path, """
            {"result":[{"name":"jenkins","releases":[{"name":"2","isEol":false,"latest":{"name":"2.595"}},
            {"name":"2.580","isLts":true,"isEol":false,"latest":{"name":"2.580.3"}},
            {"name":"2.568","isLts":true,"isEol":true,"eolFrom":"2024-10-01","latest":{"name":"2.568.3"}}]}]}
            """);
        var options = Settings(path);
        using var http = new FeedHttpClient(new HttpClient(), options, TimeProvider.System);
        var result = await new EndOfLifeFeed(http, options, TimeProvider.System).QueryAsync(
            [new("lts", "Jenkins", "2.568.3"), new("weekly", "Jenkins", "2.569"),
             new("patched-lts", "Jenkins", "2.580.3")], null);

        var finding = Assert.Single(result.Findings);
        Assert.Equal("lts", finding.AppId);
        Assert.Equal(FindingSeverity.High, finding.Severity);
        Assert.Equal("2.580.3", finding.RecommendedVersion);
        Assert.Equal("2.568.3", Assert.Single(result.Releases, release => release.AppId == "lts").Version);
        Assert.Equal("2.580.3", Assert.Single(result.Releases, release => release.AppId == "patched-lts").Version);
        Assert.Equal("2.595", Assert.Single(result.Releases, release => release.AppId == "weekly").Version);
    }

    [Fact]
    public async Task OsvBatchesDistinctCoordinatesAndResolvesCveSeverityAndAffectedRangeFix()
    {
        await _wireMock.StubAsync("POST", "/osv/querybatch", """{"results":[{"vulns":[{"id":"GHSA-test"}]},{}]}""");
        await _wireMock.StubAsync("GET", "/osv/vulns/GHSA-test", """
            {"id":"GHSA-test","aliases":["CVE-2025-1234"],"modified":"2025-01-02",
             "database_specific":{"severity":"HIGH"},"affected":[{"package":{"ecosystem":"npm","name":"example"},
             "ranges":[{"type":"SEMVER","events":[{"introduced":"1.0"},{"fixed":"1.1"},{"introduced":"3.0"},{"fixed":"3.2"}]}]}]}
            """);
        await _wireMock.StubAsync("POST", "/large-osv/querybatch", new string('a', 2048),
            headers: new() { ["Transfer-Encoding"] = "chunked" });
        var options = Settings("/unused");
        options.Value.Intelligence.OsvBaseUrl = _wireMock.Url("/osv/");
        options.Value.Intelligence.OsvPackages["example"] = new() { Ecosystem = "npm", Name = "example" };
        using var http = new FeedHttpClient(new HttpClient(), options, TimeProvider.System);
        var feed = new OsvFeed(http, options, TimeProvider.System);
        InstalledApp[] apps =
            [new("a", "Example", "1.0"), new("b", "Example", "1.0"), new("c", "Example", "2.0"),
             new("local", "Example", "/private/path")];

        var result = await feed.QueryAsync(apps, null);
        Assert.True(result.IsComplete);
        Assert.Equal(new[] { "a", "b" }, result.Findings.Select(finding => finding.AppId));
        Assert.All(result.Findings, finding =>
        {
            Assert.Equal("CVE-2025-1234", finding.VulnerabilityId);
            Assert.Equal("1.1", finding.RecommendedVersion);
            Assert.Equal(FindingSeverity.High, finding.Severity);
        });

        options.Value.Intelligence.OsvBaseUrl = _wireMock.Url("/large-osv/");
        await Assert.ThrowsAsync<InvalidDataException>(() => feed.QueryAsync(apps, null));
    }

    private IOptions<ThreatInventoryOptions> Settings(string path) => Options.Create(new ThreatInventoryOptions
    {
        Intelligence = new()
        {
            MozillaUrl = _wireMock.Url(path), ChromeUrl = _wireMock.Url(path), EndOfLifeUrl = _wireMock.Url(path),
            KevUrl = _wireMock.Url(path), MaxResponseBytes = 1024
        }
    });

    [Fact]
    public async Task OsvReportsConfirmedMatchesBeyondTheAdvisoryDetailBudget()
    {
        const string path = "/osv-over-budget";
        var ids = Enumerable.Range(1, 129).Select(index => new { id = $"TEST-{index}" }).ToArray();
        var response = System.Text.Json.JsonSerializer.Serialize(new { results = new[] { new { vulns = ids } } });
        await _wireMock.StubAsync("POST", path + "/querybatch", response);
        await _wireMock.StubAsync("GET", path + "/vulns/TEST-[0-9]+",
            """{"id":"{{request.pathSegments.[2]}}","published":"2025-01-01"}""", matchPattern: true);
        var options = Settings("/unused");
        options.Value.Intelligence.MaxResponseBytes = 8192;
        options.Value.Intelligence.OsvBaseUrl = _wireMock.Url(path + "/");
        options.Value.Intelligence.OsvPackages["example"] = new() { Ecosystem = "npm", Name = "example" };
        using var http = new FeedHttpClient(new HttpClient(), options, TimeProvider.System);

        var result = await new OsvFeed(http, options, TimeProvider.System).QueryAsync([new("a", "Example", "1.0")], null);

        Assert.False(result.IsComplete);
        Assert.Equal(129, result.Findings.Count);
        Assert.Equal("a", Assert.Single(Assert.IsAssignableFrom<IReadOnlySet<string>>(result.IncompleteAppIds)));
        var overflow = Assert.Single(result.Findings, finding => finding.VulnerabilityId == "TEST-129");
        Assert.NotNull(result.Findings.First().Freshness?.PublishedAtUtc);
        Assert.Null(overflow.RecommendedVersion);
        Assert.Null(overflow.Freshness?.PublishedAtUtc);
        Assert.Equal(FindingSeverity.Medium, overflow.Severity);
    }

    [Fact]
    public async Task OsvRetrievesAdvisoriesWithColonsAndRejectsDotSegments()
    {
        const string path = "/osv-distro";
        await _wireMock.StubAsync("POST", path + "/querybatch", """
            {"results":[{"vulns":[{"id":"ALSA-2025:1234"},{"id":".."}]}]}
            """);
        await _wireMock.StubAsync("GET", path + "/vulns/ALSA-2025%3A1234", """{"id":"ALSA-2025:1234"}""");
        var options = Settings("/unused");
        options.Value.Intelligence.OsvBaseUrl = _wireMock.Url(path + "/");
        options.Value.Intelligence.OsvPackages["example"] = new() { Ecosystem = "AlmaLinux:9", Name = "example" };
        using var http = new FeedHttpClient(new HttpClient(), options, TimeProvider.System);
        var result = await new OsvFeed(http, options, TimeProvider.System).QueryAsync([new("a", "Example", "1.0")], null);

        Assert.False(result.IsComplete);
        Assert.Equal("ALSA-2025:1234", Assert.Single(result.Findings).VulnerabilityId);
    }

    [Fact]
    public async Task OsvKeepsBundledUpstreamCvesAsReferencesOnOneFinding()
    {
        await _wireMock.StubAsync("POST", "/osv-upstream/querybatch", """{"results":[{"vulns":[{"id":"DISTRO-1"}]}]}""");
        await _wireMock.StubAsync("GET", "/osv-upstream/vulns/DISTRO-1",
            """{"id":"DISTRO-1","aliases":["CVE-2025-3456"],"upstream":["CVE-2025-1234","CVE-2025-2345"]}""");
        var options = Settings("/unused");
        options.Value.Intelligence.OsvBaseUrl = _wireMock.Url("/osv-upstream/");
        options.Value.Intelligence.OsvPackages["example"] = new() { Ecosystem = "npm", Name = "example" };
        using var http = new FeedHttpClient(new HttpClient(), options, TimeProvider.System);
        var result = await new OsvFeed(http, options, TimeProvider.System).QueryAsync([new("a", "Example", "1.0")], null);

        var finding = Assert.Single(result.Findings);
        Assert.Equal("DISTRO-1", finding.VulnerabilityId);
        Assert.Equal("intel:Vulnerability:DISTRO-1:a", finding.Id);
        Assert.Equal(new[] { "CVE-2025-3456", "CVE-2025-1234", "CVE-2025-2345" }, finding.CveAliases);
    }

    [Theory]
    [InlineData("v2", "CVSS_V2", "AV:N/AC:L/Au:N/C:C/I:C/A:C", FindingSeverity.Critical)]
    [InlineData("v3", "CVSS_V3", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", FindingSeverity.Critical)]
    [InlineData("v4", "CVSS_V4", "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H", FindingSeverity.Critical)]
    [InlineData("invalid", "CVSS_V3", "CVSS:3.1/AV:BROKEN", FindingSeverity.Medium)]
    public async Task OsvUsesStandardCvssSeverity(string sample, string type, string vector, FindingSeverity expected)
    {
        var path = "/osv-severity-" + sample;
        await _wireMock.StubAsync("POST", path + "/querybatch", """{"results":[{"vulns":[{"id":"ADV-1"}]}]}""");
        await _wireMock.StubAsync("GET", path + "/vulns/ADV-1",
            $$"""{"id":"ADV-1","severity":[{"type":"{{type}}","score":"{{vector}}"}]}""");
        var options = Settings("/unused");
        options.Value.Intelligence.OsvBaseUrl = _wireMock.Url(path + "/");
        options.Value.Intelligence.OsvPackages["example"] = new() { Ecosystem = "npm", Name = "example" };
        using var http = new FeedHttpClient(new HttpClient(), options, TimeProvider.System);
        var result = await new OsvFeed(http, options, TimeProvider.System).QueryAsync([new("a", "Example", "1.0")], null);
        Assert.Equal(expected, Assert.Single(result.Findings).Severity);
    }

    private static IIntelligenceFeed Feed(string name, FeedHttpClient http, IOptions<ThreatInventoryOptions> options) =>
        name switch
        {
            "mozilla" => new MozillaReleaseFeed(http, options),
            "chrome" => new ChromeReleaseFeed(http, options),
            "eol" => new EndOfLifeFeed(http, options, TimeProvider.System),
            "kev" => new KevFeed(http, options),
            _ => throw new ArgumentException("Unknown adapter.", nameof(name))
        };

    public sealed class WireMock : IAsyncLifetime
    {
        private readonly string? _externalUrl = Environment.GetEnvironmentVariable("THREATINVENTORY_TEST_WIREMOCK_URL");
        private readonly HttpClient _admin = new();
        private IContainer? _container;

        public string Url(string path) => _externalUrl is not null
            ? new Uri(new Uri(_externalUrl), path).AbsoluteUri
            : new UriBuilder("http", _container!.Hostname, _container.GetMappedPublicPort(8080), path).Uri.AbsoluteUri;

        public async Task InitializeAsync()
        {
            if (_externalUrl is not null)
                return;
            _container = new ContainerBuilder("wiremock/wiremock:3.13.1")
                .WithPortBinding(8080, assignRandomHostPort: true)
                .WithWaitStrategy(Wait.ForUnixContainer().UntilHttpRequestIsSucceeded(request =>
                    request.ForPort(8080).ForPath("/__admin/health")))
                .Build();
            using var timeout = new CancellationTokenSource(TimeSpan.FromMinutes(2));
            await _container.StartAsync(timeout.Token);
        }

        public async Task DisposeAsync()
        {
            _admin.Dispose();
            if (_container is not null)
                await _container.DisposeAsync();
        }

        public async Task StubAsync(string method, string url, string body, int status = 200, int priority = 5,
            Dictionary<string, string>? headers = null, Dictionary<string, object>? requestHeaders = null,
            bool matchPattern = false)
        {
            using var response = await _admin.PostAsJsonAsync(Url("/__admin/mappings"), new
            {
                priority,
                request = new { method, url = matchPattern ? null : url, urlPattern = matchPattern ? url : null,
                    headers = requestHeaders ?? [] },
                response = new { status, body, headers = headers ?? [],
                    transformers = matchPattern ? new[] { "response-template" } : Array.Empty<string>() }
            });
            response.EnsureSuccessStatusCode();
        }
    }
}
