using System.Net;
using System.Text.Json;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using ThreatInventory.Core.Abstractions;
using ThreatInventory.Core.Configuration;
using ThreatInventory.Core.Intelligence;
using ThreatInventory.Core.Models;
using ThreatInventory.Core.Secrets;
using Xunit;

namespace ThreatInventory.UnitTests;

public sealed class NvdIntelligenceTests : IDisposable
{
    private const string Cve = "CVE-2026-1234";
    private const string AnyChrome = "cpe:2.3:a:google:chrome:*:*:*:*:*:*:*:*";
    private readonly string _directory = Path.Combine(Path.GetTempPath(), "ThreatInventory-" + Guid.NewGuid().ToString("N"));

    [Fact]
    public async Task RetainsSnoozeOnFailedUnknownOrMissingAssessmentThenResolvesOnlyCorrectedVersion()
    {
        var clock = new TestClock();
        var options = Options.Create(new ThreatInventoryOptions { Intelligence = new() { EnableNvd = true } });
        var index = new NvdIndex(Path.Combine(_directory, "nvd.json"), new FilePermissionEnforcer());
        var fixture = new Fixture();
        using var http = new FeedHttpClient(new HttpClient(fixture), options, clock);
        var nvd = new NvdFeed(new NvdSync(http, new EmptySecrets(), index, clock), options.Value.Intelligence);
        var store = new MemoryStore(new()
        {
            Apps = [new("chrome", "Google Chrome", "120.0")
            {
                Vendor = "Google LLC", Evidence = [new(DiscoverySource.Registry, "120.0"), new(DiscoverySource.FileSystem, "119.0")]
            }]
        });
        var engine = new IntelligenceEngine(store, [new ChromeReleaseFeed(http, options), new KevFeed(http, options)],
            clock, NullLogger<IntelligenceEngine>.Instance, nvd: nvd);

        await SeedAsync(Config(AnyChrome));
        await engine.RunAsync();
        var initial = NvdFindings();
        Assert.Equal(2, initial.Length);
        Assert.All(initial, finding =>
        {
            Assert.True(finding.IsKnownExploited);
            Assert.Null(finding.RecommendedVersion);
        });
        Assert.DoesNotContain(store.State.Findings,
            finding => finding.Type == FindingType.Outdated && finding.AffectedVersion is null);

        var primary = Assert.Single(initial, finding => finding.AffectedVersion == "120.0");
        store.State = store.State with { Snoozes = [new(primary.Id, clock.Now.AddDays(1), "maintenance")] };
        clock.Now = clock.Now.AddHours(2);
        await engine.RunAsync();
        Assert.Equal(1, fixture.NvdRequests);
        Assert.Equal(FindingStatus.Snoozed, CurrentPrimary().Status);
        Assert.Equal(primary.Freshness, CurrentPrimary().Freshness);
        Assert.Single(store.State.Snoozes);

        await SeedAsync(Config("cpe:2.3:a:google:chrome:*:*:*:*:*:windows:*:*"));
        await engine.RunAsync();
        Assert.Equal(FindingStatus.Snoozed, CurrentPrimary().Status);

        await SeedAsync(null);
        await engine.RunAsync();
        Assert.Equal(FindingStatus.Snoozed, CurrentPrimary().Status);

        await SeedAsync(Config(AnyChrome, ",\"versionEndExcluding\":\"120.0\""));
        await engine.RunAsync();
        Assert.Equal(FindingStatus.Resolved, CurrentPrimary().Status);
        Assert.Equal(FindingStatus.Active, Assert.Single(NvdFindings(), finding => finding.AffectedVersion == "119.0").Status);
        Assert.Empty(store.State.Snoozes);
        Assert.DoesNotContain(store.State.Findings,
            finding => finding.Type == FindingType.Outdated && finding.AffectedVersion is null);

        Finding[] NvdFindings() => store.State.Findings.Where(finding => finding.Freshness?.FeedName == NvdFeed.FeedName).ToArray();
        Finding CurrentPrimary() => Assert.Single(NvdFindings(), finding => finding.Id == primary.Id);

        async Task SeedAsync(JsonElement? configurations)
        {
            var records = new Dictionary<string, NvdCve>();
            if (configurations is { } value)
                records.Add(Cve, new(Cve, clock.Now, false, value, 6));
            await index.SaveAsync(new(NvdIndex.Version, CpeDesktopIdentity.MappingRevision, clock.Now, clock.Now, records), default);
        }
    }

    [Fact]
    public async Task FileOnlyVersionsDoNotCreateOrResolveNvdFindings()
    {
        const string fileVersion = "119.0.0.9070";
        var clock = new TestClock();
        var settings = new ThreatInventoryOptions { Intelligence = new() { EnableNvd = true } };
        var options = Options.Create(settings);
        using var http = new FeedHttpClient(new HttpClient(new Fixture()), options, clock);
        var index = new NvdIndex(Path.Combine(_directory, "nvd.json"), new FilePermissionEnforcer());
        var nvd = new NvdFeed(new NvdSync(http, new EmptySecrets(), index, clock), settings.Intelligence);
        var app = new InstalledApp("chrome", "Google Chrome", "120.0")
        {
            Vendor = "Google LLC",
            Evidence = [new(DiscoverySource.Registry, "v120.0"),
                new(DiscoverySource.FileSystem, fileVersion) { IsFileVersion = true }]
        };
        var legacy = new InstalledApp("legacy-chrome", "Google Chrome", "120.0") { Vendor = "Google LLC" };
        var store = new MemoryStore(new() { Apps = [app, legacy] });
        var engine = new IntelligenceEngine(store, [new ChromeReleaseFeed(http, options)],
            clock, NullLogger<IntelligenceEngine>.Instance, nvd: nvd);

        await SeedAsync(AnyChrome);
        await engine.RunAsync();
        var findings = store.State.Findings.Where(finding => finding.Freshness?.FeedName == NvdFeed.FeedName).ToArray();
        Assert.Equal(2, findings.Length);
        Assert.All(findings, finding => Assert.Equal("120.0", finding.AffectedVersion));
        Assert.Contains(store.State.Findings,
            finding => finding.Type == FindingType.Outdated && finding.AffectedVersion == fileVersion);

        var old = Assert.Single(findings, finding => finding.AppId == app.Id) with
        {
            Id = FeedData.FindingKey(app.Id, FindingType.Vulnerability, NvdFeed.FeedName + ":" + Cve, fileVersion),
            AffectedVersion = fileVersion
        };
        store.State = store.State with
        {
            Findings = [.. store.State.Findings, old],
            Snoozes = [new(old.Id, clock.Now.AddDays(1), "maintenance")]
        };
        clock.Now = clock.Now.AddMinutes(10);
        await SeedAsync("cpe:2.3:a:google:chrome:120.0:*:*:*:*:*:*:*");
        await engine.RunAsync();
        var retained = Assert.Single(store.State.Findings, finding => finding.Id == old.Id);
        Assert.Equal(FindingStatus.Snoozed, retained.Status);
        Assert.Equal(old.Freshness, retained.Freshness);
        Assert.Equal(old.Id, Assert.Single(store.State.Snoozes).FindingId);

        Task SeedAsync(string criteria) => index.SaveAsync(new(NvdIndex.Version, CpeDesktopIdentity.MappingRevision,
            clock.Now, clock.Now, new() { [Cve] = new(Cve, clock.Now, false, Config(criteria), 6) }), default);
    }

    [Theory]
    [InlineData(true, null, false)]
    [InlineData(false, null, false)]
    [InlineData(true, "libreoffice", false)]
    [InlineData(true, "libreoffice-7-6-4-1", true)]
    public async Task VersionedLibreOfficeUsesLifecycleCoverageUnlessOsvMatchesOriginalKeys(
        bool releaseCovered, string? osvKey, bool osvMatches)
    {
        const string criteria = "cpe:2.3:a:libreoffice:libreoffice:7.6.4.1:*:*:*:*:*:*:*";
        var clock = new TestClock();
        var options = Options.Create(new ThreatInventoryOptions { Intelligence = new() { EnableNvd = true } });
        if (osvKey is not null)
            options.Value.Intelligence.OsvPackages.Add(osvKey, new() { Ecosystem = "Example", Name = "example" });
        var fixture = new Fixture();
        using var http = new FeedHttpClient(new HttpClient(fixture), options, clock);
        var index = new NvdIndex(Path.Combine(_directory, "nvd.json"), new FilePermissionEnforcer());
        await index.SaveAsync(new(NvdIndex.Version, CpeDesktopIdentity.MappingRevision, clock.Now, clock.Now,
            new() { [Cve] = new(Cve, clock.Now, false, Config(criteria), 6) }), default);
        var nvd = new NvdFeed(new NvdSync(http, new EmptySecrets(), index, clock), options.Value.Intelligence);
        var store = new MemoryStore(new()
        {
            Apps = [new("office", "LibreOffice 7.6.4.1", "7.6.4.1") { Vendor = "The Document Foundation" }]
        });
        var osv = new OsvFeed(http, options, clock);
        var engine = new IntelligenceEngine(store, releaseCovered ? [new EndOfLifeFeed(http, options, clock), osv] : [osv],
            clock, NullLogger<IntelligenceEngine>.Instance, nvd: nvd);

        await engine.RunAsync();
        var findings = store.State.Findings.Where(finding => finding.Freshness?.FeedName == NvdFeed.FeedName);
        Assert.Equal(osvMatches ? 1 : 0, fixture.OsvRequests);
        if (releaseCovered && !osvMatches)
            Assert.Equal("libreoffice", Assert.Single(findings).MatchedProductKey);
        else
            Assert.Empty(findings);
    }

    [Theory]
    [InlineData(false, true, false)]
    [InlineData(true, false, false)]
    [InlineData(true, true, true)]
    public async Task RequiresOptInFreshProductCoverageAndNoOsvMapping(bool enabled, bool releaseCovered, bool osv)
    {
        var clock = new TestClock();
        var settings = new ThreatInventoryOptions { Intelligence = new() { EnableNvd = enabled } };
        if (osv)
            settings.Intelligence.OsvPackages.Add("chrome", new() { Ecosystem = "Example", Name = "example" });
        var options = Options.Create(settings);
        var fixture = new Fixture();
        using var http = new FeedHttpClient(new HttpClient(fixture), options, clock);
        var index = new NvdIndex(Path.Combine(_directory, "nvd.json"), new FilePermissionEnforcer());
        await index.SaveAsync(new(NvdIndex.Version, CpeDesktopIdentity.MappingRevision, clock.Now, clock.Now,
            new() { [Cve] = new(Cve, clock.Now, false, Config(AnyChrome), 6) }), default);
        var nvd = new NvdFeed(new NvdSync(http, new EmptySecrets(), index, clock), settings.Intelligence);
        var store = new MemoryStore(new() { Apps = [new("chrome", "Google Chrome", "120.0") { Vendor = "Google LLC" }] });
        var engine = new IntelligenceEngine(store, releaseCovered ? [new ChromeReleaseFeed(http, options)] : [],
            clock, NullLogger<IntelligenceEngine>.Instance, nvd: nvd);
        await engine.RunAsync();
        Assert.Empty(store.State.Findings);
        Assert.Equal(0, fixture.NvdRequests);
        Assert.Equal(enabled, store.State.FeedCache.Any(feed => feed.FeedName == NvdFeed.FeedName));
    }

    public void Dispose()
    {
        if (Directory.Exists(_directory))
            Directory.Delete(_directory, recursive: true);
    }

    private static JsonElement Config(string criteria, string extra = "")
    {
        using var doc = JsonDocument.Parse($$$"""
            [{"nodes":[{"operator":"OR","cpeMatch":[{"criteria":"{{{criteria}}}","vulnerable":true{{{extra}}}}]}]}]
            """);
        return doc.RootElement.Clone();
    }

    private sealed class Fixture : HttpMessageHandler
    {
        internal int NvdRequests;
        internal int OsvRequests;

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            if (request.RequestUri?.Host == "api.osv.dev")
                Interlocked.Increment(ref OsvRequests);
            var body = request.RequestUri?.Host switch
            {
                "api.osv.dev" => """{"results":[{}]}""",
                "versionhistory.googleapis.com" => """{"releases":[{"version":"120.0"}]}""",
                "endoflife.date" => """{"result":[{"name":"libreoffice","label":"LibreOffice","aliases":[],"releases":[]}]}""",
                "www.cisa.gov" => $$"""{"vulnerabilities":[{"cveID":"{{Cve}}"}]}""",
                _ => null
            };
            if (body is null)
            {
                Assert.Equal("services.nvd.nist.gov", request.RequestUri?.Host);
                Assert.False(request.Headers.Contains("apiKey"));
                Interlocked.Increment(ref NvdRequests);
                return Task.FromResult(new HttpResponseMessage(HttpStatusCode.ServiceUnavailable));
            }
            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent(body) });
        }
    }

    private sealed class TestClock : TimeProvider
    {
        internal DateTimeOffset Now = new(2026, 7, 1, 0, 0, 0, TimeSpan.Zero);
        public override DateTimeOffset GetUtcNow() => Now;
    }

    private sealed class EmptySecrets : ISecretsStore
    {
        public Task<ThreatInventorySecrets> LoadAsync(CancellationToken cancellationToken) =>
            Task.FromResult(new ThreatInventorySecrets());

        public Task SaveAsync(ThreatInventorySecrets secrets, CancellationToken cancellationToken) =>
            throw new NotSupportedException();
    }

    private sealed class MemoryStore(ThreatInventoryState state) : IStateStore
    {
        internal ThreatInventoryState State { get; set; } = state;
        public Task<ThreatInventoryState> LoadAsync(CancellationToken cancellationToken) => Task.FromResult(State);
        public Task SaveAsync(ThreatInventoryState value, CancellationToken cancellationToken)
        {
            State = value;
            return Task.CompletedTask;
        }
        public Task UpdateAsync(Func<ThreatInventoryState, ThreatInventoryState> update, CancellationToken cancellationToken) =>
            SaveAsync(update(State), cancellationToken);
    }
}
