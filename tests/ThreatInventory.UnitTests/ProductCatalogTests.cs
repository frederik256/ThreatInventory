using System.IO.Compression;
using System.Net;
using System.Net.Http.Headers;
using Microsoft.Data.Sqlite;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using ThreatInventory.Core.Abstractions;
using ThreatInventory.Core.Configuration;
using ThreatInventory.Core.Intelligence;
using ThreatInventory.Core.Models;
using Xunit;

namespace ThreatInventory.UnitTests;

public sealed class ProductCatalogTests
{
    [Fact]
    public void LongProductNamesBypassPlatformSuffixBacktracking()
    {
        var input = "Example" + new string('-', 100_000) + string.Concat(Enumerable.Repeat("x64-", 10_000)) + "(x64)!";
        var normalized = FuzzyProductMatcher.Name(input);

        Assert.StartsWith("example-x64-", normalized);
        Assert.EndsWith("-x64", normalized);
        Assert.Equal("example", FuzzyProductMatcher.Name("Example (x64)"));
    }

    [Theory]
    [InlineData("Contoso Archive Sync Utility (arm64 en-US)", null, null, "archive-sync")]
    [InlineData("Utility Archive Contoso Sync x64", null, null, "archive-sync")]
    [InlineData("Contoso Photo Editing Utility", "Contoso", null, "contoso-photo-editing-utility")]
    [InlineData("Contoso Archive Sync Utility", "Other Inc.", null, null)]
    [InlineData("Studio", "Contoso LLC", null, "contoso-studio")]
    [InlineData("Studio", null, "Contoso Corporation", "contoso-studio")]
    [InlineData("Studio", null, null, null)]
    [InlineData("Studio", "Other Inc.", "Contoso", null)]
    public void ResolvesCatalogNamesWithTokenSimilarityAndPublisherGates(string name, string? vendor, string? signer,
        string? expected)
    {
        var lookup = new ProductCatalog.Lookup(
            [new("archive-sync", ["Contoso Archive Sync Utility"], "Contoso"),
             new("contoso-studio", ["Studio"], "Contoso")], []);
        Assert.Equal(expected, lookup.Resolve(new("binary", name, "1.0") { Vendor = vendor, Signer = signer }));
    }

    [Fact]
    public void MatchesGitForWindowsUsingWinGetPublisherForShortLifecycleName()
    {
        var lookup = new ProductCatalog.Lookup([new("git", ["Git"])],
            [new("Git.Git", "Git", "thegitdevelopmentcommunity"),
             new("Unrelated.Utility", "Git", "unrelated")]);
        var git = new InstalledApp("git", "Git", "2.50.0.windows.1") { Vendor = "The Git Development Community" };

        Assert.Equal("git", lookup.Resolve(git));
        Assert.Null(lookup.Resolve(git with { Vendor = null }));
        Assert.Null(lookup.Resolve(git with { Vendor = "Unrelated" }));
    }

    [Fact]
    public void PortableNodeJsMatchesTheWinGetFoundationPublisher()
    {
        var lookup = new ProductCatalog.Lookup([new("nodejs", ["Node.js"])],
            [new("OpenJS.NodeJS", "Node.js", "nodejsfoundation")]);
        var node = new InstalledApp("node", "Node.js", "20.0.0") { Vendor = "Node.js" };

        Assert.Equal("nodejs", lookup.Resolve(node));
        Assert.Equal("nodejs", lookup.Resolve(node with { Vendor = "Node.js Foundation" }));
        Assert.Null(lookup.Resolve(node with { Vendor = "Unrelated Foundation" }));
    }

    [Fact]
    public void DottedWingetPackageDoesNotInheritDotNetLifecycleOrBlockMicrosoftFindings()
    {
        var snapshot = new FeedCacheEntry(EndOfLifeFeed.FeedName, DateTimeOffset.UnixEpoch)
        {
            Payload = """
                {"result":[{"name":"dotnet","label":".NET","releases":[
                    {"name":"8","latest":{"name":"8.0.1"}},
                    {"name":"6","isEol":true,"latest":{"name":"6.0.36"}}
                ]}]}
                """u8.ToArray()
        };
        var lookup = new ProductCatalog.Lookup(EndOfLifeFeed.CatalogProducts(snapshot),
            [new("mpv.net", "mpv.net", "frankskare")]);
        var dotnet = new InstalledApp("dotnet", "Microsoft .NET", "6.0.36") { Vendor = "Microsoft Corporation" };
        var mpv = new InstalledApp("mpv", "mpv.net", "6.0.36") { Vendor = "Frank Skare" };
        var current = new[] { dotnet, mpv }.Select(app => app with { IntelligenceProductKey = lookup.Resolve(app) }).ToArray();
        Assert.Equal(["dotnet", "mpv-net"], current.Select(app => app.IntelligenceProductKey));

        var settings = Options.Create(new ThreatInventoryOptions());
        var clock = new Clock();
        using var http = new FeedHttpClient(new HttpClient(), settings, clock);
        var lifecycle = new EndOfLifeFeed(http, settings, clock).QueryResolved(current, snapshot);

        var finding = Assert.Single(lifecycle.Findings);
        Assert.Equal(dotnet.Id, finding.AppId);
        Assert.Equal(FindingType.EndOfLife, finding.Type);
        Assert.Equal("8.0.1", finding.RecommendedVersion);
    }

    [Fact]
    public void DoesNotChooseBetweenEquallyGoodCatalogMatches()
    {
        var lookup = new ProductCatalog.Lookup(
            [new("acme-utility", ["Archive Sync Utility"], "Acme"),
             new("contoso-utility", ["Archive Sync Utility"], "Contoso")], []);

        Assert.Null(lookup.Resolve(new("binary", "Archive Sync Utility", "1.0")));
        Assert.Equal("acme-utility", lookup.Resolve(new("binary", "Archive Sync Utility", "1.0") { Vendor = "Acme" }));
        Assert.Null(lookup.Resolve(new("binary", " - ", "1.0")));
    }

    [Fact]
    public async Task QueriesBulkFeedsBeforeOsvAndFuzzyMatchesOnlyCoveredProducts()
    {
        var settings = Options.Create(new ThreatInventoryOptions
        {
            Intelligence = new()
            {
                OsvPackages = { ["Acme Delta Archive Sync Utility"] = new() { Ecosystem = "npm", Name = "acme-sync" } }
            }
        });
        var time = new Clock();
        var requests = new List<string>();
        using var http = new FeedHttpClient(new HttpClient(new Handler(request =>
        {
            var host = request.RequestUri!.Host;
            requests.Add(host);
            var response = host switch
            {
                "versionhistory.googleapis.com" => """{"releases":[{"version":"131.0"}]}""",
                "product-details.mozilla.org" => """{"LATEST_FIREFOX_VERSION":"131.0"}""",
                "endoflife.date" => """
                    {"result":[{"name":"acme-delta-archive-sync-utility","publisher":"Acme",
                    "releases":[{"name":"2","latest":{"name":"2.0"}}]}]}
                    """,
                "www.cisa.gov" => """{"vulnerabilities":[]}""",
                "api.osv.dev" => """{"results":[{}]}""",
                _ => throw new InvalidOperationException(host)
            };
            return new(HttpStatusCode.OK) { Content = new StringContent(response) };
        })), settings, time);
        var catalog = new ProductCatalog(http, settings, time, NullLogger<ProductCatalog>.Instance);
        var store = new Store
        {
            State = new()
            {
                Apps = [new("sync", "Acme Delta Archive Sync", "1.0") { Vendor = "Acme" },
                        new("browser", "Browser Chrome Google", "130.0") { Vendor = "Google" },
                        new("uncovered", "Uncovered Tool", "1.0")],
                FeedCache = [new(ProductCatalog.FeedName, time.GetUtcNow())
                {
                    SourceUrl = settings.Value.Intelligence.WingetCatalogUrl,
                    Payload = """
                        [{"Id":"Google.Chrome","Name":"Google Chrome Browser","Publisher":"Google"},
                         {"Id":"Other.Uncovered","Name":"Uncovered Tool","Publisher":"Other"}]
                        """u8.ToArray()
                }]
            }
        };
        IIntelligenceFeed[] feeds = [new OsvFeed(http, settings, time), new EndOfLifeFeed(http, settings, time),
            new MozillaReleaseFeed(http, settings), new ChromeReleaseFeed(http, settings), new KevFeed(http, settings)];

        await new IntelligenceEngine(store, feeds, time, NullLogger<IntelligenceEngine>.Instance, catalog).RunAsync();

        Assert.Equal(5, requests.Count);
        Assert.Equal("api.osv.dev", requests[^1]);
        var findings = store.State.Findings.ToDictionary(finding => finding.AppId);
        Assert.Equal(2, findings.Count);
        Assert.Equal("2.0", findings["sync"].RecommendedVersion);
        Assert.Equal("131.0", findings["browser"].RecommendedVersion);
        Assert.Equal(ChromeReleaseFeed.FeedName, findings["browser"].Freshness?.FeedName);
    }

    [Fact]
    public void WinGetAloneDoesNotCreateFuzzyCandidates()
    {
        var lookup = new ProductCatalog.Lookup([], [new("Other.Uncovered", "Uncovered Tool", "Other")]);

        Assert.Equal("tool-uncovered", lookup.Resolve(new("app", "Tool Uncovered", "1.0") { Vendor = "Other" }));
    }

    [Fact]
    public void ExactWinGetProductDoesNotFuzzyMatchADifferentCoveredProduct()
    {
        var lookup = new ProductCatalog.Lookup(
            [new("visual-studio", ["Microsoft Visual Studio"], "Microsoft")],
            [new("Microsoft.VisualStudioCode", "Microsoft Visual Studio Code", "microsoft")]);

        var code = new InstalledApp("code", "Microsoft Visual Studio Code", "1.100.0") { Vendor = "Microsoft" };

        Assert.Equal("microsoft-visual-studio-code", lookup.Resolve(code));
        Assert.Equal("visual-studio", lookup.Resolve(code with { ProductName = "Visual Studio Microsoft" }));
    }

    [Fact]
    public void UnrelatedWinGetPublisherDoesNotBlockCoveredFuzzyMatch()
    {
        var lookup = new ProductCatalog.Lookup([new("archive-sync", ["Contoso Archive Sync Utility"], "Contoso")],
            [new("Fabrikam.ArchiveSync", "Contoso Archive Sync", "fabrikam")]);
        var app = new InstalledApp("app", "Contoso Archive Sync", "1.0");

        Assert.Equal("archive-sync", lookup.Resolve(app with { Vendor = "Contoso" }));
        Assert.Equal("contoso-archive-sync", lookup.Resolve(app with { Vendor = "Fabrikam" }));
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task ResolvesWrongProductRecommendationAfterWinGetCorrectsMatchUnlessLegacy(bool legacy)
    {
        var settings = Options.Create(new ThreatInventoryOptions());
        var time = new Clock();
        using var http = new FeedHttpClient(new HttpClient(new Handler(_ => new(HttpStatusCode.OK)
        {
            Content = new StringContent("""
                {"result":[{"name":"visual-studio","label":"Microsoft Visual Studio","publisher":"Microsoft",
                "releases":[{"name":"2","latest":{"name":"2.0"}}]}]}
                """)
        })), settings, time);
        var snapshot = new FeedCacheEntry(ProductCatalog.FeedName, time.GetUtcNow())
        {
            SourceUrl = settings.Value.Intelligence.WingetCatalogUrl, Payload = "[]"u8.ToArray()
        };
        var store = new Store
        {
            State = new()
            {
                Apps = [new("code", "Microsoft Visual Studio Code", "1.0") { Vendor = "Microsoft" }],
                FeedCache = [snapshot]
            }
        };
        var catalog = new ProductCatalog(http, settings, time, NullLogger<ProductCatalog>.Instance);
        var engine = new IntelligenceEngine(store, [new EndOfLifeFeed(http, settings, time)], time,
            NullLogger<IntelligenceEngine>.Instance, catalog);
        await engine.RunAsync();
        var finding = Assert.Single(store.State.Findings);
        Assert.Equal("visual-studio", finding.MatchedProductKey);
        store.State = store.State with
        {
            Findings = [legacy ? finding with { MatchedProductKey = null } : finding],
            FeedCache = [snapshot with
            {
                Payload = """[{"Id":"Microsoft.VisualStudioCode","Name":"Microsoft Visual Studio Code","Publisher":"microsoft"}]"""u8.ToArray()
            }]
        };

        await engine.RunAsync();

        Assert.Equal(legacy ? FindingStatus.Active : FindingStatus.Resolved, Assert.Single(store.State.Findings).Status);
    }

    [Fact]
    public async Task KeepsOutdatedSnoozeWhenVendorListNoLongerContainsAnAliasedProduct()
    {
        var settings = Options.Create(new ThreatInventoryOptions());
        var time = new Clock();
        var response = """{"releases":[{"version":"131.0"}]}""";
        using var http = new FeedHttpClient(new HttpClient(new Handler(_ =>
            new(HttpStatusCode.OK) { Content = new StringContent(response) })), settings, time);
        var catalog = new ProductCatalog(http, settings, time, NullLogger<ProductCatalog>.Instance);
        var store = new Store
        {
            State = new()
            {
                Apps = [new("browser", "Google Chrome Browser", "130.0") { Vendor = "Google" }],
                FeedCache = [new(ProductCatalog.FeedName, time.GetUtcNow())
                {
                    SourceUrl = settings.Value.Intelligence.WingetCatalogUrl,
                    Payload = """[{"Id":"Google.Chrome","Name":"Google Chrome Browser","Publisher":"Google"}]"""u8.ToArray()
                }]
            }
        };
        var engine = new IntelligenceEngine(store, [new ChromeReleaseFeed(http, settings)], time,
            NullLogger<IntelligenceEngine>.Instance, catalog);
        await engine.RunAsync();
        var finding = Assert.Single(store.State.Findings);
        store.State = store.State with { Snoozes = [new(finding.Id, time.GetUtcNow().AddDays(1), "waiting")] };
        response = """{"releases":[]}""";

        await engine.RunAsync();

        Assert.Equal(FindingStatus.Snoozed, Assert.Single(store.State.Findings).Status);
        Assert.Equal(finding.Id, Assert.Single(store.State.Snoozes).FindingId);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task UnavailableChromeFeedDoesNotBlockResolutionForAnUnrelatedProduct(bool installChrome)
    {
        var settings = Options.Create(new ThreatInventoryOptions());
        var time = new Clock();
        using var http = new FeedHttpClient(new HttpClient(new Handler(request =>
            request.RequestUri!.Host == "endoflife.date"
                ? new(HttpStatusCode.OK)
                {
                    Content = new StringContent("""
                        {"result":[{"name":"widgetforge","releases":[{"name":"2","latest":{"name":"2.0"}}]},
                                   {"name":"chrome","releases":[{"name":"2","latest":{"name":"2.0"}}]}]}
                        """)
                }
                : new(HttpStatusCode.ServiceUnavailable))), settings, time);
        var apps = new List<InstalledApp> { new("widget", "WidgetForge", "1.0") };
        if (installChrome)
            apps.Add(new("chrome", "Google Chrome", "1.0") { Vendor = "Google" });
        var store = new Store { State = new() { Apps = apps } };
        var engine = new IntelligenceEngine(store, [new ChromeReleaseFeed(http, settings),
            new EndOfLifeFeed(http, settings, time)], time, NullLogger<IntelligenceEngine>.Instance);
        await engine.RunAsync();
        Assert.Equal(apps.Count, store.State.Findings.Count);
        Assert.All(store.State.Findings, finding => Assert.Equal(FindingStatus.Active, finding.Status));
        store.State = store.State with { Apps = apps.Select(app => app with { InstalledVersion = "2.0" }).ToArray() };

        await engine.RunAsync();

        Assert.Equal(FindingStatus.Resolved, Assert.Single(store.State.Findings, finding => finding.AppId == "widget").Status);
        if (installChrome)
            Assert.Equal(FindingStatus.Active, Assert.Single(store.State.Findings, finding => finding.AppId == "chrome").Status);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task ResolvesOldUpdateFindingWhenLifecycleFeedRetiresTheLastSupportedRelease(bool byDate)
    {
        var settings = Options.Create(new ThreatInventoryOptions());
        var time = new Clock();
        var retired = false;
        using var http = new FeedHttpClient(new HttpClient(new Handler(_ => new(HttpStatusCode.OK)
        {
            Content = new StringContent(retired
                ? byDate
                    ? """{"result":[{"name":"widgetforge","releases":[{"name":"1","eolFrom":"1969-12-31","latest":{"name":"1.1"}},{"name":"2","eolFrom":"1970-01-01","latest":{"name":"2.0"}}]}]}"""
                    : """{"result":[{"name":"widgetforge","releases":[{"name":"1","isEol":true,"latest":{"name":"1.1"}},{"name":"2","isEol":true,"latest":{"name":"2.0"}}]}]}"""
                : """{"result":[{"name":"widgetforge","releases":[{"name":"1","latest":{"name":"1.1"}},{"name":"2","latest":{"name":"2.0"}}]}]}""")
        })), settings, time);
        var store = new Store { State = new() { Apps = [new("widget", "WidgetForge", "1.0")] } };
        var engine = new IntelligenceEngine(store, [new EndOfLifeFeed(http, settings, time)], time,
            NullLogger<IntelligenceEngine>.Instance);
        await engine.RunAsync();
        Assert.Equal(FindingStatus.Active, Assert.Single(store.State.Findings).Status);
        retired = true;

        await engine.RunAsync();

        Assert.Equal(FindingStatus.Resolved, Assert.Single(store.State.Findings, item => item.Type == FindingType.Outdated).Status);
        var eol = Assert.Single(store.State.Findings, item => item.Type == FindingType.EndOfLife);
        Assert.Equal(FindingStatus.Active, eol.Status);
        Assert.Null(eol.RecommendedVersion);
    }

    [Fact]
    public async Task WingetAliasesBridgeToCachedLifecycleProductsAndOfflineFallback()
    {
        var settings = Options.Create(new ThreatInventoryOptions());
        var time = new Clock();
        var requests = 0;
        var validators = new List<string>();
        var fail = false;
        var package = WingetIndex();
        using var http = new FeedHttpClient(new HttpClient(new Handler(request =>
        {
            requests++;
            if (fail)
                return new(HttpStatusCode.ServiceUnavailable);
            if (request.Headers.IfNoneMatch.SingleOrDefault() is { } validator)
            {
                validators.Add(validator.Tag);
                return new(HttpStatusCode.NotModified);
            }
            var response = request.RequestUri!.Host == "cdn.winget.microsoft.com"
                ? new HttpResponseMessage(HttpStatusCode.OK) { Content = new ByteArrayContent(package) }
                : new HttpResponseMessage(HttpStatusCode.OK)
                {
                    Content = new StringContent("""
                        {"result":[{"name":"widgetforge","label":"Widget Forge","aliases":["Forge Utility"],
                        "releases":[{"name":"2","latest":{"name":"2.0"}},
                                    {"name":"1","isEol":true,"latest":{"name":"1.4"}}]}]}
                        """)
                };
            response.Headers.ETag = new EntityTagHeaderValue("\"catalog\"");
            return response;
        })), settings, time);
        var catalog = new ProductCatalog(http, settings, time, NullLogger<ProductCatalog>.Instance);
        var eol = new EndOfLifeFeed(http, settings, time);
        var app = new InstalledApp("binary", "Studio Tools (x64)", "1.0") { Signer = "Contoso Inc." };
        var store = new Store { State = new() { Apps = [app] } };
        await new IntelligenceEngine(store, [eol], time, NullLogger<IntelligenceEngine>.Instance, catalog).RunAsync();

        var snapshot = Assert.Single(store.State.FeedCache, cache => cache.FeedName == EndOfLifeFeed.FeedName);
        var cache = Assert.Single(store.State.FeedCache, cache => cache.FeedName == ProductCatalog.FeedName);
        var (entries, same) = await catalog.RefreshAsync(cache, CancellationToken.None);
        var lookup = catalog.Build(EndOfLifeFeed.CatalogProducts(snapshot), entries);
        Assert.Equal("widgetforge", lookup.Resolve(app));
        Assert.Equal("widgetforge", lookup.Resolve(app with { ProductName = "Forge Utility" }));
        Assert.Null(lookup.Resolve(app with { Signer = null }));
        Assert.Null(lookup.Resolve(app with { Vendor = "Other" }));
        var finding = Assert.Single(store.State.Findings, finding => finding.Type == FindingType.EndOfLife);
        Assert.Equal(app.Id, finding.AppId);
        Assert.Equal(FindingType.EndOfLife, finding.Type);
        Assert.Equal("2.0", finding.RecommendedVersion);
        Assert.Equal("2.0", Assert.Single(store.State.Findings, finding => finding.Type == FindingType.Outdated)
            .RecommendedVersion);
        Assert.Same(cache, same);
        Assert.Equal(2, requests);

        time.Advance(TimeSpan.FromDays(1));
        Assert.Same(snapshot, await eol.RefreshAsync(snapshot, CancellationToken.None));
        var (conditional, updated) = await catalog.RefreshAsync(cache, CancellationToken.None);
        Assert.Equal(entries, conditional);
        Assert.Equal(time.GetUtcNow(), updated!.RetrievedAtUtc);
        Assert.Equal(["\"catalog\"", "\"catalog\""], validators);

        fail = true;
        time.Advance(TimeSpan.FromDays(1));
        var (offline, stale) = await catalog.RefreshAsync(updated, CancellationToken.None);
        Assert.Same(updated, stale);
        Assert.Equal("widgetforge", catalog.Build(eol.CachedProducts(snapshot), offline).Resolve(app));
        var (missing, noCache) = await catalog.RefreshAsync(null, CancellationToken.None);
        Assert.Empty(missing);
        Assert.Null(noCache);
    }

    [Fact]
    public async Task MalformedWingetArchiveDoesNotPreventLifecycleNameMatching()
    {
        var settings = Options.Create(new ThreatInventoryOptions());
        using var http = new FeedHttpClient(new HttpClient(new Handler(_ =>
            new(HttpStatusCode.OK) { Content = new StringContent("not an MSIX archive") })), settings, TimeProvider.System);
        var catalog = new ProductCatalog(http, settings, TimeProvider.System, NullLogger<ProductCatalog>.Instance);

        var (packages, cache) = await catalog.RefreshAsync(null, CancellationToken.None);

        Assert.Empty(packages);
        Assert.Null(cache);
        var lookup = catalog.Build([new("example-product", ["Example App"])], packages);
        Assert.Equal("example-product", lookup.Resolve(new("binary", "Example App (x64)", "1.0")));
    }

    private static byte[] WingetIndex()
    {
        var directory = Directory.CreateTempSubdirectory("threatinventory-catalog-test-");
        try
        {
            var path = Path.Combine(directory.FullName, "index.db");
            using (var db = new SqliteConnection(new SqliteConnectionStringBuilder
                { DataSource = path, Pooling = false }.ToString()))
            {
                db.Open();
                using var sql = db.CreateCommand();
                sql.CommandText = """
                    CREATE TABLE ids (id TEXT);
                    CREATE TABLE names (name TEXT);
                    CREATE TABLE manifest (id INTEGER, name INTEGER);
                    CREATE TABLE norm_publishers (norm_publisher TEXT);
                    CREATE TABLE norm_publishers_map (manifest INTEGER, norm_publisher INTEGER);
                    INSERT INTO ids VALUES ('Contoso.WidgetForge');
                    INSERT INTO names VALUES ('Widget Forge'), ('Studio Tools');
                    INSERT INTO manifest VALUES (1, 1), (1, 2);
                    INSERT INTO norm_publishers VALUES ('contoso');
                    INSERT INTO norm_publishers_map VALUES (1, 1), (2, 1);
                    """;
                sql.ExecuteNonQuery();
            }
            using var output = new MemoryStream();
            using (var archive = new ZipArchive(output, ZipArchiveMode.Create, leaveOpen: true))
                archive.CreateEntryFromFile(path, "Public/index.db");
            return output.ToArray();
        }
        finally { directory.Delete(recursive: true); }
    }

    private sealed class Clock : TimeProvider
    {
        private DateTimeOffset _now = DateTimeOffset.UnixEpoch;
        public override DateTimeOffset GetUtcNow() => _now;
        public void Advance(TimeSpan duration) => _now += duration;
    }

    private sealed class Handler(Func<HttpRequestMessage, HttpResponseMessage> response) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken token) =>
            Task.FromResult(response(request));
    }

    private sealed class Store : IStateStore
    {
        public ThreatInventoryState State { get; set; } = new();
        public Task<ThreatInventoryState> LoadAsync(CancellationToken cancellationToken = default) => Task.FromResult(State);
        public Task UpdateAsync(Func<ThreatInventoryState, ThreatInventoryState> update,
            CancellationToken cancellationToken = default) => SaveAsync(update(State), cancellationToken);
        public Task SaveAsync(ThreatInventoryState state, CancellationToken cancellationToken = default)
        {
            State = state;
            return Task.CompletedTask;
        }
    }
}
