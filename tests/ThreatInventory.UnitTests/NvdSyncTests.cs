using System.IO.Compression;
using System.Net;
using System.Security.Cryptography;
using System.Text;
using Microsoft.Extensions.Options;
using ThreatInventory.Core.Abstractions;
using ThreatInventory.Core.Configuration;
using ThreatInventory.Core.Intelligence;
using ThreatInventory.Core.Secrets;
using Xunit;

namespace ThreatInventory.UnitTests;

public sealed class NvdSyncTests : IDisposable
{
    private const string Id = "CVE-2026-1234";
    private const string FixtureKey = "11111111-2222-3333-4444-555555555555";
    private readonly string _directory = Path.Combine(Path.GetTempPath(), "ThreatInventory-" + Guid.NewGuid().ToString("N"));

    [Theory]
    [InlineData(null, 6100)]
    [InlineData(FixtureKey, 625)]
    public async Task BootstrapsVerifiesAndUsesOnlyOptionalApiHeader(string? key, int spacing)
    {
        var clock = new TestClock();
        var fixture = new Fixture(key);
        var index = new NvdIndex(Path.Combine(_directory, "nvd.json"), new FilePermissionEnforcer());
        using var http = new FeedHttpClient(new HttpClient(fixture), Options.Create(new ThreatInventoryOptions()), clock);
        var sync = new NvdSync(http, new Secrets(key), index, clock, 2026);

        var initial = Assert.IsType<NvdSnapshot>(await sync.RefreshAsync(default));
        Assert.Equal(3, fixture.Requests);
        Assert.Equal(spacing, NvdSync.ApiSpacing(key).TotalMilliseconds);
        Assert.Equal(clock.Now, initial.Through);
        Assert.False(initial.Records[Id].Rejected);
        Assert.NotNull(initial.Records[Id].Configurations);
        Assert.Single(initial.Records);
        Assert.Single(Assert.IsType<NvdSnapshot>(await index.LoadAsync(default)).Records);
        await sync.RefreshAsync(default);
        Assert.Equal(3, fixture.Requests);

        clock.Now += TimeSpan.FromHours(2);
        fixture.Page = """{"startIndex":0,"totalResults":1,"vulnerabilities":[]}""";
        await Assert.ThrowsAsync<InvalidDataException>(() => sync.RefreshAsync(default));
        Assert.Equal(initial.Through, (await index.LoadAsync(default))?.Through);
        Assert.Null(await sync.RefreshAsync(default));

        clock.Now += TimeSpan.FromHours(2);
        fixture.Page = $$$"""
            {"startIndex":0,"totalResults":1,"vulnerabilities":[
            {"cve":{"id":"{{{Id}}}","lastModified":"2026-07-01T02:01:00","vulnStatus":"Rejected"}}]}
            """;
        var revised = Assert.IsType<NvdSnapshot>(await sync.RefreshAsync(default));
        Assert.True(revised.Records[Id].Rejected);
        Assert.Equal(clock.Now, revised.Through);
        Assert.Equal(5, fixture.Requests);
    }

    [Fact]
    public async Task BadArchiveHashDoesNotPublishOrCheckpoint()
    {
        var clock = new TestClock();
        var fixture = new Fixture(null) { CorruptHash = true };
        var index = new NvdIndex(Path.Combine(_directory, "nvd.json"), new FilePermissionEnforcer());
        using var http = new FeedHttpClient(new HttpClient(fixture), Options.Create(new ThreatInventoryOptions()), clock);
        var sync = new NvdSync(http, new Secrets(null), index, clock, 2026);
        await Assert.ThrowsAsync<InvalidDataException>(() => sync.RefreshAsync(default));
        Assert.Null(await index.LoadAsync(default));
        Assert.Equal(2, fixture.Requests);
    }

    [Theory]
    [InlineData(682_468_607L, 2, "NVD annual feed did not match its metadata")]
    [InlineData(2L * 1024 * 1024 * 1024 + 1, 1, "Invalid NVD annual feed metadata.")]
    public async Task AnnualMetadataAllowsCurrentArchiveSizeButStillBoundsAndVerifiesTheArchive(
        long declaredSize, int requests, string error)
    {
        var clock = new TestClock();
        var fixture = new Fixture(null) { DeclaredArchiveSize = declaredSize };
        var index = new NvdIndex(Path.Combine(_directory, "nvd.json"), new FilePermissionEnforcer());
        using var http = new FeedHttpClient(new HttpClient(fixture), Options.Create(new ThreatInventoryOptions()), clock);
        var sync = new NvdSync(http, new Secrets(null), index, clock, 2026);

        var exception = await Assert.ThrowsAsync<InvalidDataException>(() => sync.RefreshAsync(default));
        Assert.StartsWith(error, exception.Message);
        Assert.Equal(requests, fixture.Requests);
        Assert.Null(await index.LoadAsync(default));
    }

    public void Dispose()
    {
        if (Directory.Exists(_directory))
            Directory.Delete(_directory, recursive: true);
    }

    private sealed class TestClock : TimeProvider
    {
        internal DateTimeOffset Now = new(2026, 7, 1, 0, 0, 0, TimeSpan.Zero);
        public override DateTimeOffset GetUtcNow() => Now;
        public override long GetTimestamp() => Now.Ticks;
        public override long TimestampFrequency => TimeSpan.TicksPerSecond;
    }

    private sealed class Secrets(string? key) : ISecretsStore
    {
        public Task<ThreatInventorySecrets> LoadAsync(CancellationToken cancellationToken) =>
            Task.FromResult(new ThreatInventorySecrets { NvdApiKey = key });

        public Task SaveAsync(ThreatInventorySecrets secrets, CancellationToken cancellationToken) =>
            throw new NotSupportedException();
    }

    private sealed class Fixture(string? key) : HttpMessageHandler
    {
        private readonly byte[] _archiveJson = Encoding.UTF8.GetBytes($$$"""
            {"vulnerabilities":[
              {"cve":{"id":"{{{Id}}}","lastModified":"2026-06-30T12:00:00","descriptions":[{"value":"{{{new string('x', 80_000)}}}"}],
                "configurations":[{"nodes":[{"operator":"OR","cpeMatch":[
                  {"criteria":"cpe:2.3:a:google:chrome:*:*:*:*:*:*:*:*","vulnerable":true}]}]}]}},
              {"cve":{"id":"CVE-2026-1235","lastModified":"2026-06-30T12:00:00"}}
            ]}
            """);

        internal string Page = """{"startIndex":0,"totalResults":0,"vulnerabilities":[]}""";
        internal int Requests;
        internal bool CorruptHash;
        internal long? DeclaredArchiveSize;

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            Requests++;
            var url = Assert.IsType<Uri>(request.RequestUri);
            var headers = request.Headers.TryGetValues("apiKey", out var values) ? values.ToArray() : [];
            HttpContent content;
            if (url.Host == "services.nvd.nist.gov")
            {
                Assert.Equal(key is null ? [] : [key], headers);
                Assert.Contains("lastModStartDate=", url.Query);
                Assert.Contains("lastModEndDate=", url.Query);
                Assert.Contains("startIndex=0", url.Query);
                content = new StringContent(Page);
            }
            else
            {
                Assert.Equal("nvd.nist.gov", url.Host);
                Assert.Empty(headers);
                Assert.Contains("nvdcve-2.0-2026.", url.AbsolutePath);
                if (url.AbsolutePath.EndsWith(".meta", StringComparison.Ordinal))
                {
                    var hash = CorruptHash ? new byte[32] : SHA256.HashData(_archiveJson);
                    content = new StringContent($"size:{DeclaredArchiveSize ?? _archiveJson.Length}\nsha256:{Convert.ToHexString(hash)}\n");
                }
                else
                {
                    using var buffer = new MemoryStream();
                    using (var zip = new GZipStream(buffer, CompressionMode.Compress, leaveOpen: true))
                        zip.Write(_archiveJson);
                    content = new ByteArrayContent(buffer.ToArray());
                }
            }
            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK) { Content = content });
        }
    }
}
