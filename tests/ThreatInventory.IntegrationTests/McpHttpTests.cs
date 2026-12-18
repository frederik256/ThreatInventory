using System.Net;
using System.Net.Http.Headers;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Text;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Options;
using ThreatInventory.Core;
using ThreatInventory.Core.Abstractions;
using ThreatInventory.Core.Configuration;
using ThreatInventory.Core.Intelligence;
using ThreatInventory.Core.Models;
using ThreatInventory.Core.Secrets;
using ThreatInventory.Worker;
using Xunit;

namespace ThreatInventory.IntegrationTests;

public sealed class McpHttpTests
{
    private const string Token = "test-token-not-used-outside-this-test";
    private const string ToolsRequest = """{"jsonrpc":"2.0","id":1,"method":"tools/list"}""";

    [Fact]
    public async Task UnassignedOverlayAddressDoesNotStartMcpOrBlockMonitoring()
    {
        var assigned = NetworkInterface.GetAllNetworkInterfaces()
            .SelectMany(network => network.GetIPProperties().UnicastAddresses)
            .Select(unicast => unicast.Address)
            .ToHashSet();
        var unassigned = Enumerable.Range(1, 254).Select(number => IPAddress.Parse($"100.127.255.{number}"))
            .First(address => !assigned.Contains(address));
        using var host = await StartAsync(overlayAddress: unassigned, reservePortOnOverlay: false);

        var listening = IPGlobalProperties.GetIPGlobalProperties().GetActiveTcpListeners();
        Assert.DoesNotContain(listening, listener => listener.Port == Port(host));
        Assert.True(host.Services.GetRequiredService<MonitoringService>().Started);
    }

    [Fact]
    public async Task KestrelBindsOnlyLoopbackAndRequiresBearerAuthentication()
    {
        using var host = await StartAsync();
        using var client = CreateClient(host);
        var endpoint = client.BaseAddress!;
        var listening = IPGlobalProperties.GetIPGlobalProperties().GetActiveTcpListeners()
            .Where(listener => listener.Port == endpoint.Port);
        Assert.Equal(IPAddress.Loopback, Assert.Single(listening).Address);

        using var missing = await SendAsync(client);
        Assert.Equal(HttpStatusCode.Unauthorized, missing.StatusCode);
        Assert.Equal("Bearer", Assert.Single(missing.Headers.WwwAuthenticate).Scheme);
        using var bad = await SendAsync(client, Token + "x");
        Assert.Equal(HttpStatusCode.Unauthorized, bad.StatusCode);
        using var duplicate = await SendAsync(client, Token + ", Bearer " + Token);
        Assert.Equal(HttpStatusCode.Unauthorized, duplicate.StatusCode);
        using var origin = await SendAsync(client, Token, request =>
            request.Headers.Add("Origin", "https://browser.example"));
        Assert.Equal(HttpStatusCode.Forbidden, origin.StatusCode);

        using var good = await SendAsync(client, Token);
        Assert.Equal(HttpStatusCode.OK, good.StatusCode);
        Assert.False(good.Headers.Contains("Mcp-Session-Id"));
        Assert.False(good.Headers.Contains("Server"));
        Assert.Contains("list_updates", await good.Content.ReadAsStringAsync(), StringComparison.Ordinal);

        using var get = await client.GetAsync("mcp");
        Assert.Equal(HttpStatusCode.Unauthorized, get.StatusCode);
        using var legacy = await client.GetAsync("mcp/sse");
        Assert.Equal(HttpStatusCode.NotFound, legacy.StatusCode);
    }

    [OverlayFact]
    public async Task OverlayListenerRequiresAnOverlaySocketSourceAndBearer()
    {
        var overlayAddress = FindOverlayAddress();
        Assert.NotNull(overlayAddress);

        using var host = await StartAsync(overlayAddress: overlayAddress);
        var endpoint = new Uri($"http://{overlayAddress}:{Port(host)}");
        using var client = new HttpClient(new SocketsHttpHandler { UseProxy = false })
        {
            BaseAddress = endpoint,
            Timeout = TimeSpan.FromSeconds(10)
        };
        var listening = IPGlobalProperties.GetIPGlobalProperties().GetActiveTcpListeners()
            .Where(listener => listener.Port == endpoint.Port);
        Assert.Equal(overlayAddress, Assert.Single(listening).Address);

        using var missing = await SendAsync(client);
        Assert.Equal(HttpStatusCode.Unauthorized, missing.StatusCode);
        using var good = await SendAsync(client, Token, request => request.Headers.Add("X-Forwarded-For", "192.0.2.1"));
        Assert.Equal(HttpStatusCode.OK, good.StatusCode);

        if (OperatingSystem.IsLinux())
        {
            using var otherSource = new HttpClient(new SocketsHttpHandler
            {
                UseProxy = false,
                ConnectCallback = async (context, cancellationToken) =>
                {
                    var socket = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
                    try
                    {
                        socket.Bind(new IPEndPoint(IPAddress.Loopback, 0));
                        await socket.ConnectAsync(overlayAddress, context.DnsEndPoint.Port, cancellationToken);
                        return new NetworkStream(socket, ownsSocket: true);
                    }
                    catch
                    {
                        socket.Dispose();
                        throw;
                    }
                }
            }) { BaseAddress = endpoint, Timeout = TimeSpan.FromSeconds(10) };
            using var forbidden = await SendAsync(otherSource, Token, request =>
                request.Headers.Add("X-Forwarded-For", overlayAddress.ToString()));
            Assert.Equal(HttpStatusCode.Forbidden, forbidden.StatusCode);
        }
    }

    private static IPAddress? FindOverlayAddress() => NetworkInterface.GetAllNetworkInterfaces()
        .SelectMany(network => network.GetIPProperties().UnicastAddresses)
        .Select(unicast => unicast.Address)
        .FirstOrDefault(McpNetwork.IsOverlayAddress);

    private sealed class OverlayFactAttribute : FactAttribute
    {
        public OverlayFactAttribute()
        {
            if (FindOverlayAddress() is null)
                Skip = "An assigned overlay IPv4 address is required.";
        }
    }

    [Fact]
    public async Task MissingTokenDoesNotStartAListenerOrBlockMonitoring()
    {
        using var host = await StartAsync(token: null);
        using var probe = new TcpListener(IPAddress.Loopback, Port(host));
        probe.Start();
        Assert.True(host.Services.GetRequiredService<MonitoringService>().Started);
    }

    [Fact]
    public async Task OccupiedMcpPortDoesNotBlockMonitoring()
    {
        using var occupied = new TcpListener(IPAddress.Loopback, 0);
        occupied.Start();
        using var host = await StartAsync(port: ((IPEndPoint)occupied.LocalEndpoint).Port);
        Assert.True(host.Services.GetRequiredService<MonitoringService>().Started);
    }

    [Fact]
    public async Task RateLimitIsSharedByAuthenticatedConnectionsAndDoesNotQueue()
    {
        using var host = await StartAsync(requestsPerMinute: 1);
        using var first = CreateClient(host);
        using var second = CreateClient(host);
        using var denied = await SendAsync(first, "wrong");
        Assert.Equal(HttpStatusCode.Unauthorized, denied.StatusCode);
        using var allowed = await SendAsync(first, Token);
        Assert.Equal(HttpStatusCode.OK, allowed.StatusCode);
        using var throttled = await SendAsync(second, Token);
        Assert.Equal(HttpStatusCode.TooManyRequests, throttled.StatusCode);
    }

    [Fact]
    public async Task RejectsLargeBodiesAndHeaders()
    {
        using var host = await StartAsync();
        using var client = CreateClient(host);
        using var oversized = await SendAsync(client, Token, body: ToolsRequest + new string(' ', 2048));
        Assert.Equal(HttpStatusCode.RequestEntityTooLarge, oversized.StatusCode);
        using var chunked = await SendAsync(client, Token, request => request.Headers.TransferEncodingChunked = true,
            body: ToolsRequest + new string(' ', 2048));
        Assert.Equal(HttpStatusCode.RequestEntityTooLarge, chunked.StatusCode);
        using var header = await SendAsync(client, Token, request => request.Headers.Add("X-Large", new string('x', 9000)));
        Assert.Equal(HttpStatusCode.RequestHeaderFieldsTooLarge, header.StatusCode);
    }

    [Fact]
    public async Task IncompleteUnauthenticatedHeadersTimeOut()
    {
        using var host = await StartAsync();
        using var client = CreateClient(host);
        using var connection = new TcpClient();
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(9));
        await connection.ConnectAsync(client.BaseAddress!.Host, client.BaseAddress.Port, timeout.Token);
        await using var stream = connection.GetStream();
        await stream.WriteAsync("POST /mcp HTTP/1.1\r\nHost: localhost\r\n"u8.ToArray(), timeout.Token);
        using var reader = new StreamReader(stream);
        Assert.StartsWith("HTTP/1.1 408", await reader.ReadLineAsync(timeout.Token), StringComparison.Ordinal);
    }

    [Fact]
    public async Task ScanRequestsReturnAcceptanceWithoutWaitingForScan()
    {
        using var host = await StartAsync();
        using var client = CreateClient(host);
        const string trigger = """{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"trigger_scan","arguments":{"kind":"discovery"}}}""";
        using var first = await SendAsync(client, Token, body: trigger);
        Assert.Contains("\"accepted\":true", await first.Content.ReadAsStringAsync(), StringComparison.Ordinal);
        using var again = await SendAsync(client, Token, body: trigger);
        Assert.Contains("\"accepted\":false", await again.Content.ReadAsStringAsync(), StringComparison.Ordinal);
    }

    private static async Task<IHost> StartAsync(string? token = Token, int requestsPerMinute = 30, int? port = null,
        IPAddress? overlayAddress = null, bool reservePortOnOverlay = true)
    {
        if (port is null)
        {
            using var available = new TcpListener(reservePortOnOverlay ? overlayAddress ?? IPAddress.Loopback : IPAddress.Loopback, 0);
            available.Start();
            port = ((IPEndPoint)available.LocalEndpoint).Port;
        }
        var host = Host.CreateDefaultBuilder()
            .ConfigureAppConfiguration(config => config.AddInMemoryCollection(new Dictionary<string, string?>
            {
                ["urls"] = "http://0.0.0.0:0",
                ["preferHostingUrls"] = "true",
                ["Kestrel:Endpoints:Other:Url"] = "http://0.0.0.0:0"
            }))
            .ConfigureServices(services =>
            {
                services.AddSingleton(Options.Create(new ThreatInventoryOptions
                {
                    Mcp = new()
                    {
                        ListenAddress = (overlayAddress ?? IPAddress.Loopback).ToString(),
                        EnableNetBirdOverlay = overlayAddress is not null,
                        Port = port.Value,
                        MaxRequestBodyBytes = 1024,
                        RequestsPerMinutePerToken = requestsPerMinute
                    }
                }));
                services.AddSingleton<ISecretsStore>(new TestSecrets(token));
                services.AddSingleton<IStateStore, EmptyState>();
                services.AddSingleton(TimeProvider.System);
                services.AddSingleton<IIntelligenceScanTrigger, ScanTrigger>();
                services.AddSingleton<IDiscoveryScanTrigger, ScanTrigger>();
            })
            .ConfigureThreatInventoryMcp()
            .ConfigureServices(services =>
            {
                services.AddSingleton<MonitoringService>();
                services.AddHostedService(provider => provider.GetRequiredService<MonitoringService>());
            })
            .Build();
        try { await host.StartAsync(); }
        catch { host.Dispose(); throw; }
        return host;
    }

    private static int Port(IHost host) => host.Services.GetRequiredService<IOptions<ThreatInventoryOptions>>().Value.Mcp.Port;

    private static HttpClient CreateClient(IHost host) =>
        new() { BaseAddress = new($"http://127.0.0.1:{Port(host)}"), Timeout = TimeSpan.FromSeconds(10) };

    private static async Task<HttpResponseMessage> SendAsync(HttpClient client, string? token = null,
        Action<HttpRequestMessage>? configure = null, string body = ToolsRequest)
    {
        using var request = new HttpRequestMessage(HttpMethod.Post, "mcp");
        request.Headers.Accept.ParseAdd("application/json, text/event-stream");
        if (token is not null)
            request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
        request.Content = new StringContent(body, Encoding.UTF8, "application/json");
        configure?.Invoke(request);
        return await client.SendAsync(request);
    }

    private sealed class TestSecrets(string? token) : ISecretsStore
    {
        public Task<ThreatInventorySecrets> LoadAsync(CancellationToken cancellationToken = default) =>
            Task.FromResult(new ThreatInventorySecrets { McpBearerToken = token });

        public Task SaveAsync(ThreatInventorySecrets secrets, CancellationToken cancellationToken = default) =>
            throw new NotSupportedException();
    }

    private sealed class EmptyState : IStateStore
    {
        public Task<ThreatInventoryState> LoadAsync(CancellationToken cancellationToken = default) =>
            Task.FromResult(new ThreatInventoryState());

        public Task SaveAsync(ThreatInventoryState state, CancellationToken cancellationToken = default) =>
            throw new NotSupportedException();

        public Task UpdateAsync(Func<ThreatInventoryState, ThreatInventoryState> update,
            CancellationToken cancellationToken = default) => throw new NotSupportedException();
    }

    private sealed class ScanTrigger : IIntelligenceScanTrigger, IDiscoveryScanTrigger
    {
        private int _requested;
        public bool TryTrigger() => Interlocked.Exchange(ref _requested, 1) == 0;
        public bool TryQueueDiscovery() => TryTrigger();
    }

    private sealed class MonitoringService : IHostedService
    {
        public bool Started { get; private set; }

        public Task StartAsync(CancellationToken cancellationToken)
        {
            Started = true;
            return Task.CompletedTask;
        }

        public Task StopAsync(CancellationToken cancellationToken) => Task.CompletedTask;
    }
}
