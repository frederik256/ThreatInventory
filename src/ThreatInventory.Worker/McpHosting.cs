using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using System.Threading.RateLimiting;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Hosting.Server.Features;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Server.Kestrel.Core;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using ModelContextProtocol.AspNetCore;
using ThreatInventory.Core;
using ThreatInventory.Core.Abstractions;
using ThreatInventory.Core.Configuration;
using ThreatInventory.Core.Intelligence;
using ThreatInventory.Core.Secrets;

namespace ThreatInventory.Worker;

public static class McpHosting
{
    public static IHostBuilder ConfigureThreatInventoryMcp(this IHostBuilder builder) =>
        builder.ConfigureServices(services => services.AddHostedService<McpListener>());

    internal static IHostBuilder ConfigureMcpTransport(this IHostBuilder builder) =>
        builder.ConfigureWebHost(web => web.UseKestrelCore()
            .UseSetting(WebHostDefaults.PreventHostingStartupKey, "true")
            .ConfigureServices(services =>
            {
                services.AddOptions<KestrelServerOptions>()
                    .Configure<IOptions<ThreatInventoryOptions>>((server, options) =>
                    {
                        var mcp = options.Value.Mcp;
                        server.AddServerHeader = false;
                        server.Limits.MaxConcurrentConnections = mcp.MaxConcurrentConnections;
                        server.Limits.MaxRequestBodySize = mcp.MaxRequestBodyBytes;
                        server.Limits.MaxRequestHeadersTotalSize = 8 * 1024;
                        server.Limits.MaxRequestHeaderCount = 32;
                        server.Limits.MaxRequestLineSize = 2 * 1024;
                        server.Limits.RequestHeadersTimeout = TimeSpan.FromSeconds(5);
                        server.Limits.KeepAliveTimeout = TimeSpan.FromSeconds(5);
                        server.Limits.MinRequestBodyDataRate = new MinDataRate(1024, TimeSpan.FromSeconds(3));
                        IPAddress.TryParse(mcp.ListenAddress, out var address);
                        if (mcp.EnableNetBirdOverlay)
                        {
                            if (!McpNetwork.IsOverlayAddress(address))
                                throw new InvalidOperationException("MCP requires a NetBird overlay address.");
                            server.Listen(address!, mcp.Port, Http1);
                        }
                        else if (string.Equals(mcp.ListenAddress, "localhost", StringComparison.OrdinalIgnoreCase))
                            server.ListenLocalhost(mcp.Port, Http1);
                        else if (address is not null && IPAddress.IsLoopback(address))
                            server.Listen(address, mcp.Port, Http1);
                        else
                            throw new InvalidOperationException("MCP requires a loopback listener.");
                    });
                services.AddRouting();
                services.AddRateLimiter(_ => { });
                services.AddOptions<Microsoft.AspNetCore.RateLimiting.RateLimiterOptions>()
                    .Configure<IOptions<ThreatInventoryOptions>>((limiter, options) =>
                    {
                        limiter.RejectionStatusCode = StatusCodes.Status429TooManyRequests;
                        limiter.GlobalLimiter = PartitionedRateLimiter.Create<HttpContext, string>(_ =>
                            RateLimitPartition.GetFixedWindowLimiter("mcp", _ => new FixedWindowRateLimiterOptions
                            {
                                PermitLimit = options.Value.Mcp.RequestsPerMinutePerToken,
                                Window = TimeSpan.FromMinutes(1),
                                QueueLimit = 0
                            }));
                    });
                services.AddMcpServer(options =>
                    options.ServerInfo = new() { Name = "ThreatInventory", Version = "1.0.0" })
                    .WithHttpTransport(options => options.SessionMode = HttpServerSessionMode.Stateless)
                    .WithTools<McpUpdateTools>();
            })
            .Configure(app =>
            {
                if (app.ServerFeatures.Get<IServerAddressesFeature>() is { } addresses)
                {
                    addresses.Addresses.Clear();
                    addresses.PreferHostingUrls = false;
                }

                var token = app.ApplicationServices.GetRequiredService<McpBearerToken>();
                var mcp = app.ApplicationServices.GetRequiredService<IOptions<ThreatInventoryOptions>>().Value.Mcp;
                app.Use(async (context, next) =>
                {
                    if (!context.Request.Path.Equals("/mcp", StringComparison.OrdinalIgnoreCase))
                    {
                        context.Response.StatusCode = StatusCodes.Status404NotFound;
                        return;
                    }
                    if (!IsAllowedSource(mcp, context.Connection.RemoteIpAddress))
                    {
                        context.Response.StatusCode = StatusCodes.Status403Forbidden;
                        return;
                    }
                    if (context.Request.Headers.ContainsKey("Origin"))
                    {
                        context.Response.StatusCode = StatusCodes.Status403Forbidden;
                        return;
                    }
                    if (!token.Matches(context))
                    {
                        context.Response.Headers.WWWAuthenticate = "Bearer";
                        context.Response.StatusCode = StatusCodes.Status401Unauthorized;
                        return;
                    }
                    if (context.Request.ContentLength > mcp.MaxRequestBodyBytes)
                    {
                        context.Response.StatusCode = StatusCodes.Status413PayloadTooLarge;
                        return;
                    }
                    await next(context);
                });
                app.UseRouting();
                app.UseRateLimiter();
                app.UseEndpoints(endpoints => endpoints.MapMcp("/mcp"));
            }));

    private static void Http1(ListenOptions listener) => listener.Protocols = HttpProtocols.Http1;

    internal static bool IsAllowedSource(McpOptions options, IPAddress? address) =>
        !options.EnableNetBirdOverlay || McpNetwork.IsOverlayAddress(address);
}

internal sealed class McpListener(ISecretsStore secrets, IStateStore state, IOptions<ThreatInventoryOptions> options,
    TimeProvider clock, IIntelligenceScanTrigger intelligence, IDiscoveryScanTrigger discovery,
    ILoggerFactory loggerFactory, ILogger<McpListener> logger) : IHostedService, IDisposable
{
    private IHost? _listener;

    public async Task StartAsync(CancellationToken cancellationToken)
    {
        McpBearerToken? token = null;
        try
        {
            token = McpBearerToken.Create((await secrets.LoadAsync(cancellationToken)).McpBearerToken);
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException
            or InvalidDataException or CryptographicException)
        {
        }
        if (token is null)
        {
            logger.LogWarning("MCP bearer token is missing, invalid, or unreadable; no MCP listener was started.");
            return;
        }

        var mcp = options.Value.Mcp;
        if (mcp.EnableNetBirdOverlay &&
            (!IPAddress.TryParse(mcp.ListenAddress, out var address) || !McpNetwork.IsLocalOverlayAddress(address)))
        {
            logger.LogError("MCP could not start because the configured NetBird address is not assigned to a local interface. Monitoring will continue without MCP; restart the worker after NetBird connects.");
            return;
        }

        var listener = new HostBuilder()
            .ConfigureMcpTransport()
            .ConfigureServices(services =>
            {
                services.AddSingleton<IHostLifetime, ListenerLifetime>();
                services.AddSingleton(token);
                services.AddSingleton(options);
                services.AddSingleton(state);
                services.AddSingleton(clock);
                services.AddSingleton(intelligence);
                services.AddSingleton(discovery);
                services.AddSingleton(loggerFactory);
            })
            .Build();
        try
        {
            await listener.StartAsync(cancellationToken);
            _listener = listener;
        }
        catch (Exception exception) when (exception is IOException or SocketException or UnauthorizedAccessException)
        {
            logger.LogWarning("Could not bind the MCP listener; monitoring will continue without MCP.");
        }
        finally
        {
            if (_listener is null)
                listener.Dispose();
        }
    }

    public Task StopAsync(CancellationToken cancellationToken) =>
        _listener?.StopAsync(cancellationToken) ?? Task.CompletedTask;

    public void Dispose() => _listener?.Dispose();

    private sealed class ListenerLifetime : IHostLifetime
    {
        public Task WaitForStartAsync(CancellationToken cancellationToken) => Task.CompletedTask;
        public Task StopAsync(CancellationToken cancellationToken) => Task.CompletedTask;
    }
}

internal sealed class McpBearerToken
{
    private const string Prefix = "Bearer ";
    private readonly byte[] _digest;

    private McpBearerToken(byte[] digest) => _digest = digest;

    public static McpBearerToken? Create(string? token) => token is not null && McpBearerTokenFormat.IsValid(token)
            ? new(Digest(token.AsSpan())) : null;

    public bool Matches(HttpContext context)
    {
        var values = context.Request.Headers.Authorization;
        return values.Count == 1 &&
            values[0] is { Length: <= McpBearerTokenFormat.MaxLength + 7 } value &&
            value.StartsWith(Prefix, StringComparison.OrdinalIgnoreCase) &&
            CryptographicOperations.FixedTimeEquals(_digest, Digest(value.AsSpan(Prefix.Length)));
    }

    private static byte[] Digest(ReadOnlySpan<char> token)
    {
        Span<byte> bytes = stackalloc byte[Encoding.UTF8.GetMaxByteCount(token.Length)];
        var written = Encoding.UTF8.GetBytes(token, bytes);
        var digest = SHA256.HashData(bytes[..written]);
        CryptographicOperations.ZeroMemory(bytes);
        return digest;
    }
}
