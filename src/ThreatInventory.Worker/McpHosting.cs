using System.Net;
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
using ThreatInventory.Core.Abstractions;
using ThreatInventory.Core.Configuration;

namespace ThreatInventory.Worker;

public static class McpHosting
{
    public static IHostBuilder ConfigureThreatInventoryMcp(this IHostBuilder builder) =>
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
                        if (mcp.ListenAddress.Equals("localhost", StringComparison.OrdinalIgnoreCase))
                            server.ListenLocalhost(mcp.Port, Http1);
                        else if (IPAddress.TryParse(mcp.ListenAddress, out var address) && IPAddress.IsLoopback(address))
                            server.Listen(address, mcp.Port, Http1);
                        else
                            throw new InvalidOperationException("MCP requires a loopback listener.");
                    });
                services.AddSingleton<McpBearerToken>();
                services.AddHostedService(provider => provider.GetRequiredService<McpBearerToken>());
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
                var maxBody = app.ApplicationServices.GetRequiredService<IOptions<ThreatInventoryOptions>>()
                    .Value.Mcp.MaxRequestBodyBytes;
                app.Use(async (context, next) =>
                {
                    if (!context.Request.Path.Equals("/mcp", StringComparison.OrdinalIgnoreCase))
                    {
                        context.Response.StatusCode = StatusCodes.Status404NotFound;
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
                    if (context.Request.ContentLength > maxBody)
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
}

internal sealed class McpBearerToken(ISecretsStore secrets, ILogger<McpBearerToken> logger) : IHostedService
{
    private const string Prefix = "Bearer ";
    private byte[]? _digest;

    public async Task StartAsync(CancellationToken cancellationToken)
    {
        try
        {
            var token = (await secrets.LoadAsync(cancellationToken)).McpBearerToken;
            if (token is { Length: >= 32 and <= 512 } &&
                token.All(c => char.IsAsciiLetterOrDigit(c) || c is '-' or '_' or '.' or '~' or '+' or '/' or '='))
            {
                _digest = Digest(token.AsSpan());
                return;
            }
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException
            or InvalidDataException or CryptographicException)
        {
        }
        logger.LogWarning("MCP bearer token is missing, invalid, or unreadable; MCP requests are disabled.");
    }

    public Task StopAsync(CancellationToken cancellationToken) => Task.CompletedTask;

    public bool Matches(HttpContext context)
    {
        var values = context.Request.Headers.Authorization;
        return _digest is { } expected && values.Count == 1 &&
            values[0] is { Length: <= 512 + 7 } value && value.StartsWith(Prefix, StringComparison.OrdinalIgnoreCase) &&
            CryptographicOperations.FixedTimeEquals(expected, Digest(value.AsSpan(Prefix.Length)));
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
