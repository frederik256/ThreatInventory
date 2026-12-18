using System.Diagnostics;
using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using ModelContextProtocol.Client;
using ModelContextProtocol.Protocol;
using ThreatInventory.Core.Models;
using ThreatInventory.Core.Secrets;
using ThreatInventory.Core.State;
using Xunit;

namespace ThreatInventory.E2ETests;

public sealed class WorkerMcpTests
{
    [Fact]
    public async Task OfficialClientSeesOnlyActionableUpdatesAndCanSnoozeOne()
    {
        var data = Directory.CreateTempSubdirectory("ThreatInventory.Mcp.");
        try
        {
            var token = Convert.ToHexString(RandomNumberGenerator.GetBytes(32));
            var permissions = new FilePermissionEnforcer(null);
            var state = new JsonStateStore(Path.Combine(data.FullName, "state.json"), permissions);
            var secrets = new FileSecretsStore(Path.Combine(data.FullName, "secrets.dat"),
                OperatingSystem.IsWindows() ? new DpapiSecretsProtector() :
                OperatingSystem.IsLinux() ? new LinuxSecretsProtector() : throw new PlatformNotSupportedException(),
                permissions);
            await secrets.SaveAsync(new() { McpBearerToken = token });
            await state.SaveAsync(new()
            {
                Apps = [
                    new("private-app-id", "Node.js", "1.0")
                    {
                        Vendor = "internal-vendor",
                        InstallDirectory = @"C:\Users\private-user\secret-app",
                        Evidence = [new(DiscoverySource.Registry, "1.0") { Location = @"HKLM\private-registry-key" }]
                    },
                    new("inventory-only", "Inventory Only App", "2.0"),
                    new("metadata-leak", @"C:\Users\private-user\misleading.exe", @"\\private-host.internal\file"),
                    new("hostname-in-metadata", $"Editor ({Environment.MachineName}.example.com)", "3.0"),
                    new("rocket-chat", "Rocket.Chat", "4.0"),
                    new("sql-server", "SQL Server", "17.0.5075.4 CU11+GDR")
                ],
                Findings = [
                    new("private-internal-id", "private-app-id", FindingType.Vulnerability, FindingSeverity.High)
                    {
                        RecommendedVersion = "1.1",
                        IsKnownExploited = true,
                        CveAliases = ["CVE-2025-12345"],
                        AdvisoryUrl = new("https://osv.dev/vulnerability/CVE-2025-12345?host=private-host.internal"),
                        Freshness = new("osv", DateTimeOffset.UtcNow)
                    },
                    new("resolved-finding", "inventory-only", FindingType.Outdated, FindingSeverity.Low)
                    {
                        Status = FindingStatus.Resolved
                    },
                    new("untrusted-metadata", "metadata-leak", FindingType.EndOfLife, FindingSeverity.Medium)
                    {
                        AdvisoryUrl = new("https://private-host.internal/secret-advisory"),
                        Freshness = new("private-host.internal", DateTimeOffset.UtcNow)
                    },
                    new("hostname-finding", "hostname-in-metadata", FindingType.Outdated, FindingSeverity.Low),
                    new("rocket-chat-finding", "rocket-chat", FindingType.Outdated, FindingSeverity.Medium),
                    new("sql-server-finding", "sql-server", FindingType.EndOfLife, FindingSeverity.Medium)
                    {
                        RecommendedVersion = "17.0.5080.1 CU12+GDR"
                    }
                ]
            });

            int port;
            using (var listener = new TcpListener(IPAddress.Loopback, 0))
            {
                listener.Start();
                port = ((IPEndPoint)listener.LocalEndpoint).Port;
            }
            var startInfo = new ProcessStartInfo
            {
                FileName = Environment.GetEnvironmentVariable("DOTNET_HOST_PATH") ?? "dotnet",
                WorkingDirectory = AppContext.BaseDirectory,
                RedirectStandardOutput = true,
                UseShellExecute = false
            };
            startInfo.ArgumentList.Add(Path.Combine(AppContext.BaseDirectory, "ThreatInventory.Worker.dll"));
            startInfo.Environment.Remove("CREDENTIALS_DIRECTORY");
            if (OperatingSystem.IsLinux())
                startInfo.Environment["TZ"] = "Pacific/Honolulu";
            startInfo.Environment["ThreatInventory__DataDirectory"] = data.FullName;
            startInfo.Environment["ThreatInventory__Discovery__ScanRoots__0"] = data.FullName;
            startInfo.Environment["ThreatInventory__Mcp__Port"] = port.ToString();
            foreach (var feed in new[] { "ChromeUrl", "MozillaUrl", "EndOfLifeUrl", "KevUrl", "OsvBaseUrl" })
                startInfo.Environment["ThreatInventory__Intelligence__" + feed] = $"http://127.0.0.1:{port}/disabled-feed";

            using var worker = Process.Start(startInfo) ?? throw new InvalidOperationException("Could not start worker.");
            using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(30));
            try
            {
                while (await worker.StandardOutput.ReadLineAsync(timeout.Token) is { } line)
                    if (line.Contains("Application started.", StringComparison.Ordinal))
                        break;
                Assert.False(worker.HasExited, "Worker exited before the client could connect.");

                var endpoint = new Uri($"http://127.0.0.1:{port}/mcp");
                var failure = await Record.ExceptionAsync(async () =>
                {
                    await using var denied = await McpClient.CreateAsync(Transport(endpoint, "not-the-token"),
                        cancellationToken: timeout.Token);
                });
                Assert.NotNull(failure);
                Assert.Contains("401", failure.ToString(), StringComparison.Ordinal);

                await using var client = await McpClient.CreateAsync(Transport(endpoint, token),
                    cancellationToken: timeout.Token);
                var tools = await client.ListToolsAsync(cancellationToken: timeout.Token);
                Assert.Equal(new[] { "get_update_details", "list_updates", "snooze_finding", "trigger_scan" },
                    tools.Select(tool => tool.Name).Order());

                var list = await Call("list_updates", new() { ["limit"] = 1, ["type"] = "KEV" });
                var update = list.StructuredContent!.Value.GetProperty("updates")[0];
                var id = update.GetProperty("findingId").GetString()!;
                Assert.Equal("Node.js", update.GetProperty("productName").GetString());
                Assert.Equal("1.1", update.GetProperty("recommendedVersion").GetString());
                Assert.Equal("CVE-2025-12345", update.GetProperty("cves")[0].GetString());
                Assert.Equal("https://osv.dev/vulnerability/CVE-2025-12345", update.GetProperty("advisoryUrl").GetString());

                var details = await Call("get_update_details", new() { ["findingId"] = id });
                Assert.Equal("osv", details.StructuredContent!.Value.GetProperty("freshness").GetProperty("feedName").GetString());
                var all = await Call("list_updates", new());
                var updates = all.StructuredContent!.Value.GetProperty("updates");
                Assert.Equal(5, updates.GetArrayLength());
                Assert.Contains(updates.EnumerateArray(), item => item.GetProperty("productName").GetString() == "Rocket.Chat");
                Assert.Equal(2, updates.EnumerateArray().Count(item => item.GetProperty("productName").GetString() is null));
                var sql = Assert.Single(updates.EnumerateArray(), item => item.GetProperty("productName").GetString() == "SQL Server");
                Assert.Equal("17.0.5075.4 CU11+GDR", sql.GetProperty("installedVersion").GetString());
                Assert.Equal("17.0.5080.1 CU12+GDR", sql.GetProperty("recommendedVersion").GetString());
                foreach (var response in new[] { list, details, all })
                    foreach (var sensitive in new[] { "private-", "HKLM", "Inventory Only App", "secret-app",
                        "internal-vendor", $"{Environment.MachineName}.example.com", token })
                        Assert.DoesNotContain(sensitive, response.StructuredContent!.Value.GetRawText(), StringComparison.Ordinal);

                var invalid = await Call("snooze_finding", new() { ["findingId"] = id,
                    ["untilUtc"] = DateTimeOffset.UtcNow.AddDays(31), ["reason"] = "outside the allowed window" });
                Assert.True(invalid.IsError);
                var expiry = DateTimeOffset.UtcNow.AddHours(1);
                var snoozed = await Call("snooze_finding", new() { ["findingId"] = id,
                    ["untilUtc"] = expiry.ToString("yyyy-MM-dd'T'HH:mm:ss.fffffff", CultureInfo.InvariantCulture),
                    ["reason"] = "maintenance window" });
                Assert.NotEqual(true, snoozed.IsError);
                var persisted = Assert.Single((await state.LoadAsync(timeout.Token)).Snoozes);
                Assert.Equal(new FindingSnooze("private-internal-id", expiry, "maintenance window"), persisted);
                Assert.True((await Call("get_update_details", new() { ["findingId"] = id })).IsError);
                var afterwards = await Call("list_updates", new() { ["type"] = "KEV" });
                Assert.Equal(0, afterwards.StructuredContent!.Value.GetProperty("updates").GetArrayLength());

                Task<CallToolResult> Call(string name, Dictionary<string, object?> arguments) =>
                    client.CallToolAsync(name, arguments, cancellationToken: timeout.Token).AsTask();
            }
            finally
            {
                if (!worker.HasExited)
                    worker.Kill(entireProcessTree: true);
                using var cleanup = new CancellationTokenSource(TimeSpan.FromSeconds(10));
                await worker.WaitForExitAsync(cleanup.Token);
            }
        }
        finally
        {
            data.Delete(recursive: true);
        }
    }

    private static HttpClientTransport Transport(Uri endpoint, string token) => new(new()
    {
        Endpoint = endpoint,
        TransportMode = HttpTransportMode.StreamableHttp,
        EnableStandaloneGetStream = false,
        AdditionalHeaders = new Dictionary<string, string> { ["Authorization"] = $"Bearer {token}" }
    });
}
