using System.Buffers.Binary;
using System.Diagnostics;
using System.IO.Pipes;
using System.Net.Sockets;
using System.Security.Principal;
using System.Text.Json;
using ThreatInventory.Core.Models;
using ThreatInventory.Core.Secrets;
using ThreatInventory.Core.State;
using Xunit;

namespace ThreatInventory.E2ETests;

public sealed class CliControlE2ETests
{
    [Fact]
    public async Task CliRetainsCompletedScanAfterServiceStopsReturningIt()
    {
        if (!OperatingSystem.IsLinux())
            return;

        var directory = Directory.CreateTempSubdirectory("threatinv-progress-");
        var path = Path.Combine(directory.FullName, "control.sock");
        var discoveryId = Guid.NewGuid();
        var intelId = Guid.NewGuid();
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(15));
        var token = timeout.Token;
        try
        {
            using var listener = new Socket(AddressFamily.Unix, SocketType.Stream, ProtocolType.Unspecified);
            listener.Bind(new UnixDomainSocketEndPoint(path));
            File.SetUnixFileMode(path, UnixFileMode.UserRead | UnixFileMode.UserWrite);
            listener.Listen(1);
            var info = StartInfo(Path.Combine(AppContext.BaseDirectory, "threatinv"));
            foreach (var arg in new[] { "--socket", path, "scan", "--json" })
                info.ArgumentList.Add(arg);
            using var cli = Process.Start(info) ?? throw new InvalidOperationException("Could not start CLI.");
            var stdout = cli.StandardOutput.ReadToEndAsync(token);
            var stderr = cli.StandardError.ReadToEndAsync(token);
            try
            {
                await RespondAsync(new { discoveryScanId = discoveryId, intelScanId = intelId });
                var firstPoll = await RespondAsync(new[]
                {
                    Snapshot(discoveryId, "discovery", "completed"), Snapshot(intelId, "intel", "running")
                });
                Assert.Equal("scan.progress", firstPoll.GetProperty("command").GetString());
                var secondPoll = await RespondAsync(new[] { Snapshot(intelId, "intel", "completed") });
                await cli.WaitForExitAsync(token);
                var output = await stdout;
                Assert.True(cli.ExitCode == 0, output + await stderr);
                Assert.Equal(intelId, Assert.Single(secondPoll.GetProperty("scanIds").EnumerateArray()).GetGuid());
                var scans = JsonSerializer.Deserialize<JsonElement>(output).GetProperty("scans");
                Assert.Equal(new[] { discoveryId, intelId }, scans.EnumerateArray().Select(scan => scan.GetProperty("id").GetGuid()));
                Assert.All(scans.EnumerateArray(), scan => Assert.Equal("completed", scan.GetProperty("state").GetString()));
            }
            finally
            {
                if (!cli.HasExited)
                    cli.Kill(entireProcessTree: true);
            }

            async Task<JsonElement> RespondAsync(object data)
            {
                using var socket = await listener.AcceptAsync(token);
                using var stream = new NetworkStream(socket);
                var header = new byte[sizeof(int)];
                await stream.ReadExactlyAsync(header, token);
                var size = BinaryPrimitives.ReadInt32BigEndian(header);
                Assert.InRange(size, 1, 4096);
                var request = new byte[size];
                await stream.ReadExactlyAsync(request, token);
                var response = JsonSerializer.SerializeToUtf8Bytes(new { ok = true, data });
                BinaryPrimitives.WriteInt32BigEndian(header, response.Length);
                await stream.WriteAsync(header, token);
                await stream.WriteAsync(response, token);
                return JsonSerializer.Deserialize<JsonElement>(request);
            }
        }
        finally { directory.Delete(recursive: true); }

        static object Snapshot(Guid id, string target, string state) =>
            new { id, target, state, elapsedSeconds = 0, phases = Array.Empty<object>() };
    }

    [Fact]
    public async Task WorkerKeepsScanningWhenControlSocketCannotStart()
    {
        if (!OperatingSystem.IsLinux())
            return;

        var directory = Directory.CreateTempSubdirectory("threatinv-");
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(30));
        var token = timeout.Token;
        try
        {
            var socketPath = Path.Combine(directory.FullName, "control.sock");
            await File.WriteAllTextAsync(socketPath, "existing file", token);
            var info = StartInfo(Environment.GetEnvironmentVariable("DOTNET_HOST_PATH") ?? "dotnet");
            info.ArgumentList.Add(Path.Combine(AppContext.BaseDirectory, "ThreatInventory.Worker.dll"));
            info.Environment["ThreatInventory__DataDirectory"] = directory.FullName;
            info.Environment["ThreatInventory__ControlPipe__UnixSocketPath"] = socketPath;
            info.Environment["ThreatInventory__Schedule__IntelInterval"] = "00:00:00.250";
            foreach (var feed in new[] { "MozillaUrl", "ChromeUrl", "EndOfLifeUrl", "OsvBaseUrl", "KevUrl" })
                info.Environment["ThreatInventory__Intelligence__" + feed] = "http://127.0.0.1:1/";

            using var worker = Process.Start(info) ?? throw new InvalidOperationException("Could not start worker.");
            try
            {
                var logged = false;
                while (await worker.StandardOutput.ReadLineAsync(token) is { } line)
                {
                    logged = line.Contains("Local admin control could not start; continuing without the control endpoint.",
                        StringComparison.Ordinal);
                    if (logged)
                        break;
                }
                Assert.True(logged, "The worker did not report the unavailable endpoint.");

                var store = new JsonStateStore(Path.Combine(directory.FullName, "state.json"), new FilePermissionEnforcer());
                await store.SaveAsync(new ThreatInventoryState { Apps = [new("app", "CLI Fixture", "1.2")] }, token);
                while (!worker.HasExited && (await store.LoadAsync(token)).LastIntelScanUtc is null)
                    await Task.Delay(50, token);
                Assert.False(worker.HasExited, "The worker exited instead of continuing intelligence scans.");
                Assert.Equal("existing file", await File.ReadAllTextAsync(socketPath, token));
            }
            finally
            {
                if (!worker.HasExited)
                    worker.Kill(entireProcessTree: true);
                await worker.WaitForExitAsync().WaitAsync(TimeSpan.FromSeconds(10));
            }
        }
        finally
        {
            directory.Delete(recursive: true);
        }
    }

    [Fact]
    public async Task BuiltCliManagesTheWorkerOverLocalControl()
    {
        var directory = Directory.CreateTempSubdirectory("threatinv-");
        var socketPath = Path.Combine(directory.FullName, "control.sock");
        var pipeName = "ThreatInventoryTests-" + Guid.NewGuid().ToString("N");
        var statePath = Path.Combine(directory.FullName, "state.json");
        string? serviceAccount = OperatingSystem.IsWindows() ? GetWindowsAccount() : null;
        var state = new JsonStateStore(statePath, new FilePermissionEnforcer(serviceAccount));
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(90));
        var token = timeout.Token;
        var seed = new ThreatInventoryState
        {
            Apps = [new("integration-app", "CLI Fixture", "1.2") { Vendor = "Test Vendor", InstallDirectory = directory.FullName }],
            Findings = [new("test-finding", "integration-app", FindingType.Vulnerability, FindingSeverity.High)]
        };

        try
        {
            var scanRoot = directory.CreateSubdirectory("scan");
            await state.SaveAsync(seed, token);
            var workerInfo = StartInfo(Environment.GetEnvironmentVariable("DOTNET_HOST_PATH") ?? "dotnet");
            workerInfo.ArgumentList.Add(Path.Combine(AppContext.BaseDirectory, "ThreatInventory.Worker.dll"));
            workerInfo.Environment["ThreatInventory__DataDirectory"] = directory.FullName;
            workerInfo.Environment["ThreatInventory__ControlPipe__UnixSocketPath"] = socketPath;
            workerInfo.Environment["ThreatInventory__ControlPipe__PipeName"] = pipeName;
            workerInfo.Environment["ThreatInventory__Discovery__ScanRoots__0"] = scanRoot.FullName;
            workerInfo.Environment["ThreatInventory__Schedule__TriggerCooldown"] = "00:00:00.001";
            workerInfo.Environment.Remove("CREDENTIALS_DIRECTORY");
            if (serviceAccount is not null)
                workerInfo.Environment["ThreatInventory__ServiceAccount"] = serviceAccount;
            foreach (var feed in new[] { "MozillaUrl", "ChromeUrl", "EndOfLifeUrl", "OsvBaseUrl", "KevUrl" })
                workerInfo.Environment["ThreatInventory__Intelligence__" + feed] = "http://127.0.0.1:1/";

            using var worker = Process.Start(workerInfo) ?? throw new InvalidOperationException("Could not start worker.");
            var workerError = worker.StandardError.ReadToEndAsync(token);
            try
            {
                while (await worker.StandardOutput.ReadLineAsync(token) is { } line)
                    if (line.Contains("Local admin control is listening.", StringComparison.Ordinal))
                        break;
                Assert.False(worker.HasExited, worker.HasExited ? await workerError : null);
                var workerOutput = worker.StandardOutput.ReadToEndAsync(token);

                if (OperatingSystem.IsWindows())
                {
                    ThreatInventoryState discovered;
                    do
                    {
                        await Task.Delay(100, token);
                        discovered = await state.LoadAsync(token);
                    } while (discovered.LastDiscoveryScanUtc is null);
                    await state.SaveAsync(discovered with { Apps = seed.Apps, Findings = seed.Findings }, token);
                    await ReadDelayedPipeResponseAsync(pipeName, token);
                }
                if (OperatingSystem.IsLinux())
                {
                    Assert.Equal(UnixFileMode.UserRead | UnixFileMode.UserWrite, File.GetUnixFileMode(socketPath));
                    Assert.Equal(UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute,
                        File.GetUnixFileMode(directory.FullName));
                    await RejectOversizedRequestAsync(socketPath, token);
                }

                Assert.Contains("running", (await RunCliAsync(null, "status")).Output);
                Assert.Equal("running", (await RunJsonAsync("status")).GetProperty("service").GetString());
                using (var watch = StartCli("status", "--watch", "--json"))
                {
                    try
                    {
                        for (var index = 0; index < 2; index++)
                        {
                            var snapshot = await watch.StandardOutput.ReadLineAsync(token);
                            Assert.NotNull(snapshot);
                            var data = JsonSerializer.Deserialize<JsonElement>(snapshot);
                            Assert.Equal("running", data.GetProperty("service").GetString());
                            Assert.Equal(JsonValueKind.Array, data.GetProperty("activity").ValueKind);
                        }
                    }
                    finally
                    {
                        if (!watch.HasExited)
                            watch.Kill(entireProcessTree: true);
                        await watch.WaitForExitAsync(token);
                    }
                }
                if (OperatingSystem.IsLinux() && File.Exists("/usr/bin/script"))
                    await AssertPlainWatchOnDumbTerminalAsync(socketPath, token);
                if (OperatingSystem.IsLinux())
                {
                    await AssertWatchStopsWhenOutputClosesAsync("status", "--watch");
                    await AssertWatchStopsWhenOutputClosesAsync("status", "--watch", "--json");
                }
                var inventory = await RunCliAsync(null, "inventory", "--name", "fixture", "--vendor", "test", "--path", directory.FullName);
                Assert.Contains("Application", inventory.Output);
                Assert.Contains("CLI Fixture", inventory.Output);
                Assert.Equal("1.2", (await RunJsonAsync("inventory"))[0].GetProperty("installedVersion").GetString());
                Assert.Equal(0, (await RunJsonAsync("inventory", "--name", "unrelated")).GetArrayLength());
                Assert.Contains("test-finding", (await RunCliAsync(null, "findings", "--severity", "high", "--type", "cve")).Output);

                var snooze = await RunJsonAsync("snooze", "test-finding", "--reason", "maintenance", "--until", "7d");
                Assert.True(snooze.GetProperty("snoozed").GetBoolean());
                var findings = await RunJsonAsync("findings", "--status", "snoozed");
                Assert.Equal("test-finding", findings[0].GetProperty("id").GetString());
                Assert.False((await RunJsonAsync("unsnooze", "test-finding")).GetProperty("snoozed").GetBoolean());
                var isoExpiry = DateTimeOffset.UtcNow.AddDays(1).ToString("O");
                Assert.True((await RunJsonAsync("snooze", "test-finding", "--reason", "maintenance", "--until", isoExpiry))
                    .GetProperty("snoozed").GetBoolean());
                Assert.False((await RunJsonAsync("unsnooze", "test-finding")).GetProperty("snoozed").GetBoolean());

                var config = await RunJsonAsync("config");
                Assert.False(config.GetProperty("hasSmtpPassword").GetBoolean());
                var invalidToken = await RunCliAsync("invalid-token\n", "secret", "set", "--mcp-bearer-token", "--from-stdin", "--json");
                Assert.Equal(1, invalidToken.ExitCode);
                Assert.Contains("MCP bearer token", JsonSerializer.Deserialize<JsonElement>(invalidToken.Output).GetProperty("error").GetString());
                Assert.DoesNotContain("invalid-token", invalidToken.Output + invalidToken.Error);
                const string input = "smtp-fixture-password\nmcp-fixture-token-only-for-this-test\n";
                var rotation = await RunCliAsync(input, "secret", "set", "--smtp-password", "--mcp-bearer-token", "--from-stdin", "--json");
                Assert.Equal(0, rotation.ExitCode);
                Assert.Contains("updatedAtUtc", rotation.Output);
                Assert.DoesNotContain("-fixture-", rotation.Output + rotation.Error);
                config = await RunJsonAsync("config");
                Assert.True(config.GetProperty("validation").GetProperty("valid").GetBoolean());
                Assert.True(config.GetProperty("hasSmtpPassword").GetBoolean());
                Assert.True(config.GetProperty("hasMcpBearerToken").GetBoolean());
                Assert.DoesNotContain("-fixture-", config.GetRawText());
                Assert.Contains("hasMcpBearerToken", (await RunCliAsync(null, "config")).Output);

                const string fixtureNvdKey = "11111111-2222-3333-4444-555555555555";
                var nvdRotation = await RunCliAsync(fixtureNvdKey + "\n", "secret", "set", "--nvd-api-key", "--from-stdin", "--json");
                Assert.Equal(0, nvdRotation.ExitCode);
                Assert.DoesNotContain(fixtureNvdKey, nvdRotation.Output + nvdRotation.Error);
                var secrets = new FileSecretsStore(Path.Combine(directory.FullName, "secrets.dat"),
                    OperatingSystem.IsWindows() ? new DpapiSecretsProtector() :
                    OperatingSystem.IsLinux() ? new LinuxSecretsProtector() : throw new PlatformNotSupportedException(),
                    new FilePermissionEnforcer(serviceAccount));
                Assert.Equal(fixtureNvdKey, (await secrets.LoadAsync(token)).NvdApiKey);
                Assert.DoesNotContain(fixtureNvdKey, (await RunJsonAsync("config")).GetRawText());
                var cleared = await RunCliAsync(null, "secret", "set", "--clear-nvd-api-key", "--json");
                Assert.Equal(0, cleared.ExitCode);
                var newSecrets = await secrets.LoadAsync(token);
                Assert.Null(newSecrets.NvdApiKey);
                Assert.NotNull(newSecrets.McpBearerToken);

                var rejected = await RunCliAsync(null, "unsnooze", "unknown", "--json");
                Assert.Equal(1, rejected.ExitCode);
                Assert.Equal("Finding not found.", JsonSerializer.Deserialize<JsonElement>(rejected.Output).GetProperty("error").GetString());
                var missing = await RunCliAsync("", "secret", "set", "--smtp-password", "--from-stdin");
                Assert.Equal(1, missing.ExitCode);
                Assert.Contains("Missing SMTP password", missing.Error);
                var accidentalArgument = await RunCliAsync(null, "secret", "set", "--smtp-password", "never-echo-this");
                Assert.Equal(1, accidentalArgument.ExitCode);
                Assert.DoesNotContain("never-echo-this", accidentalArgument.Output + accidentalArgument.Error);

                var scan = await RunJsonAsync("scan", "--target", "intel");
                Assert.True(scan.GetProperty("intelQueued").GetBoolean());
                var completed = Assert.Single(scan.GetProperty("scans").EnumerateArray());
                Assert.Equal(scan.GetProperty("intelScanId").GetGuid(), completed.GetProperty("id").GetGuid());
                Assert.Equal("completed", completed.GetProperty("state").GetString());
                Assert.All(completed.GetProperty("phases").EnumerateArray(), phase =>
                    Assert.Contains(phase.GetProperty("state").GetString(), new[] { "completed", "skipped" }));
                if (OperatingSystem.IsLinux())
                {
                    var partial = await RunCliAsync(null, "scan");
                    Assert.Equal(0, partial.ExitCode);
                    Assert.Contains("Intelligence: completed", partial.Output);
                    Assert.Contains("Discovery: not queued — Discovery is not available on this platform.", partial.Output);
                }
                var detached = await RunJsonAsync("scan", "--target", "intel", "--no-wait");
                Assert.True(detached.GetProperty("intelQueued").GetBoolean());
                Assert.False(detached.TryGetProperty("scans", out _));
                Assert.False(workerOutput.IsCompleted);
            }
            finally
            {
                if (!worker.HasExited)
                    worker.Kill(entireProcessTree: true);
                await worker.WaitForExitAsync().WaitAsync(TimeSpan.FromSeconds(10));
            }
        }
        finally
        {
            directory.Delete(recursive: true);
        }

        async Task<JsonElement> RunJsonAsync(params string[] args)
        {
            var result = await RunCliAsync(null, [.. args, "--json"]);
            Assert.True(result.ExitCode == 0, result.Output + result.Error);
            return JsonSerializer.Deserialize<JsonElement>(result.Output);
        }

        async Task AssertWatchStopsWhenOutputClosesAsync(params string[] args)
        {
            using var watch = StartCli(args);
            try
            {
                Assert.NotNull(await watch.StandardOutput.ReadLineAsync(token));
                watch.StandardOutput.Dispose();
                await watch.WaitForExitAsync(token).WaitAsync(TimeSpan.FromSeconds(5), token);
                Assert.Equal(0, watch.ExitCode);
            }
            finally
            {
                if (!watch.HasExited)
                    watch.Kill(entireProcessTree: true);
            }
        }

        async Task<(int ExitCode, string Output, string Error)> RunCliAsync(string? stdin, params string[] args)
        {
            using var cli = StartCli(args);
            try
            {
                var stdout = cli.StandardOutput.ReadToEndAsync(token);
                var stderr = cli.StandardError.ReadToEndAsync(token);
                if (stdin is not null)
                    await cli.StandardInput.WriteAsync(stdin.AsMemory(), token);
                cli.StandardInput.Close();
                await cli.WaitForExitAsync(token);
                return (cli.ExitCode, await stdout, await stderr);
            }
            finally
            {
                if (!cli.HasExited)
                    cli.Kill(entireProcessTree: true);
            }
        }

        Process StartCli(params string[] args)
        {
            var executable = Path.Combine(AppContext.BaseDirectory, OperatingSystem.IsWindows() ? "threatinv.exe" : "threatinv");
            var info = StartInfo(executable);
            info.RedirectStandardInput = true;
            info.ArgumentList.Add(OperatingSystem.IsWindows() ? "--pipe" : "--socket");
            info.ArgumentList.Add(OperatingSystem.IsWindows() ? pipeName : socketPath);
            if (serviceAccount is not null)
                info.Environment["ThreatInventory__ServiceAccount"] = serviceAccount;
            foreach (var arg in args)
                info.ArgumentList.Add(arg);
            return Process.Start(info) ?? throw new InvalidOperationException("Could not start CLI.");
        }
    }

    private static ProcessStartInfo StartInfo(string fileName) => new(fileName)
    {
        WorkingDirectory = AppContext.BaseDirectory,
        RedirectStandardOutput = true,
        RedirectStandardError = true,
        UseShellExecute = false
    };

    private static async Task AssertPlainWatchOnDumbTerminalAsync(string socketPath, CancellationToken token)
    {
        var info = StartInfo("/usr/bin/script");
        info.RedirectStandardInput = true;
        info.Environment["TERM"] = "dumb";
        info.Environment["THREATINV_TEST_SOCKET"] = socketPath;
        foreach (var arg in new[] { "-q", "-c", "./threatinv --socket \"$THREATINV_TEST_SOCKET\" status --watch", "/dev/null" })
            info.ArgumentList.Add(arg);
        using var watch = Process.Start(info) ?? throw new InvalidOperationException("Could not start watch in a terminal.");
        try
        {
            for (var snapshots = 0; snapshots < 2;)
            {
                var line = await watch.StandardOutput.ReadLineAsync(token);
                Assert.NotNull(line);
                Assert.DoesNotContain("Refreshing", line);
                Assert.DoesNotContain("ThreatInventory status", line);
                Assert.DoesNotContain('\u001b', line);
                if (line.Contains("service", StringComparison.Ordinal))
                    snapshots++;
            }
        }
        finally
        {
            if (!watch.HasExited)
                watch.Kill(entireProcessTree: true);
            await watch.WaitForExitAsync(token);
        }
    }

    private static async Task ReadDelayedPipeResponseAsync(string pipeName, CancellationToken token)
    {
        using var pipe = new NamedPipeClientStream(".", pipeName, PipeDirection.InOut, PipeOptions.Asynchronous);
        await pipe.ConnectAsync(token);
        var request = """{"command":"status"}"""u8.ToArray();
        var header = new byte[sizeof(int)];
        BinaryPrimitives.WriteInt32BigEndian(header, request.Length);
        await pipe.WriteAsync(header, token);
        await pipe.WriteAsync(request, token);

        await Task.Delay(TimeSpan.FromMilliseconds(250), token);

        await pipe.ReadExactlyAsync(header, token);
        var size = BinaryPrimitives.ReadInt32BigEndian(header);
        Assert.InRange(size, 1, 4096);
        var response = new byte[size];
        await pipe.ReadExactlyAsync(response, token);
        using var json = JsonDocument.Parse(response);
        Assert.True(json.RootElement.GetProperty("ok").GetBoolean());
    }

    private static async Task RejectOversizedRequestAsync(string socketPath, CancellationToken token)
    {
        using var client = new Socket(AddressFamily.Unix, SocketType.Stream, ProtocolType.Unspecified);
        await client.ConnectAsync(new UnixDomainSocketEndPoint(socketPath), token);
        using var stream = new NetworkStream(client);
        var header = new byte[sizeof(int)];
        BinaryPrimitives.WriteInt32BigEndian(header, 65_537);
        await stream.WriteAsync(header, token);
        await stream.ReadExactlyAsync(header, token);
        var size = BinaryPrimitives.ReadInt32BigEndian(header);
        Assert.InRange(size, 1, 1024);
        var payload = new byte[size];
        await stream.ReadExactlyAsync(payload, token);
        using var response = JsonDocument.Parse(payload);
        Assert.False(response.RootElement.GetProperty("ok").GetBoolean());
    }

    [System.Runtime.Versioning.SupportedOSPlatform("windows")]
    private static string GetWindowsAccount()
    {
        using var identity = WindowsIdentity.GetCurrent();
        return identity.Name;
    }
}
