using System.Diagnostics;
using Xunit;

namespace ThreatInventory.E2ETests;

public sealed class WorkerProcessTests
{
    [Fact]
    public async Task WorkerStartsInASeparateProcess()
    {
        var startInfo = new ProcessStartInfo
        {
            FileName = Environment.GetEnvironmentVariable("DOTNET_HOST_PATH") ?? "dotnet",
            WorkingDirectory = AppContext.BaseDirectory,
            RedirectStandardOutput = true,
            UseShellExecute = false
        };
        startInfo.ArgumentList.Add(Path.Combine(AppContext.BaseDirectory, "ThreatInventory.Worker.dll"));
        if (OperatingSystem.IsWindows())
        {
            startInfo.Environment.Remove("ThreatInventory__ServiceAccount");
            startInfo.Environment["ThreatInventory__ControlPipe__PipeName"] = "ThreatInventorySmoke-" + Guid.NewGuid().ToString("N");
        }

        using var worker = Process.Start(startInfo) ?? throw new InvalidOperationException("Could not start the worker.");
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(30));

        try
        {
            var workerStarted = false;
            var hostStarted = false;
            var controlListening = false;
            while (await worker.StandardOutput.ReadLineAsync(timeout.Token) is { } line)
            {
                workerStarted |= line.Contains("ThreatInventory worker started.", StringComparison.Ordinal);
                hostStarted |= line.Contains("Application started.", StringComparison.Ordinal);
                controlListening |= line.Contains("Local admin control is listening.", StringComparison.Ordinal);

                if (workerStarted && hostStarted && controlListening)
                {
                    break;
                }
            }

            Assert.True(workerStarted, "The worker did not emit its startup message.");
            Assert.True(hostStarted, "The host did not report startup.");
            Assert.True(controlListening, "The worker did not start listening for local control connections.");
            Assert.False(worker.HasExited, "The worker process exited after startup.");
        }
        finally
        {
            if (!worker.HasExited)
            {
                worker.Kill(entireProcessTree: true);
            }

            using var cleanupTimeout = new CancellationTokenSource(TimeSpan.FromSeconds(10));
            await worker.WaitForExitAsync(cleanupTimeout.Token);
        }
    }
}
