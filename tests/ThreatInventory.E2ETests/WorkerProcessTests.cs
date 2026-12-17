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

        using var worker = Process.Start(startInfo) ?? throw new InvalidOperationException("Could not start the worker.");
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(30));

        try
        {
            var workerStarted = false;
            var hostStarted = false;
            while (await worker.StandardOutput.ReadLineAsync(timeout.Token) is { } line)
            {
                workerStarted |= line.Contains("ThreatInventory worker started.", StringComparison.Ordinal);
                hostStarted |= line.Contains("Application started.", StringComparison.Ordinal);

                if (workerStarted && hostStarted)
                {
                    break;
                }
            }

            Assert.True(workerStarted, "The worker did not emit its startup message.");
            Assert.True(hostStarted, "The host did not report startup.");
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
