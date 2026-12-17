using Microsoft.Extensions.Logging.Abstractions;
using ThreatInventory.Core;
using Xunit;

namespace ThreatInventory.UnitTests;

public sealed class InventoryWorkerTests
{
    [Fact]
    public async Task WorkerRunsUntilStopped()
    {
        using var worker = new InventoryWorker(NullLogger<InventoryWorker>.Instance);
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(5));

        await worker.StartAsync(timeout.Token);

        var execution = Assert.IsAssignableFrom<Task>(worker.ExecuteTask);
        Assert.False(execution.IsCompleted);

        await worker.StopAsync(timeout.Token);

        Assert.True(execution.IsCanceled);
    }
}
