using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using ThreatInventory.Core.Abstractions;

namespace ThreatInventory.Core;

public sealed class InventoryWorker(ILogger<InventoryWorker> logger, DiscoveryCoordinator? discovery = null,
    IInstallWatcher? watcher = null) : BackgroundService
{
    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        logger.LogInformation("ThreatInventory worker started.");
        if (discovery is not { IsAvailable: true })
        {
            await Task.Delay(Timeout.InfiniteTimeSpan, stoppingToken);
            return;
        }

        await Task.WhenAll(WatchInstallsAsync(discovery, stoppingToken), ScheduleDiscoveryAsync(discovery, stoppingToken));
    }

    private async Task ScheduleDiscoveryAsync(DiscoveryCoordinator coordinator, CancellationToken token)
    {
        do
        {
            await RunDiscoveryAsync(() => coordinator.TryFullDiscoveryAsync(false, token));
            await Task.Delay(coordinator.Interval, token);
        } while (!token.IsCancellationRequested);
    }

    private async Task WatchInstallsAsync(DiscoveryCoordinator coordinator, CancellationToken token)
    {
        if (watcher is IInstallChangeBatchWatcher batchWatcher)
        {
            await foreach (var batch in batchWatcher.WatchBatchesAsync(token))
                await RunDiscoveryAsync(() => coordinator.ApplyInstallChangesAsync(batch, token));
        }
        else if (watcher is not null)
        {
            await foreach (var change in watcher.WatchAsync(token))
                await RunDiscoveryAsync(() => coordinator.ApplyInstallChangesAsync([change], token));
        }
    }

    private async Task RunDiscoveryAsync(Func<Task> refresh)
    {
        try { await refresh(); }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            logger.LogWarning("Discovery could not complete ({ErrorType}); will retry at the next scan.",
                ex.GetType().Name);
        }
    }
}
