using System.Threading.Channels;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using ThreatInventory.Core.Abstractions;

namespace ThreatInventory.Core;

public interface IDiscoveryScanTrigger
{
    bool TryTrigger();
}

public sealed class InventoryWorker(ILogger<InventoryWorker> logger, DiscoveryCoordinator? discovery = null,
    IInstallWatcher? watcher = null, TimeProvider? clock = null) : BackgroundService, IDiscoveryScanTrigger
{
    private static readonly TimeSpan MaxScheduleDelay = TimeSpan.FromDays(30);
    private readonly TimeProvider _clock = clock ?? TimeProvider.System;
    private readonly Channel<bool> _requests = Channel.CreateBounded<bool>(1);

    public bool TryTrigger() => discovery?.CanTriggerDiscovery() == true && _requests.Writer.TryWrite(true);

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        logger.LogInformation("ThreatInventory worker started.");
        if (discovery is not { IsAvailable: true })
        {
            await Task.Delay(Timeout.InfiniteTimeSpan, stoppingToken);
            return;
        }

        try
        {
            await Task.WhenAll(WatchInstallsAsync(discovery, stoppingToken),
                ScheduleDiscoveryAsync(discovery, stoppingToken), RunRequestedDiscoveryAsync(discovery, stoppingToken));
        }
        finally
        {
            _requests.Writer.TryComplete();
        }
    }

    private async Task RunRequestedDiscoveryAsync(DiscoveryCoordinator coordinator, CancellationToken token)
    {
        while (await _requests.Reader.WaitToReadAsync(token))
        {
            try { await RunDiscoveryAsync(() => coordinator.TryTriggerDiscoveryAsync(token)); }
            finally { _requests.Reader.TryRead(out _); }
        }
    }

    private async Task ScheduleDiscoveryAsync(DiscoveryCoordinator coordinator, CancellationToken token)
    {
        do
        {
            await RunDiscoveryAsync(() => coordinator.TryFullDiscoveryAsync(false, token));
            await WaitForNextDiscoveryAsync(coordinator.Interval, token);
        } while (!token.IsCancellationRequested);
    }

    private async Task WaitForNextDiscoveryAsync(TimeSpan interval, CancellationToken token)
    {
        while (interval > MaxScheduleDelay)
        {
            await Task.Delay(MaxScheduleDelay, _clock, token);
            interval -= MaxScheduleDelay;
        }
        await Task.Delay(interval, _clock, token);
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
