using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;

namespace ThreatInventory.Core;

public sealed class InventoryWorker(ILogger<InventoryWorker> logger) : BackgroundService
{
    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        logger.LogInformation("ThreatInventory worker started.");
        await Task.Delay(Timeout.InfiniteTimeSpan, stoppingToken);
    }
}
