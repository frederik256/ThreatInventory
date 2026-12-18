using System.Security.Cryptography;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using ThreatInventory.Core.Alerts;
using ThreatInventory.Core.Configuration;

namespace ThreatInventory.Core.Intelligence;

public interface IIntelligenceScanTrigger
{
    bool TryTrigger();
}

public sealed class IntelligenceScheduler(IntelligenceEngine engine, IOptions<ThreatInventoryOptions> options,
    TimeProvider clock, ILogger<IntelligenceScheduler> logger, ActionEmailAlerts? alerts = null)
    : BackgroundService, IIntelligenceScanTrigger
{
    private readonly object _gate = new();
    private readonly SemaphoreSlim _signal = new(0, 1);
    private bool _busy;
    private bool _pending;
    private bool _stopped;
    private long? _lastTrigger;

    public bool TryTrigger()
    {
        lock (_gate)
        {
            var now = clock.GetTimestamp();
            if (_stopped || _busy || _pending || (_lastTrigger is { } last &&
                clock.GetElapsedTime(last, now) < options.Value.Schedule.TriggerCooldown))
                return false;
            _lastTrigger = now;
            _pending = true;
            _signal.Release();
            return true;
        }
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        try
        {
            while (!stoppingToken.IsCancellationRequested)
            {
                lock (_gate)
                {
                    _signal.Wait(0);
                    _pending = false;
                    _busy = true;
                }

                try
                {
                    await engine.RunAsync(stoppingToken).ConfigureAwait(false);
                    if (alerts is not null)
                    {
                        try
                        {
                            await alerts.ProcessAsync(stoppingToken).ConfigureAwait(false);
                        }
                        catch (Exception exception) when (exception is IOException or InvalidOperationException
                                                           or UnauthorizedAccessException or InvalidDataException
                                                           or CryptographicException)
                        {
                            logger.LogWarning("Intelligence scan could not process email alerts.");
                        }
                    }
                }
                catch (Exception exception) when (exception is IOException or UnauthorizedAccessException or InvalidDataException)
                {
                    logger.LogWarning("Intelligence scan could not read or update local state.");
                }
                finally
                {
                    lock (_gate)
                        _busy = false;
                }

                using var wait = new CancellationTokenSource(options.Value.Schedule.IntelInterval, clock);
                using var linked = CancellationTokenSource.CreateLinkedTokenSource(stoppingToken, wait.Token);
                try
                {
                    await _signal.WaitAsync(linked.Token).ConfigureAwait(false);
                }
                catch (OperationCanceledException) when (wait.IsCancellationRequested && !stoppingToken.IsCancellationRequested)
                {
                }
            }
        }
        finally
        {
            lock (_gate)
                _stopped = true;
        }
    }
}
