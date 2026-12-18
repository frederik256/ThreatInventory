using Microsoft.Extensions.Options;
using ThreatInventory.Core.Abstractions;
using ThreatInventory.Core.Configuration;
using ThreatInventory.Core.Models;

namespace ThreatInventory.Core.Alerts;

public sealed class ActionEmailAlerts(
    IStateStore stateStore, IEmailNotifier notifier, IOptions<ThreatInventoryOptions> options, TimeProvider clock)
{
    internal const int MaxUpdatesPerEmail = 25;
    private static readonly TimeSpan MinimumAttemptInterval = TimeSpan.FromMinutes(5);
    private readonly SemaphoreSlim _gate = new(1, 1);
    private long? _lastAttempt;

    public async Task ProcessAsync(CancellationToken cancellationToken = default)
    {
        var smtp = options.Value.Smtp;
        if (string.IsNullOrWhiteSpace(smtp.Host))
            return;

        await _gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            if (_lastAttempt is long timestamp && clock.GetElapsedTime(timestamp) < MinimumAttemptInterval)
                return;

            var state = await stateStore.LoadAsync(cancellationToken).ConfigureAwait(false);
            var receipts = state.EmailAlerts.ToDictionary(receipt => receipt.FindingId, StringComparer.Ordinal);
            var apps = state.Apps.ToLookup(app => app.Id, StringComparer.Ordinal);
            var now = clock.GetUtcNow();
            var snoozed = state.Snoozes.Where(snooze => snooze.UntilUtc > now)
                .Select(snooze => snooze.FindingId).ToHashSet(StringComparer.Ordinal);
            var candidates = state.Findings
                .Where(finding =>
                    finding.Status == FindingStatus.Active && !snoozed.Contains(finding.Id) &&
                    apps.Contains(finding.AppId))
                .GroupBy(finding => (finding.Id, finding.Type))
                .SelectMany(group => group.Key.Type == FindingType.Vulnerability
                    ? new[] { MergeVulnerability(group) }
                    : (IEnumerable<Finding>)group)
                .Where(finding => RequiresAction(finding, smtp.MinimumVulnerabilitySeverity) &&
                    (!receipts.TryGetValue(finding.Id, out var receipt) ||
                        IsEscalation(finding, receipt, smtp.MinimumVulnerabilitySeverity)))
                .OrderByDescending(finding => finding.IsKnownExploited)
                .ThenByDescending(finding => finding.Severity)
                .DistinctBy(finding => finding.Id, StringComparer.Ordinal)
                .Take(MaxUpdatesPerEmail)
                .Select(finding => (Finding: finding, App: apps[finding.AppId].First()))
                .ToArray();

            if (candidates.Length == 0)
                return;

            _lastAttempt = clock.GetTimestamp();
            await notifier.NotifyAsync(candidates.Select(candidate => new EmailAlert(
                candidate.App.ProductName, candidate.Finding.AffectedVersion ?? candidate.App.InstalledVersion,
                candidate.Finding.RecommendedVersion,
                candidate.Finding.Type, candidate.Finding.Severity, candidate.Finding.IsKnownExploited))
                .ToArray(), cancellationToken).ConfigureAwait(false);

            await stateStore.UpdateAsync(current =>
            {
                var updated = current.EmailAlerts.ToDictionary(receipt => receipt.FindingId, StringComparer.Ordinal);
                foreach (var (finding, _) in candidates)
                {
                    updated.TryGetValue(finding.Id, out var previous);
                    updated[finding.Id] = new EmailAlertReceipt(finding.Id,
                        previous is not null && previous.HighestSeverity > finding.Severity
                            ? previous.HighestSeverity : finding.Severity,
                        finding.IsKnownExploited || previous?.KnownExploited == true);
                }

                return current with { EmailAlerts = updated.Values.ToArray() };
            }, CancellationToken.None).ConfigureAwait(false);
        }
        finally
        {
            _gate.Release();
        }
    }

    private static Finding MergeVulnerability(IEnumerable<Finding> group) =>
        group.MaxBy(finding => finding.Severity)! with
        {
            IsKnownExploited = group.Any(finding => finding.IsKnownExploited)
        };

    private static bool RequiresAction(Finding finding, FindingSeverity minimumSeverity) => finding.Type switch
    {
        FindingType.Vulnerability => finding.IsKnownExploited || finding.Severity >= minimumSeverity,
        FindingType.EndOfLife => !finding.IsApproachingEndOfLife,
        FindingType.Outdated => finding.RequiresManualUpdate,
        _ => false
    };

    private static bool IsEscalation(Finding finding, EmailAlertReceipt receipt, FindingSeverity minimumSeverity) =>
        finding.Type == FindingType.Vulnerability &&
        ((finding.Severity >= minimumSeverity && finding.Severity > receipt.HighestSeverity) ||
         (finding.IsKnownExploited && !receipt.KnownExploited));
}
