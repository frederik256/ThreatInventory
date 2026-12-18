using System.Globalization;
using System.Security.Cryptography;
using Microsoft.Extensions.Options;
using ThreatInventory.Core.Abstractions;
using ThreatInventory.Core.Configuration;
using ThreatInventory.Core.Intelligence;
using ThreatInventory.Core.Models;
using ThreatInventory.Core.Secrets;

namespace ThreatInventory.Core.Control;

public sealed class ControlCommandHandler(IStateStore stateStore, ISecretsStore secretsStore,
    IOptions<ThreatInventoryOptions> options, TimeProvider clock, IIntelligenceScanTrigger intelligence,
    InventoryWorker worker, DiscoveryCoordinator discovery, ScanProgressTracker? progress = null)
{
    private readonly SemaphoreSlim _secretUpdates = new(1, 1);

    public async Task<ControlResult> HandleAsync(ControlRequest request, CancellationToken token = default)
    {
        try
        {
            return request.Command switch
            {
                "status" => await StatusAsync(token),
                "inventory" => await InventoryAsync(request, token),
                "findings" => await FindingsAsync(request, token),
                "scan" => Scan(request.Target),
                "scan.progress" => ScanProgress(request.ScanIds),
                "snooze" => await SetSnoozeAsync(request, true, token),
                "unsnooze" => await SetSnoozeAsync(request, false, token),
                "secret.set" => await SetSecretsAsync(request, token),
                "config" => await ConfigAsync(token),
                _ => ControlResult.Failure("Unknown control command.")
            };
        }
        catch (Exception ex) when (ex is IOException or InvalidDataException or
                                   UnauthorizedAccessException or CryptographicException)
        {
            return ControlResult.Failure("The service could not read or update its local data.");
        }
    }

    private async Task<ControlResult> StatusAsync(CancellationToken token)
    {
        var state = await stateStore.LoadAsync(token);
        var snoozes = CurrentSnoozes(state, clock.GetUtcNow());
        var counts = state.Findings.GroupBy(f => EffectiveStatus(f, snoozes)).ToDictionary(g => g.Key, g => g.Count());
        var schedule = options.Value.Schedule;
        return ControlResult.Success(new
        {
            Service = "running",
            DiscoveryAvailable = discovery.IsAvailable,
            state.LastDiscoveryScanUtc,
            state.LastIntelScanUtc,
            NextDiscoveryScanUtc = discovery.IsAvailable ? EstimateNext(state.LastDiscoveryScanUtc, schedule.FullDiscoveryInterval) : null,
            NextIntelScanUtc = EstimateNext(state.LastIntelScanUtc, schedule.IntelInterval),
            InventoryCount = state.Apps.Count,
            ActiveFindings = counts.GetValueOrDefault(FindingStatus.Active),
            SnoozedFindings = counts.GetValueOrDefault(FindingStatus.Snoozed),
            ResolvedFindings = counts.GetValueOrDefault(FindingStatus.Resolved),
            Activity = progress?.Activity() ?? []
        });
    }

    private static DateTimeOffset? EstimateNext(DateTimeOffset? last, TimeSpan interval) =>
        last is { } timestamp && interval <= DateTimeOffset.MaxValue - timestamp
            ? timestamp.ToUniversalTime() + interval
            : null;

    private async Task<ControlResult> InventoryAsync(ControlRequest request, CancellationToken token)
    {
        var state = await stateStore.LoadAsync(token);
        var pathComparison = OperatingSystem.IsWindows() ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal;
        return ControlResult.Success(state.Apps.Where(app =>
            Matches(app.ProductName, request.Name) && Matches(app.Vendor, request.Vendor) &&
            (Matches(app.InstallDirectory, request.Path, pathComparison) ||
                app.Evidence.Any(evidence => Matches(evidence.Location, request.Path, pathComparison)))));
    }

    private static bool Matches(string? value, string? term, StringComparison comparison = StringComparison.OrdinalIgnoreCase) =>
        string.IsNullOrEmpty(term) || value?.Contains(term, comparison) == true;

    private async Task<ControlResult> FindingsAsync(ControlRequest request, CancellationToken token)
    {
        FindingStatus? status = request.Status switch
        {
            null or "active" => FindingStatus.Active,
            "snoozed" => FindingStatus.Snoozed,
            "resolved" => FindingStatus.Resolved,
            _ => null
        };
        if (status is null && request.Status != "all")
            return ControlResult.Failure("Status must be active, snoozed, resolved, or all.");

        FindingSeverity? severity = request.Severity switch
        {
            "low" => FindingSeverity.Low,
            "medium" => FindingSeverity.Medium,
            "high" => FindingSeverity.High,
            "critical" => FindingSeverity.Critical,
            _ => null
        };
        if (severity is null && request.Severity is not null)
            return ControlResult.Failure("Severity must be low, medium, high, or critical.");

        FindingType? type = request.Type switch
        {
            "cve" => FindingType.Vulnerability,
            "eol" => FindingType.EndOfLife,
            "outdated" => FindingType.Outdated,
            _ => null
        };
        if (type is null && request.Type is not null)
            return ControlResult.Failure("Type must be cve, eol, or outdated.");

        var state = await stateStore.LoadAsync(token);
        var snoozes = CurrentSnoozes(state, clock.GetUtcNow());
        return ControlResult.Success(state.Findings
            .Where(f => (severity is null || f.Severity == severity) && (type is null || f.Type == type))
            .Select(f => f with { Status = EffectiveStatus(f, snoozes) })
            .Where(f => status is null || f.Status == status));
    }

    private static HashSet<string> CurrentSnoozes(ThreatInventoryState state, DateTimeOffset now) =>
        state.Snoozes.Where(s => s.UntilUtc > now).Select(s => s.FindingId).ToHashSet(StringComparer.Ordinal);

    private static FindingStatus EffectiveStatus(Finding finding, HashSet<string> snoozes) =>
        finding.Status == FindingStatus.Resolved ? FindingStatus.Resolved :
        snoozes.Contains(finding.Id) ? FindingStatus.Snoozed : FindingStatus.Active;

    private ControlResult Scan(string? target)
    {
        const string unavailable = "Discovery is not available on this platform.";
        const string busyOrCooldown = "A scan is already running or on cooldown.";
        target ??= "all";
        if (target is not ("discovery" or "intel" or "all"))
            return ControlResult.Failure("Scan target must be discovery, intel, or all.");
        var discoveryRequested = target is "discovery" or "all";
        var intelRequested = target is "intel" or "all";
        Guid? discoveryScanId = null;
        Guid? intelScanId = null;
        var discoveryQueued = discoveryRequested && worker.TryQueueDiscovery(out discoveryScanId);
        var intelQueued = intelRequested && intelligence.TryTrigger(out intelScanId);
        if (!discoveryQueued && !intelQueued)
            return ControlResult.Failure(target == "discovery" && !discovery.IsAvailable
                ? unavailable
                : "No scan was queued. A scan is already running or on cooldown.");
        return ControlResult.Success(new
        {
            Target = target, DiscoveryQueued = discoveryQueued, IntelQueued = intelQueued, DiscoveryScanId = discoveryScanId,
            IntelScanId = intelScanId,
            DiscoveryRejectionReason = discoveryRequested && !discoveryQueued
                ? discovery.IsAvailable ? busyOrCooldown : unavailable
                : null,
            IntelRejectionReason = intelRequested && !intelQueued ? busyOrCooldown : null
        });
    }

    private ControlResult ScanProgress(Guid[]? ids) => ids is { Length: > 0 and <= 2 }
        ? ControlResult.Success(progress?.Find(ids) ?? [])
        : ControlResult.Failure("Specify one or two scan IDs.");

    private async Task<ControlResult> SetSnoozeAsync(ControlRequest request, bool snooze, CancellationToken token)
    {
        if (string.IsNullOrWhiteSpace(request.FindingId))
            return ControlResult.Failure("A finding ID is required.");
        if (snooze && string.IsNullOrWhiteSpace(request.Reason))
            return ControlResult.Failure("A snooze reason is required.");

        var until = request.UntilUtc?.ToUniversalTime();
        string? error = null;
        await stateStore.UpdateAsync(state =>
        {
            if (snooze && (until is null || until <= clock.GetUtcNow()))
                error = "The snooze expiry must be in the future.";
            else if (state.Findings.FirstOrDefault(f => f.Id == request.FindingId) is not { } finding)
                error = "Finding not found.";
            else if (snooze && finding.Status == FindingStatus.Resolved)
                error = "Resolved findings cannot be snoozed.";
            else
            {
                var snoozes = state.Snoozes.Where(s => s.FindingId != request.FindingId);
                if (snooze)
                    snoozes = snoozes.Append(new FindingSnooze(finding.Id, until!.Value, request.Reason!));
                else if (finding.Status != FindingStatus.Snoozed && snoozes.Count() == state.Snoozes.Count)
                    return state;
                var status = snooze ? FindingStatus.Snoozed :
                    finding.Status == FindingStatus.Resolved ? FindingStatus.Resolved : FindingStatus.Active;
                return state with
                {
                    Findings = state.Findings.Select(f => f.Id == finding.Id ? f with { Status = status } : f).ToArray(),
                    Snoozes = snoozes.ToArray()
                };
            }
            return state;
        }, token);
        return error is null
            ? ControlResult.Success(new { request.FindingId, Snoozed = snooze, UntilUtc = snooze ? until : null })
            : ControlResult.Failure(error);
    }

    private async Task<ControlResult> SetSecretsAsync(ControlRequest request, CancellationToken token)
    {
        if (request.SmtpPassword is null && request.McpBearerToken is null && request.NvdApiKey is null &&
            !request.ClearNvdApiKey ||
            request.SmtpPassword is not null && string.IsNullOrWhiteSpace(request.SmtpPassword))
            return ControlResult.Failure("Supply at least one non-empty secret.");

        if (request.McpBearerToken is { } bearerToken && !McpBearerTokenFormat.IsValid(bearerToken))
            return ControlResult.Failure("The MCP bearer token must be 32–512 characters using only ASCII letters, digits, or -_.~+/=.");
        if (request.NvdApiKey is { } nvdApiKey &&
            (request.ClearNvdApiKey || nvdApiKey.Length != 36 || !Guid.TryParseExact(nvdApiKey, "D", out _)))
            return ControlResult.Failure("Supply an NVD key in UUID form, or clear the stored key, not both.");

        await _secretUpdates.WaitAsync(token);
        try
        {
            var previous = await secretsStore.LoadAsync(token);
            var updated = new ThreatInventorySecrets
            {
                SmtpPassword = request.SmtpPassword ?? previous.SmtpPassword,
                McpBearerToken = request.McpBearerToken ?? previous.McpBearerToken,
                NvdApiKey = request.ClearNvdApiKey ? null : request.NvdApiKey ?? previous.NvdApiKey,
                UpdatedAtUtc = clock.GetUtcNow()
            };
            try { await secretsStore.SaveAsync(updated, token); }
            catch (InvalidOperationException)
            {
                return ControlResult.Failure("The secrets store is read-only. Rotate credentials at their configured source.");
            }
            return ControlResult.Success(new { updated.UpdatedAtUtc });
        }
        finally { _secretUpdates.Release(); }
    }

    private async Task<ControlResult> ConfigAsync(CancellationToken token)
    {
        var settings = options.Value;
        var validation = new ThreatInventoryOptionsValidator().Validate(Options.DefaultName, settings);
        var secrets = await secretsStore.LoadAsync(token);
        return ControlResult.Success(new
        {
            Options = settings,
            Validation = new { Valid = validation.Succeeded, Errors = validation.Failures ?? [] },
            NvdAttribution = settings.Intelligence.EnableNvd ? NvdFeed.Attribution : null,
            HasSmtpPassword = !string.IsNullOrEmpty(secrets.SmtpPassword),
            HasMcpBearerToken = !string.IsNullOrEmpty(secrets.McpBearerToken),
            HasNvdApiKey = !string.IsNullOrWhiteSpace(secrets.NvdApiKey)
        });
    }
}
