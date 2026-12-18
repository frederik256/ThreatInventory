using System.Net;
using Microsoft.Extensions.Options;
using ThreatInventory.Core.Persistence;

namespace ThreatInventory.Core.Configuration;

public sealed class ThreatInventoryOptionsValidator : IValidateOptions<ThreatInventoryOptions>
{
    public ValidateOptionsResult Validate(string? name, ThreatInventoryOptions options)
    {
        var errors = new List<string>();
        if (string.IsNullOrWhiteSpace(options.DataDirectory))
            errors.Add("DataDirectory must not be empty.");
        else
        {
            try
            {
                var comparison = OperatingSystem.IsWindows() ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal;
                var statePath = Path.GetFullPath(options.ResolvedStatePath);
                var secretsPath = Path.GetFullPath(options.ResolvedSecretsPath);
                if (string.Equals(statePath, secretsPath, comparison))
                    errors.Add("StatePath and SecretsPath must resolve to different files.");
                if (string.Equals(statePath + AtomicPrivateFile.BackupSuffix, secretsPath, comparison) ||
                    string.Equals(secretsPath + AtomicPrivateFile.BackupSuffix, statePath, comparison))
                    errors.Add("StatePath and SecretsPath must not use each other's backup path.");
            }
            catch (Exception exception) when (exception is ArgumentException or NotSupportedException or PathTooLongException)
            {
                errors.Add("StatePath and SecretsPath must resolve to valid file paths.");
            }
        }
        if (options.Discovery.ScanRoots.Count == 0 ||
            options.Discovery.ScanRoots.Any(root => string.IsNullOrWhiteSpace(root) || !Path.IsPathFullyQualified(root)))
            errors.Add("Discovery.ScanRoots must contain fully qualified directory paths.");
        if (options.Discovery.MaxConcurrencyPerDisk <= 0 || options.Discovery.MaxPeHeaderReadBytes <= 0)
            errors.Add("Discovery concurrency and header read caps must be positive.");
        if (options.Schedule.IntelInterval <= TimeSpan.Zero ||
            options.Schedule.FullDiscoveryInterval <= TimeSpan.Zero || options.Schedule.TriggerCooldown <= TimeSpan.Zero)
            errors.Add("Schedule intervals and trigger cooldown must be positive.");
        if (!string.Equals(options.Mcp.ListenAddress, "localhost", StringComparison.OrdinalIgnoreCase) &&
            !(IPAddress.TryParse(options.Mcp.ListenAddress, out var address) && IPAddress.IsLoopback(address)))
            errors.Add("Mcp.ListenAddress must be localhost or a loopback IP address.");
        if (options.Mcp.Port is < 1 or > 65535 || options.Smtp.Port is < 1 or > 65535)
            errors.Add("MCP and SMTP ports must be between 1 and 65535.");
        if (options.Mcp.MaxRequestBodyBytes <= 0 || options.Mcp.MaxConcurrentConnections <= 0 ||
            options.Mcp.RequestsPerMinutePerToken <= 0)
            errors.Add("MCP request body, connection and rate caps must be positive.");
        if (string.IsNullOrWhiteSpace(options.ControlPipe.PipeName))
            errors.Add("ControlPipe.PipeName must not be empty.");

        return errors.Count == 0 ? ValidateOptionsResult.Success : ValidateOptionsResult.Fail(errors);
    }
}
