using System.Net;
using System.Net.Sockets;
using Microsoft.Extensions.Options;
using MimeKit;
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
                if (options.Intelligence.EnableNvd && new[] { secretsPath, secretsPath + AtomicPrivateFile.BackupSuffix }
                    .Any(path => string.Equals(path, options.ResolvedNvdIndexPath, comparison) ||
                        string.Equals(path, options.ResolvedNvdIndexPath + AtomicPrivateFile.BackupSuffix, comparison)))
                    errors.Add("SecretsPath and its backup must not overlap the NVD index or its backup.");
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
        if (options.Schedule.IntelInterval > TimeSpan.FromMilliseconds(uint.MaxValue - 1))
            errors.Add("Schedule.IntelInterval exceeds the maximum timer duration.");
        var intelligence = options.Intelligence;
        if (intelligence.RequestTimeout <= TimeSpan.Zero || intelligence.RequestTimeout > TimeSpan.FromMinutes(2) ||
            intelligence.MaxResponseBytes is <= 0 or > 64 * 1024 * 1024 ||
            intelligence.EndOfLifeWarningDays is < 0 or > 3650)
            errors.Add("Intelligence timeout, byte cap and EOL warning window must be within their supported limits.");
        if (new[] { intelligence.MozillaUrl, intelligence.ChromeUrl, intelligence.EndOfLifeUrl,
                intelligence.OsvBaseUrl, intelligence.KevUrl }.Any(url =>
                !Uri.TryCreate(url, UriKind.Absolute, out var endpoint) ||
                (endpoint.Scheme != Uri.UriSchemeHttps && !(endpoint.IsLoopback && endpoint.Scheme == Uri.UriSchemeHttp)) ||
                !string.IsNullOrEmpty(endpoint.UserInfo) || !string.IsNullOrEmpty(endpoint.Fragment)))
            errors.Add("Intelligence endpoints must use HTTPS or loopback HTTP.");
        if (!Uri.TryCreate(intelligence.WingetCatalogUrl, UriKind.Absolute, out var wingetEndpoint) ||
            wingetEndpoint.Scheme != Uri.UriSchemeHttps || !string.IsNullOrEmpty(wingetEndpoint.UserInfo) ||
            !string.IsNullOrEmpty(wingetEndpoint.Fragment))
            errors.Add("Intelligence.WingetCatalogUrl must use HTTPS without credentials or a fragment.");
        if (Uri.TryCreate(intelligence.OsvBaseUrl, UriKind.Absolute, out var osvEndpoint) &&
            !string.IsNullOrEmpty(osvEndpoint.Query))
            errors.Add("Intelligence.OsvBaseUrl must not contain a query string.");
        if (intelligence.OsvPackages.Any(package =>
                string.IsNullOrWhiteSpace(package.Value.Ecosystem) || package.Value.Ecosystem.Length > 128 ||
                string.IsNullOrWhiteSpace(package.Value.Name) || package.Value.Name.Length > 256))
            errors.Add("Intelligence.OsvPackages entries must provide a bounded ecosystem and package name.");
        IPAddress.TryParse(options.Mcp.ListenAddress, out var address);
        if (options.Mcp.EnableNetBirdOverlay)
        {
            if (!McpNetwork.IsOverlayAddress(address))
                errors.Add("Mcp.ListenAddress must be an IPv4 address in 100.64.0.0/10 when NetBird overlay mode is enabled.");
        }
        else if (!string.Equals(options.Mcp.ListenAddress, "localhost", StringComparison.OrdinalIgnoreCase) &&
            !(address is not null && IPAddress.IsLoopback(address)))
            errors.Add("Mcp.ListenAddress must be localhost or a loopback IP address.");
        if (options.Mcp.Port is < 1 or > 65535 || options.Smtp.Port is < 1 or > 65535)
            errors.Add("MCP and SMTP ports must be between 1 and 65535.");
        if (!Enum.IsDefined(options.Smtp.MinimumVulnerabilitySeverity))
            errors.Add("Smtp.MinimumVulnerabilitySeverity must be a defined finding severity.");
        if (!string.IsNullOrWhiteSpace(options.Smtp.Host))
        {
            if (!options.Smtp.UseTls)
                errors.Add("Smtp.UseTls must be true when SMTP is configured.");
            if (Uri.CheckHostName(options.Smtp.Host) == UriHostNameType.Unknown)
                errors.Add("Smtp.Host must be a hostname or IP address.");
            if (!IsMailbox(options.Smtp.From) || options.Smtp.To.Count is < 1 or > 25 ||
                options.Smtp.To.Any(address => !IsMailbox(address)))
                errors.Add("SMTP requires a valid From mailbox and 1 to 25 valid To mailboxes.");
        }
        if (options.Mcp.MaxRequestBodyBytes <= 0 || options.Mcp.MaxConcurrentConnections <= 0 ||
            options.Mcp.RequestsPerMinutePerToken <= 0)
            errors.Add("MCP request body, connection and rate caps must be positive.");
        if (string.IsNullOrWhiteSpace(options.ControlPipe.PipeName))
            errors.Add("ControlPipe.PipeName must not be empty.");
        if (OperatingSystem.IsLinux())
        {
            try
            {
                if (options.ControlPipe.UnixSocketPath is { } requested && !Path.IsPathFullyQualified(requested))
                    errors.Add("ControlPipe.UnixSocketPath must be a fully qualified path.");
                var socketPath = Path.GetFullPath(options.ResolvedUnixSocketPath);
                _ = new UnixDomainSocketEndPoint(socketPath);
                var statePath = Path.GetFullPath(options.ResolvedStatePath);
                var secretsPath = Path.GetFullPath(options.ResolvedSecretsPath);
                var dataFiles = new[] { statePath, statePath + AtomicPrivateFile.BackupSuffix,
                    secretsPath, secretsPath + AtomicPrivateFile.BackupSuffix };
                if (options.Intelligence.EnableNvd)
                    dataFiles = [.. dataFiles, options.ResolvedNvdIndexPath,
                        options.ResolvedNvdIndexPath + AtomicPrivateFile.BackupSuffix];
                if (dataFiles.Contains(socketPath, StringComparer.Ordinal) ||
                    dataFiles.Contains(socketPath + ".lock", StringComparer.Ordinal))
                    errors.Add("The control socket and its lock must not overlap state or secrets files.");
            }
            catch (Exception ex) when (ex is ArgumentException or NotSupportedException or PathTooLongException)
            {
                errors.Add("ControlPipe.UnixSocketPath must resolve to a valid socket path.");
            }
        }

        return errors.Count == 0 ? ValidateOptionsResult.Success : ValidateOptionsResult.Fail(errors);
    }

    private static bool IsMailbox(string? address) => !string.IsNullOrWhiteSpace(address) &&
        !address.Any(char.IsControl) && MailboxAddress.TryParse(address, out var mailbox) &&
        mailbox.Address.Contains('@');
}
