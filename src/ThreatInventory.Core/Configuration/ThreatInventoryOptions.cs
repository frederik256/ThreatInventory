using ThreatInventory.Core.Models;

namespace ThreatInventory.Core.Configuration;

public sealed class ThreatInventoryOptions
{
    public const string SectionName = "ThreatInventory";

    public string DataDirectory { get; set; } = GetDefaultDataDirectory();
    public string? StatePath { get; set; }
    public string? SecretsPath { get; set; }
    public string? ServiceAccount { get; set; }
    public DiscoveryOptions Discovery { get; set; } = new();
    public ScheduleOptions Schedule { get; set; } = new();
    public IntelligenceOptions Intelligence { get; set; } = new();
    public SmtpOptions Smtp { get; set; } = new();
    public McpOptions Mcp { get; set; } = new();
    public ControlPipeOptions ControlPipe { get; set; } = new();

    internal string ResolvedStatePath => StatePath ?? Path.Combine(DataDirectory, "state.json");
    internal string ResolvedNvdIndexPath => Path.GetFullPath(ResolvedStatePath) + ".nvd.json";
    internal string ResolvedSecretsPath => SecretsPath ?? Path.Combine(DataDirectory, "secrets.dat");
    internal string ResolvedUnixSocketPath => ControlPipe.UnixSocketPath ?? Path.Combine(DataDirectory, "control.sock");

    private static string GetDefaultDataDirectory()
    {
        var directory = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData,
            Environment.SpecialFolderOption.DoNotVerify);
        if (!Path.IsPathFullyQualified(directory))
        {
            directory = OperatingSystem.IsWindows()
                ? Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData,
                    Environment.SpecialFolderOption.DoNotVerify)
                : "/var/lib";
        }

        return Path.Combine(directory, "ThreatInventory");
    }
}

public sealed class DiscoveryOptions
{
    public List<string> ScanRoots { get; set; } = [];
    public List<string> ExcludePaths { get; set; } = OperatingSystem.IsWindows()
        ? [Environment.GetFolderPath(Environment.SpecialFolder.Windows)]
        : [];
    public List<string> ExcludeGlobs { get; set; } = [];
    public int MaxConcurrencyPerDisk { get; set; } = 4;
    public int MaxPeHeaderReadBytes { get; set; } = 64 * 1024;
    public bool SkipReparsePoints { get; set; } = true;

    public DiscoveryOptions()
    {
        ScanRoots.Add(DefaultScanRoot);
    }

    internal static string DefaultScanRoot => OperatingSystem.IsWindows()
        ? Path.GetPathRoot(Environment.SystemDirectory)!
        : "/";
}

public sealed class ScheduleOptions
{
    public TimeSpan IntelInterval { get; set; } = TimeSpan.FromHours(2);
    public TimeSpan FullDiscoveryInterval { get; set; } = TimeSpan.FromDays(1);
    public TimeSpan TriggerCooldown { get; set; } = TimeSpan.FromMinutes(5);
}

public sealed class SmtpOptions
{
    public string? Host { get; set; }
    public int Port { get; set; } = 587;
    public bool UseTls { get; set; } = true;
    public FindingSeverity MinimumVulnerabilitySeverity { get; set; } = FindingSeverity.High;
    public string? Username { get; set; }
    public string? From { get; set; }
    public List<string> To { get; set; } = [];
}

public sealed class McpOptions
{
    public string ListenAddress { get; set; } = "127.0.0.1";
    public bool EnableNetBirdOverlay { get; set; }
    public int Port { get; set; } = 8765;
    public int MaxRequestBodyBytes { get; set; } = 64 * 1024;
    public int MaxConcurrentConnections { get; set; } = 16;
    public int RequestsPerMinutePerToken { get; set; } = 30;
}

public sealed class ControlPipeOptions
{
    public string PipeName { get; set; } = "ThreatInventory";
    public string? UnixSocketPath { get; set; }
}
