using System.Runtime.Versioning;
using System.Security;
using Microsoft.Win32;
using ThreatInventory.Core.Abstractions;
using ThreatInventory.Core.Models;

namespace ThreatInventory.Platform.Windows;

internal sealed record UninstallEntry(string Key, string? Name, string? Version, string? Publisher,
    string? Location, bool SystemComponent);

internal interface IUninstallRegistry
{
    IEnumerable<UninstallEntry> Read();
}

[SupportedOSPlatform("windows")]
internal sealed class WindowsUninstallRegistry : IUninstallRegistry
{
    internal const string KeyPath = @"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall";
    internal static RegistryView[] Views => Environment.Is64BitOperatingSystem
        ? [RegistryView.Registry64, RegistryView.Registry32] : [RegistryView.Registry32];

    public IEnumerable<UninstallEntry> Read()
    {
        foreach (var hive in new[] { RegistryHive.LocalMachine, RegistryHive.CurrentUser })
        foreach (var view in Views)
        {
            using var root = RegistryKey.OpenBaseKey(hive, view);
            using var uninstall = root.OpenSubKey(KeyPath);
            if (uninstall is null)
                continue;
            foreach (var name in uninstall.GetSubKeyNames())
            {
                using var entry = uninstall.OpenSubKey(name);
                if (entry is null)
                    continue;
                string? ReadString(string value) => entry.GetValue(value, null,
                    RegistryValueOptions.DoNotExpandEnvironmentNames) as string;

                yield return new UninstallEntry($"{hive}/{view}/{name}", ReadString("DisplayName"),
                    ReadString("DisplayVersion"), ReadString("Publisher"), ReadString("InstallLocation"),
                    entry.GetValue("SystemComponent") is 1 or "1");
            }
        }
    }
}

internal sealed class WindowsRegistryAppCollector(IUninstallRegistry registry)
    : RegisteredAppCollector(DiscoverySource.Registry)
{
    public override Task<IReadOnlyList<InstalledApp>?> TryCollectSnapshotAsync(CancellationToken cancellationToken)
    {
        try
        {
            var apps = new List<InstalledApp>();
            foreach (var entry in registry.Read())
            {
                cancellationToken.ThrowIfCancellationRequested();
                if (!entry.SystemComponent && !string.IsNullOrWhiteSpace(entry.Name) &&
                    !string.IsNullOrWhiteSpace(entry.Version) && !ScanPaths.IsWindowsSystemPath(entry.Location))
                    apps.Add(App(entry.Key, entry.Name, entry.Version, entry.Publisher, entry.Location));
            }

            return Task.FromResult<IReadOnlyList<InstalledApp>?>(apps);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or SecurityException)
        {
            return Task.FromResult<IReadOnlyList<InstalledApp>?>(null);
        }
    }
}
