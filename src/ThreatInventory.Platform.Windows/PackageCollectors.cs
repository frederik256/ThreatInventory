using System.Text.Json;
using System.Text.RegularExpressions;
using ThreatInventory.Core.Abstractions;
using ThreatInventory.Core.Models;

namespace ThreatInventory.Platform.Windows;

internal abstract class RegisteredAppCollector(DiscoverySource source) : IRegisteredAppSnapshot
{
    public DiscoverySource Source => source;

    public async Task<IReadOnlyList<InstalledApp>> CollectAsync(CancellationToken cancellationToken = default) =>
        await TryCollectSnapshotAsync(cancellationToken) ?? [];

    public abstract Task<IReadOnlyList<InstalledApp>?> TryCollectSnapshotAsync(CancellationToken cancellationToken);

    protected InstalledApp App(string id, string name, string version, string? vendor = null, string? location = null) =>
        new(id, name.Trim(), version.Trim())
        {
            Vendor = vendor,
            InstallDirectory = location,
            Evidence = [new VersionEvidence(Source, version.Trim()) { Location = location }]
        };
}

internal sealed class WindowsMsixAppCollector(IWindowsPackageCommands commands)
    : RegisteredAppCollector(DiscoverySource.Msix)
{
    public override async Task<IReadOnlyList<InstalledApp>?> TryCollectSnapshotAsync(CancellationToken cancellationToken)
    {
        var output = await commands.GetMsixAsync(cancellationToken);
        if (output is null)
            return null;
        try
        {
            var packages = JsonSerializer.Deserialize<MsixPackage?[]>(output);
            return packages?.OfType<MsixPackage>().Where(package => package.IsFramework != true &&
                    package.IsResourcePackage != true && package.NonRemovable != true &&
                    !ScanPaths.IsWindowsSystemPath(package.InstallLocation) &&
                    !string.IsNullOrWhiteSpace(package.Name) && !string.IsNullOrWhiteSpace(package.Version))
                .Select(package => App(package.Name!, package.Name!, package.Version!, package.Publisher,
                    package.InstallLocation)).ToArray();
        }
        catch (JsonException)
        {
            return null;
        }
    }

    private sealed record MsixPackage(string? Name, string? Version, string? Publisher, string? InstallLocation,
        bool? IsFramework, bool? IsResourcePackage, bool? NonRemovable);
}

internal sealed partial class WindowsWingetAppCollector(IWindowsPackageCommands commands)
    : RegisteredAppCollector(DiscoverySource.Winget)
{
    public override async Task<IReadOnlyList<InstalledApp>?> TryCollectSnapshotAsync(CancellationToken cancellationToken)
    {
        var output = await commands.GetWingetAsync(cancellationToken);
        if (output is null)
            return null;
        if (output.Length == 0)
            return [];
        var rows = output.Replace("\r", "\n", StringComparison.Ordinal).Split('\n', StringSplitOptions.RemoveEmptyEntries);
        var separator = Array.FindIndex(rows, row => row.Length >= 5 && row.All(character => character == '-'));
        if (separator <= 0)
            return null;
        var header = rows[separator - 1];
        var named = KnownColumns().Match(header);
        var starts = named.Success
            ? named.Groups["column"].Captures.Select(column => column.Index)
            : PaddedColumns().Matches(header).Select(column => column.Index);
        var columns = starts.Select(index => WingetColumnWidth.Measure(header.AsSpan(0, index))).ToArray();
        if (columns.Length < 3)
            return null;

        var apps = new List<InstalledApp>();
        foreach (var row in rows.Skip(separator + 1))
        {
            cancellationToken.ThrowIfCancellationRequested();
            if (WingetColumnWidth.OffsetAt(row, columns[2]) == row.Length)
                continue;
            string Cell(int index) => row[WingetColumnWidth.OffsetAt(row, columns[index])..
                (index + 1 < columns.Length ? WingetColumnWidth.OffsetAt(row, columns[index + 1]) : row.Length)].Trim();

            var (name, id, version) = (Cell(0), Cell(1), Cell(2));
            if (name.Length > 0 && id.Length > 0 && version.Length > 0 &&
                !name.EndsWith('…') && !id.EndsWith('…') && !version.EndsWith('…') &&
                !string.Equals(version, "Unknown", StringComparison.OrdinalIgnoreCase))
                apps.Add(App(id, name, version));
        }
        return apps;
    }

    [GeneratedRegex(@"^\s*(?<column>Name)\s+(?<column>Id)\s+(?<column>Version)(?:\s+(?<column>Available))?(?:\s+(?<column>Source))?\s*$",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex KnownColumns();

    [GeneratedRegex(@"(?<=^|\s{2})\S")]
    private static partial Regex PaddedColumns();
}
