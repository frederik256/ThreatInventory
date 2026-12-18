using System.IO.Enumeration;
using ThreatInventory.Core.Configuration;

namespace ThreatInventory.Platform.Windows;

internal sealed class ScanPaths(DiscoveryOptions options)
{
    private static readonly HashSet<string> ProgramExtensions = new(StringComparer.OrdinalIgnoreCase)
    {
        ".exe", ".dll", ".sys", ".ocx", ".scr", ".cpl", ".drv", ".efi"
    };

    private readonly string[] _excluded = options.ExcludePaths.Where(Path.IsPathFullyQualified)
        .Select(Path.GetFullPath).ToArray();
    private readonly string[] _roots = options.ScanRoots.Select(Path.GetFullPath).ToArray();

    internal static StringComparison Comparison => OperatingSystem.IsWindows()
        ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal;
    internal static StringComparer Comparer => OperatingSystem.IsWindows()
        ? StringComparer.OrdinalIgnoreCase : StringComparer.Ordinal;

    internal static bool IsProgramFile(string path) =>
        ProgramExtensions.GetAlternateLookup<ReadOnlySpan<char>>().Contains(Path.GetExtension(path.AsSpan()));

    internal static bool Contains(string directory, string path)
    {
        directory = Path.TrimEndingDirectorySeparator(directory);
        return path.Equals(directory, Comparison) || (path.Length > directory.Length &&
            path.StartsWith(directory, Comparison) &&
            (Path.EndsInDirectorySeparator(directory) || path[directory.Length] == Path.DirectorySeparatorChar ||
                path[directory.Length] == Path.AltDirectorySeparatorChar));
    }

    internal static bool IsWindowsSystemPath(string? path)
    {
        if (!OperatingSystem.IsWindows() || !Path.IsPathFullyQualified(path ?? ""))
            return false;
        try { return Contains(Environment.GetFolderPath(Environment.SpecialFolder.Windows), Path.GetFullPath(path!)); }
        catch (Exception ex) when (ex is ArgumentException or NotSupportedException or PathTooLongException)
        {
            return false;
        }
    }

    internal bool IsExcluded(string path)
    {
        if (IsWindowsSystemPath(path) || _excluded.Any(directory => Contains(directory, path)))
            return true;
        if (options.ExcludeGlobs.Count == 0)
            return false;
        var matchingRoots = _roots.Where(root => Contains(root, path));
        foreach (var root in matchingRoots.DefaultIfEmpty(Path.GetPathRoot(path)!))
            for (var item = path; item is not null && Contains(root, item); item = Path.GetDirectoryName(item))
            {
                var relative = Path.GetRelativePath(root, item).Replace('\\', '/');
                foreach (var glob in options.ExcludeGlobs)
                {
                    var pattern = glob.Replace('\\', '/');
                    var target = Path.IsPathFullyQualified(glob) ? item.Replace('\\', '/') :
                        pattern.Contains('/') ? relative : Path.GetFileName(item);
                    if (FileSystemName.MatchesSimpleExpression(pattern, target, OperatingSystem.IsWindows()) ||
                        (pattern.StartsWith("**/", StringComparison.Ordinal) &&
                         FileSystemName.MatchesSimpleExpression(pattern.AsSpan(3), target, OperatingSystem.IsWindows())))
                        return true;
                }
            }
        return false;
    }

    internal bool IsInScope(string path) => _roots.Any(root => Contains(root, path)) && !IsExcluded(path);
}
