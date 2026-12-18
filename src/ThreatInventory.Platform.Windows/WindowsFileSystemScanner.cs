using System.Collections.Concurrent;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Threading.Channels;
using Microsoft.Extensions.Logging;
using ThreatInventory.Core.Abstractions;
using ThreatInventory.Core.Configuration;
using ThreatInventory.Core.Models;

namespace ThreatInventory.Platform.Windows;

internal interface IScanFileSystem
{
    string Volume(string path);
    FileAttributes Attributes(string path);
    IEnumerable<string> Entries(string path);
    string? ResolveDirectoryLink(string path);
    DateTime GetLastWriteTimeUtc(string path);
    Stream Open(string path);
}

internal sealed class ScanFileSystem : IScanFileSystem
{
    public string Volume(string path)
    {
        if (OperatingSystem.IsWindows())
        {
            var volumePath = new char[32768];
            if (GetVolumePathName(path, volumePath, (uint)volumePath.Length))
            {
                var root = new string(volumePath, 0, Array.IndexOf(volumePath, '\0'));
                var name = new char[64];
                if (GetVolumeNameForVolumeMountPoint(root, name, (uint)name.Length))
                    return new string(name, 0, Array.IndexOf(name, '\0'));
                return root;
            }
        }
        return Path.GetPathRoot(path)!;
    }

    public FileAttributes Attributes(string path) => File.GetAttributes(path);
    public IEnumerable<string> Entries(string path) => Directory.EnumerateFileSystemEntries(path);
    public string? ResolveDirectoryLink(string path) => Directory.ResolveLinkTarget(path, returnFinalTarget: true)?.FullName;
    public DateTime GetLastWriteTimeUtc(string path) => File.GetLastWriteTimeUtc(path);
    public Stream Open(string path) => new FileStream(path, FileMode.Open, FileAccess.Read,
        FileShare.ReadWrite | FileShare.Delete, bufferSize: 0, FileOptions.RandomAccess);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, ExactSpelling = true, EntryPoint = "GetVolumePathNameW")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GetVolumePathName(string fileName, [Out] char[] volumePathName, uint bufferLength);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, ExactSpelling = true, EntryPoint = "GetVolumeNameForVolumeMountPointW")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GetVolumeNameForVolumeMountPoint(string mountPoint, [Out] char[] name, uint bufferLength);
}

internal sealed class WindowsFileSystemScanner(IScanFileSystem fileSystem, IPeVersionInfoReader reader,
    ILogger<WindowsFileSystemScanner> logger) : IAppFirstFileSystemScanner
{
    private const int MaxDirectoryDepth = 256;
    private const int MaxHashBytes = 64 * 1024;

    public async Task<IReadOnlyList<InstalledApp>> ScanAsync(DiscoveryOptions options,
        CancellationToken cancellationToken = default) =>
        (await ScanSnapshotAsync(options, cancellationToken)).Apps;

    public Task<FileSystemSnapshot> ScanSnapshotAsync(DiscoveryOptions options,
        CancellationToken cancellationToken) => ScanSnapshotAsync(options, null, cancellationToken);

    public Task<FileSystemSnapshot> ScanSnapshotAsync(DiscoveryOptions options,
        Action? fileProcessed, CancellationToken cancellationToken) =>
        ScanSnapshotAsync(options, [], fileProcessed, cancellationToken);

    public async Task<FileSystemSnapshot> ScanSnapshotAsync(DiscoveryOptions options,
        IReadOnlyCollection<string> registeredRoots, Action? fileProcessed, CancellationToken cancellationToken)
    {
        var policy = new ScanPaths(options);
        var identified = registeredRoots.ToHashSet(ScanPaths.Comparer);
        var targets = options.ScanRoots.Select(Path.GetFullPath).Select(Path.TrimEndingDirectorySeparator)
            .Where(path => policy.IsInScope(path) && !IsRegistered(path))
            .ToHashSet(ScanPaths.Comparer);
        var roots = new List<string>();
        foreach (var target in targets.OrderBy(path => path.Length))
            if (!roots.Any(root => ScanPaths.Contains(root, target)))
                roots.Add(target);

        var apps = new ConcurrentBag<InstalledApp>();
        var fingerprints = new ConcurrentDictionary<string, BinaryFingerprint>(StringComparer.Ordinal);
        var unreadable = new ConcurrentBag<string>();
        var pruned = new ConcurrentBag<string>();
        void Inaccessible(string path, Exception? exception = null)
        {
            unreadable.Add(path);
            logger.LogDebug("Skipped an unreadable discovery path ({ErrorType}).",
                exception?.GetType().Name ?? "DirectoryDepthLimit");
        }

        await Task.WhenAll(roots.GroupBy(fileSystem.Volume, ScanPaths.Comparer).Select(group =>
        {
            var work = Channel.CreateUnbounded<ScanTarget>();
            var pending = 0;
            foreach (var root in group)
            {
                work.Writer.TryWrite(new ScanTarget(root, root, 0));
                pending++;
            }
            return Parallel.ForEachAsync(work.Reader.ReadAllAsync(), new ParallelOptions
            {
                MaxDegreeOfParallelism = options.MaxConcurrencyPerDisk, CancellationToken = cancellationToken
            }, (target, token) =>
            {
                try
                {
                    using var priority = BackgroundThreadPriority.Enter();
                    if ((target.Parent is null ? Inspect(target, token, out _) : target) is { } directory)
                        Visit(directory, token, Schedule);
                }
                finally
                {
                    if (Interlocked.Decrement(ref pending) == 0)
                        work.Writer.Complete();
                }
                return ValueTask.CompletedTask;

                void Schedule(ScanTarget child)
                {
                    if (Interlocked.Increment(ref pending) <= options.MaxConcurrencyPerDisk * 2L)
                        work.Writer.TryWrite(child);
                    else
                    {
                        Interlocked.Decrement(ref pending);
                        Visit(child, token, Schedule);
                    }
                }
            });
        }));
        return new FileSystemSnapshot(apps.ToArray(), unreadable.ToArray())
        {
            Fingerprints = fingerprints,
            PrunedPaths = registeredRoots.Concat(pruned).ToArray()
        };

        bool IsRegistered(string path)
        {
            for (var ancestor = path; ancestor is not null && identified.Count > 0;
                ancestor = Path.GetDirectoryName(ancestor))
                if (identified.Contains(ancestor))
                    return true;
            return false;
        }

        ScanTarget? Inspect(ScanTarget target, CancellationToken token, out bool match, bool probe = true)
        {
            match = false;
            var (path, physicalPath, depth, _) = target;
            token.ThrowIfCancellationRequested();
            if (policy.IsExcluded(path) ||
                (!ScanPaths.Comparer.Equals(path, physicalPath) && policy.IsExcluded(physicalPath)))
                return null;
            if (identified.Contains(path))
                return null;
            if (identified.Contains(physicalPath))
            {
                pruned.Add(path);
                return null;
            }
            try
            {
                if (depth == 0 && options.SkipReparsePoints && HasReparseParent(path))
                    return null;
                var attributes = fileSystem.Attributes(path);
                if (attributes.HasFlag(FileAttributes.ReparsePoint))
                {
                    if (options.SkipReparsePoints || !attributes.HasFlag(FileAttributes.Directory))
                        return null;
                    physicalPath = fileSystem.ResolveDirectoryLink(path) ?? physicalPath;
                    if (policy.IsExcluded(physicalPath))
                        return null;
                    if (IsRegistered(physicalPath))
                    {
                        pruned.Add(path);
                        return null;
                    }
                }
                if (attributes.HasFlag(FileAttributes.Directory))
                    return target with { PhysicalPath = physicalPath };
            }
            catch (Exception ex) when (IsMissing(ex)) { return null; }
            catch (Exception ex) when (IsInaccessible(ex)) { Inaccessible(path, ex); return null; }
            match = probe && ScanPaths.IsProgramFile(path) && Probe(path);
            return null;
        }

        void Visit(ScanTarget directory, CancellationToken token, Action<ScanTarget> schedule)
        {
            var (path, physicalPath, depth, parent) = directory;
            token.ThrowIfCancellationRequested();
            if (depth == MaxDirectoryDepth)
            {
                Inaccessible(path);
                return;
            }
            for (var ancestor = parent; ancestor is not null; ancestor = ancestor.Parent)
                if (ScanPaths.Comparer.Equals(physicalPath, ancestor.PhysicalPath))
                    return;

            var entries = new List<string>();
            try
            {
                foreach (var entry in fileSystem.Entries(path))
                {
                    token.ThrowIfCancellationRequested();
                    entries.Add(entry);
                }
            }
            catch (Exception ex) when (IsMissing(ex)) { }
            catch (Exception ex) when (IsInaccessible(ex)) { Inaccessible(path, ex); }

            var folderName = Path.GetFileName(path);
            var children = new List<ScanTarget>();
            var canPrune = !targets.Contains(path);
            var foundAnchor = false;
            foreach (var entry in entries.OrderBy(ProbeOrder).ThenBy(entry => entry, StringComparer.Ordinal))
            {
                var child = new ScanTarget(entry, Path.Combine(physicalPath, Path.GetFileName(entry)), depth + 1, directory);
                if (Inspect(child, token, out var match, probe: !foundAnchor) is { } subdirectory)
                    children.Add(subdirectory);
                if (match)
                {
                    foundAnchor = true;
                    if (canPrune)
                    {
                        pruned.Add(path);
                        return;
                    }
                }
            }
            foreach (var child in children)
                schedule(child);

            int ProbeOrder(string entry) => Path.GetExtension(entry).Equals(".exe", StringComparison.OrdinalIgnoreCase)
                ? (string.Equals(Path.GetFileNameWithoutExtension(entry), folderName, StringComparison.OrdinalIgnoreCase) ? 0 : 1)
                : ScanPaths.IsProgramFile(entry) ? 2 : 3;
        }

        bool Probe(string path)
        {
            try
            {
                using var file = fileSystem.Open(path);
                if (reader.Read(file, options.MaxPeHeaderReadBytes) is not { } info ||
                    (info.ProductVersion ?? info.FileVersion) is not { } version)
                    return false;
                var name = info.ProductName ?? Path.GetFileNameWithoutExtension(path);
                if (string.IsNullOrWhiteSpace(name))
                    name = Path.GetFileName(path);
                var evidence = new[] { info.ProductVersion, info.FileVersion }.OfType<string>()
                    .Distinct(StringComparer.Ordinal).Select(item => new VersionEvidence(DiscoverySource.FileSystem, item)
                    { Location = path, IsFileVersion = item != info.ProductVersion }).ToArray();
                var size = file.Length;
                var modified = fileSystem.GetLastWriteTimeUtc(path);
                string? hash = null;
                if (size <= Math.Min(MaxHashBytes, options.MaxPeHeaderReadBytes))
                {
                    file.Position = 0;
                    var bytes = new byte[(int)size];
                    file.ReadExactly(bytes);
                    hash = Convert.ToHexStringLower(MD5.HashData(bytes));
                }
                fingerprints[path] = new BinaryFingerprint(size, modified, hash);
                apps.Add(new InstalledApp(path, name, version)
                {
                    Vendor = info.Vendor, Signer = info.Signer, InstallDirectory = Path.GetDirectoryName(path),
                    Evidence = evidence
                });
                return true;
            }
            catch (Exception ex) when (IsMissing(ex)) { return false; }
            catch (Exception ex) when (IsInaccessible(ex)) { Inaccessible(path, ex); return false; }
            finally { fileProcessed?.Invoke(); }
        }
    }

    private sealed record ScanTarget(string Path, string PhysicalPath, int Depth, ScanTarget? Parent = null);

    private bool HasReparseParent(string path)
    {
        for (var item = Path.GetDirectoryName(path); item is not null; item = Path.GetDirectoryName(item))
            if (fileSystem.Attributes(item).HasFlag(FileAttributes.ReparsePoint))
                return true;
        return false;
    }

    private static bool IsMissing(Exception exception) =>
        exception is FileNotFoundException or DirectoryNotFoundException;
    private static bool IsInaccessible(Exception exception) =>
        exception is IOException or UnauthorizedAccessException or System.Security.SecurityException;

    private readonly struct BackgroundThreadPriority(bool restore) : IDisposable
    {
        internal static BackgroundThreadPriority Enter() =>
            new(OperatingSystem.IsWindows() && SetThreadPriority(GetCurrentThread(), 0x00010000));

        public void Dispose()
        {
            if (restore)
                SetThreadPriority(GetCurrentThread(), 0x00020000);
        }

        [DllImport("kernel32.dll")]
        private static extern IntPtr GetCurrentThread();

        [DllImport("kernel32.dll")]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool SetThreadPriority(IntPtr thread, int priority);
    }
}
