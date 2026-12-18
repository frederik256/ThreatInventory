using System.Collections.Concurrent;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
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
    ILogger<WindowsFileSystemScanner> logger) : IReportingFileSystemScanner
{
    private const int MaxDirectoryDepth = 256;
    private const int MaxHashBytes = 64 * 1024;

    public async Task<IReadOnlyList<InstalledApp>> ScanAsync(DiscoveryOptions options,
        CancellationToken cancellationToken = default) =>
        (await ScanSnapshotAsync(options, cancellationToken)).Apps;

    public Task<FileSystemSnapshot> ScanSnapshotAsync(DiscoveryOptions options,
        CancellationToken cancellationToken) => ScanSnapshotAsync(options, null, cancellationToken);

    public async Task<FileSystemSnapshot> ScanSnapshotAsync(DiscoveryOptions options,
        Action? fileProcessed, CancellationToken cancellationToken)
    {
        var policy = new ScanPaths(options);
        var targets = options.ScanRoots.Select(Path.GetFullPath).Select(Path.TrimEndingDirectorySeparator)
            .Where(policy.IsInScope).Distinct(ScanPaths.Comparer).OrderBy(path => path.Length).ToArray();
        var roots = new List<string>();
        foreach (var target in targets)
            if (!roots.Any(root => ScanPaths.Contains(root, target)))
                roots.Add(target);

        var apps = new ConcurrentBag<InstalledApp>();
        var fingerprints = new ConcurrentDictionary<string, BinaryFingerprint>(StringComparer.Ordinal);
        var unreadable = new ConcurrentBag<string>();
        void Inaccessible(string path, Exception? exception = null)
        {
            unreadable.Add(path);
            logger.LogDebug("Skipped an unreadable discovery path ({ErrorType}).",
                exception?.GetType().Name ?? "DirectoryDepthLimit");
        }

        await Task.WhenAll(roots.GroupBy(fileSystem.Volume, ScanPaths.Comparer).Select(group => Task.Run(async () =>
        {
            using var gate = new SemaphoreSlim(options.MaxConcurrencyPerDisk);
            var files = group.SelectMany(root => EnumerateFiles(root, policy, options, gate, Inaccessible,
                cancellationToken));
            await Parallel.ForEachAsync(files, new ParallelOptions
            {
                MaxDegreeOfParallelism = options.MaxConcurrencyPerDisk, CancellationToken = cancellationToken
            }, async (path, token) =>
            {
                await gate.WaitAsync(token);
                try
                {
                    using var priority = BackgroundThreadPriority.Enter();
                    using var file = fileSystem.Open(path);
                    if (reader.Read(file, options.MaxPeHeaderReadBytes) is not { } info ||
                        (info.ProductVersion ?? info.FileVersion) is not { } version)
                        return;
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
                }
                catch (Exception ex) when (IsMissing(ex)) { }
                catch (Exception ex) when (IsInaccessible(ex)) { Inaccessible(path, ex); }
                finally
                {
                    gate.Release();
                    fileProcessed?.Invoke();
                }
            });
        }, cancellationToken)));
        return new FileSystemSnapshot(apps.ToArray(), unreadable.ToArray()) { Fingerprints = fingerprints };
    }

    private IEnumerable<string> EnumerateFiles(string root, ScanPaths policy, DiscoveryOptions options,
        SemaphoreSlim gate, Action<string, Exception?> inaccessible, CancellationToken token)
    {
        var active = new HashSet<string>(ScanPaths.Comparer);
        using var paths = Visit(root, root, 0).GetEnumerator();
        while (true)
        {
            string? path;
            gate.Wait(token);
            try
            {
                using var priority = BackgroundThreadPriority.Enter();
                path = paths.MoveNext() ? paths.Current : null;
            }
            finally { gate.Release(); }
            if (path is null)
                yield break;
            yield return path;
        }

        IEnumerable<string> Visit(string path, string physicalPath, int depth)
        {
            token.ThrowIfCancellationRequested();
            if (policy.IsExcluded(path) ||
                (!ScanPaths.Comparer.Equals(path, physicalPath) && policy.IsExcluded(physicalPath)))
                yield break;
            FileAttributes attributes;
            try
            {
                if (depth == 0 && options.SkipReparsePoints && HasReparseParent(path))
                    yield break;
                attributes = fileSystem.Attributes(path);
                if (attributes.HasFlag(FileAttributes.ReparsePoint))
                {
                    if (options.SkipReparsePoints || !attributes.HasFlag(FileAttributes.Directory))
                        yield break;
                    physicalPath = fileSystem.ResolveDirectoryLink(path) ?? physicalPath;
                    if (policy.IsExcluded(physicalPath))
                        yield break;
                }
            }
            catch (Exception ex) when (IsMissing(ex)) { yield break; }
            catch (Exception ex) when (IsInaccessible(ex)) { inaccessible(path, ex); yield break; }
            if (!attributes.HasFlag(FileAttributes.Directory))
            {
                if (ScanPaths.IsProgramFile(path))
                    yield return path;
                yield break;
            }
            if (depth == MaxDirectoryDepth)
            {
                inaccessible(path, null);
                yield break;
            }
            if (!active.Add(physicalPath))
                yield break;
            IEnumerator<string> entries;
            try { entries = fileSystem.Entries(path).GetEnumerator(); }
            catch (Exception ex) when (IsMissing(ex)) { active.Remove(physicalPath); yield break; }
            catch (Exception ex) when (IsInaccessible(ex))
            {
                active.Remove(physicalPath);
                inaccessible(path, ex);
                yield break;
            }
            try
            {
                while (true)
                {
                    string entry;
                    try
                    {
                        if (!entries.MoveNext())
                            break;
                        entry = entries.Current;
                    }
                    catch (Exception ex) when (IsMissing(ex)) { break; }
                    catch (Exception ex) when (IsInaccessible(ex)) { inaccessible(path, ex); break; }
                    foreach (var file in Visit(entry, Path.Combine(physicalPath, Path.GetFileName(entry)), depth + 1))
                        yield return file;
                }
            }
            finally
            {
                entries.Dispose();
                active.Remove(physicalPath);
            }
        }
    }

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
