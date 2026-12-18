using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.Security.Cryptography;
using System.Security.Cryptography.Pkcs;
using System.Security.Cryptography.X509Certificates;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using ThreatInventory.Core;
using ThreatInventory.Core.Abstractions;
using ThreatInventory.Core.Configuration;
using ThreatInventory.Core.Models;
using ThreatInventory.Core.Secrets;
using ThreatInventory.Core.State;
using ThreatInventory.Platform.Windows;
using Xunit;

namespace ThreatInventory.UnitTests;

public sealed class WindowsDiscoveryTests
{
    [Fact]
    public void PlatformRegistersDiscoveryOnlyOnWindows()
    {
        var services = new ServiceCollection();
        services.AddSingleton(typeof(ILogger<>), typeof(NullLogger<>));
        services.AddOptions<ThreatInventoryOptions>();
        services.AddThreatInventoryWindowsPlatform();
        using var provider = services.BuildServiceProvider();
        Assert.Equal(OperatingSystem.IsWindows() ? 3 : 0, provider.GetServices<IInstalledAppCollector>().Count());
        Assert.Equal(OperatingSystem.IsWindows(), provider.GetService<IFileSystemScanner>() is not null);
    }

    [Fact]
    public async Task RegistryIgnoresSystemComponentsAndIncompleteEntries()
    {
        var registry = new RegistryStub(
            [new("HKCU/32/editor", " Editor ", " 1.2 ", "Vendor", "Install", false),
             new("system", "Windows service", "1", null, null, true),
             new("blank", "  ", "2", null, null, false), new("missingVersion", "Viewer", null, null, null, false)]);
        var collector = new WindowsRegistryAppCollector(registry);
        var editor = Assert.Single(await collector.CollectAsync());
        Assert.Equal("HKCU/32/editor", editor.Id);
        Assert.Equal("Editor", editor.ProductName);
        Assert.Equal("Vendor", editor.Vendor);
        Assert.Equal(new VersionEvidence(DiscoverySource.Registry, "1.2") { Location = "Install" },
            Assert.Single(editor.Evidence));
        Assert.Empty((await new WindowsRegistryAppCollector(new RegistryStub([])).TryCollectSnapshotAsync(default))!);
        Assert.Null(await new WindowsRegistryAppCollector(new RegistryStub(null)).TryCollectSnapshotAsync(default));
    }

    [Theory]
    [InlineData(null, false)]
    [InlineData("{corrupt}", false)]
    [InlineData("[]", true)]
    public async Task MsixDistinguishesEmptySnapshotFromFailures(string? output, bool succeeded)
    {
        var collector = new WindowsMsixAppCollector(new PackageCommands(output));
        Assert.Empty(await collector.CollectAsync());
        Assert.Equal(succeeded, await collector.TryCollectSnapshotAsync(default) is not null);
    }

    [Fact]
    public async Task MsixKeepsOnlyApplicationPackages()
    {
        var collector = new WindowsMsixAppCollector(new PackageCommands("""
            [{"Name":"Vendor.Reader","Version":"1.0.0.0","Publisher":"CN=Vendor","InstallLocation":"Apps"},
             {"Name":"Vendor.Runtime","Version":"2","IsFramework":true},
             {"Name":"Vendor.System","Version":"3","NonRemovable":true},
             {"Name":"Vendor.Resources","Version":"4","IsResourcePackage":true}]
            """));
        var app = Assert.Single(await collector.CollectAsync());
        Assert.Equal("Vendor.Reader", app.ProductName);
        Assert.Equal("CN=Vendor", app.Vendor);
        Assert.Equal("Apps", app.InstallDirectory);
        Assert.Equal(DiscoverySource.Msix, Assert.Single(app.Evidence).Source);
    }

    [Theory]
    [InlineData(null, false)]
    [InlineData("Source agreement is required", false)]
    [InlineData("", true)]
    public async Task WingetDistinguishesEmptySnapshotFromFailures(string? output, bool succeeded)
    {
        var collector = new WindowsWingetAppCollector(new PackageCommands(output));
        Assert.Empty(await collector.CollectAsync());
        Assert.Equal(succeeded, await collector.TryCollectSnapshotAsync(default) is not null);
    }

    [Fact]
    public async Task WingetReadsInstalledVersionNotAvailableVersion()
    {
        var collector = new WindowsWingetAppCollector(new PackageCommands("""
            / progress
            Nom            ID                 Version     Disponible  Source
            -----------------------------------------------------------------
            Example Suite  Vendor.Suite       1.2.0       3.0.0       winget
            Truncated…     Vendor.Truncated   2.0.0                   winget
            """));
        var app = Assert.Single(await collector.CollectAsync());
        Assert.Equal("Vendor.Suite", app.Id);
        Assert.Equal("Example Suite", app.ProductName);
        Assert.Equal("1.2.0", app.InstalledVersion);
        Assert.Equal(DiscoverySource.Winget, Assert.Single(app.Evidence).Source);
    }

    [Fact]
    public async Task WingetParsesSingleSpaceHeadingsAndWideProductNames()
    {
        var collector = new WindowsWingetAppCollector(new PackageCommands("""
            Name Id         Version Available Source
            ----------------------------------------
            应用 Vendor.App 1.2     2.0       winget
            📦é  Vendor.Box 3.4               winget
            """));
        var apps = await collector.CollectAsync();
        Assert.Collection(apps,
            app =>
            {
                Assert.Equal("应用", app.ProductName);
                Assert.Equal("Vendor.App", app.Id);
                Assert.Equal("1.2", app.InstalledVersion);
            },
            app =>
            {
                Assert.Equal("📦é", app.ProductName);
                Assert.Equal("Vendor.Box", app.Id);
                Assert.Equal("3.4", app.InstalledVersion);
            });
    }

    [Fact]
    public void ReadsVersionFromAnActualPortableExecutable()
    {
        using var file = File.OpenRead(typeof(WindowsDiscoveryTests).Assembly.Location);
        var version = new PeVersionInfoReader().Read(file, 64 * 1024);
        Assert.NotNull(version);
        Assert.Equal("ThreatInventory.UnitTests", version.ProductName);
        Assert.False(string.IsNullOrWhiteSpace(version.ProductVersion));
        Assert.False(string.IsNullOrWhiteSpace(version.FileVersion));
    }

    [Fact]
    public void PeReaderKeepsAnEmbeddedSignerAlongsideTheVersionResourcePublisher()
    {
        var pe = File.ReadAllBytes(typeof(WindowsDiscoveryTests).Assembly.Location);
        var baseline = new PeVersionInfoReader().Read(new MemoryStream(pe), 65536);
        Assert.False(string.IsNullOrWhiteSpace(baseline?.Vendor));
        Assert.Null(baseline.Signer);
        using var key = RSA.Create(2048);
        var request = new CertificateRequest("CN=Example Signer", key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        using var cert = request.CreateSelfSigned(DateTimeOffset.UnixEpoch, DateTimeOffset.UnixEpoch.AddDays(1));
        var cms = new SignedCms(new ContentInfo(new byte[] { 1 }));
        cms.ComputeSignature(new CmsSigner(cert));
        var signature = cms.Encode();
        var start = (pe.Length + 7) & ~7;
        var length = 8 + signature.Length;
        Array.Resize(ref pe, start + ((length + 7) & ~7));
        var optionalHeader = BinaryPrimitives.ReadInt32LittleEndian(pe.AsSpan(0x3c)) + 24;
        var directory = optionalHeader +
            (BinaryPrimitives.ReadUInt16LittleEndian(pe.AsSpan(optionalHeader)) == 0x20b ? 112 : 96) + 8 * 4;
        BinaryPrimitives.WriteInt32LittleEndian(pe.AsSpan(directory), start);
        BinaryPrimitives.WriteInt32LittleEndian(pe.AsSpan(directory + 4), pe.Length - start);
        BinaryPrimitives.WriteInt32LittleEndian(pe.AsSpan(start), length);
        BinaryPrimitives.WriteUInt16LittleEndian(pe.AsSpan(start + 4), 0x0200);
        BinaryPrimitives.WriteUInt16LittleEndian(pe.AsSpan(start + 6), 0x0002);
        signature.CopyTo(pe, start + 8);

        using var file = new MemoryStream(pe);
        var version = new PeVersionInfoReader().Read(file, 65536);

        Assert.NotNull(version);
        Assert.Equal(baseline.Vendor, version.Vendor);
        Assert.Equal("Example Signer", version.Signer);
    }

    [Fact]
    public void PeReaderReadsVersionFromFilesLargerThanTwoGiBWithinBudget()
    {
        using var file = File.OpenRead(typeof(WindowsDiscoveryTests).Assembly.Location);
        using var large = new CountingStream(file, (long)int.MaxValue + 1);
        var version = new PeVersionInfoReader().Read(large, 65536);
        Assert.NotNull(version);
        Assert.Equal("ThreatInventory.UnitTests", version.ProductName);
        Assert.InRange(large.BytesRead, 1, 65536);
    }

    [Fact]
    public void PeReaderHonorsReadBudgetAndHandlesTruncatedAndNonPeFiles()
    {
        var reader = new PeVersionInfoReader();
        using var file = File.OpenRead(typeof(WindowsDiscoveryTests).Assembly.Location);
        using var counted = new CountingStream(file);
        Assert.Null(reader.Read(counted, 32));
        Assert.InRange(counted.BytesRead, 1, 32);

        file.Position = 0;
        var truncated = new byte[128];
        file.ReadExactly(truncated);
        using var prefix = new MemoryStream(truncated);
        using var empty = new MemoryStream();
        using var nonPe = new MemoryStream("An ordinary text file"u8.ToArray());
        Assert.Null(reader.Read(prefix, 65536));
        Assert.Null(reader.Read(empty, 65536));
        Assert.Null(reader.Read(nonPe, 65536));
    }

    [Fact]
    public async Task ScannerSkipsExcludedSymlinkedAndUnreadablePaths()
    {
        var root = Path.Combine(Path.GetTempPath(), "discovery");
        var appFolder = Path.Combine(root, "app");
        var included = Path.Combine(appFolder, "app.EXE");
        var blocked = Path.Combine(root, "blocked");
        var ignored = Path.Combine(root, "excluded");
        var glob = Path.Combine(root, "cache");
        var symlink = Path.Combine(root, "link");
        var files = new ScanFileSystemStub
        {
            Directories = [root, appFolder, ignored, glob, symlink],
            Unreadable = [blocked], Links = [symlink],
            Children = new() { [root] = [appFolder, blocked, ignored, glob, symlink], [appFolder] = [included] }
        };
        var options = new DiscoveryOptions
        {
            ScanRoots = [root], ExcludePaths = [ignored], ExcludeGlobs = ["**/cache"], MaxPeHeaderReadBytes = 123
        };
        var reader = new PeReaderStub();
        var result = await Scanner(files, reader).ScanSnapshotAsync(options, default);
        Assert.Equal(included, Assert.Single(result.Apps).Id);
        Assert.Equal(blocked, Assert.Single(result.UnreadablePaths));
        Assert.Equal(123, reader.ReadCap);
        var empty = await Scanner(files, reader).ScanSnapshotAsync(new DiscoveryOptions { ScanRoots = [] }, default);
        Assert.Empty(empty.Apps);
        Assert.Empty(empty.UnreadablePaths);
        var processed = 0;
        await Scanner(files, reader).ScanSnapshotAsync(options, () => Interlocked.Increment(ref processed), default);
        Assert.Equal(1, processed);
    }

    [Fact]
    public async Task ScannerOnlyOpensProgramFilesAndChecksEachTraversedDirectoryOnce()
    {
        var root = Path.Combine(Path.GetTempPath(), "discovery");
        var folder = Path.Combine(root, "ordinary.folder");
        var libraryFolder = Path.Combine(root, "shared");
        var executable = Path.Combine(folder, "app.EXE");
        var library = Path.Combine(libraryFolder, "interop.dll");
        var attributeReads = new ConcurrentDictionary<string, int>();
        var opened = new ConcurrentBag<string>();
        var files = new ScanFileSystemStub
        {
            Directories = [root, folder, libraryFolder],
            Children = new()
            {
                [root] = [folder, libraryFolder, Path.Combine(root, "notes.txt"), Path.Combine(root, "tool"),
                    Path.Combine(root, "script.ps1"), Path.Combine(root, "installer.msi")],
                [folder] = [executable],
                [libraryFolder] = [library]
            },
            ReadAttributes = path => attributeReads.AddOrUpdate(path, 1, (_, reads) => reads + 1),
            OpenFile = path =>
            {
                opened.Add(path);
                return new MemoryStream(path == executable ? "program"u8.ToArray() : new byte[65537]);
            }
        };

        var result = await Scanner(files, new PeReaderStub()).ScanSnapshotAsync(
            new DiscoveryOptions { ScanRoots = [root] }, default);

        Assert.Equal(new[] { executable, library }, opened.Order());
        Assert.Equal(2, result.Apps.Count);
        Assert.Equal(new[] { executable, library }, result.Fingerprints.Keys.Order());
        Assert.Equal(new BinaryFingerprint(7, DateTime.UnixEpoch,
            "a9c449d4fa44e9e5a41c574ae55ce4d9"), result.Fingerprints[executable]);
        Assert.Equal(new BinaryFingerprint(65537, DateTime.UnixEpoch, null), result.Fingerprints[library]);
        Assert.Equal(1, attributeReads[root]);
        Assert.Equal(1, attributeReads[folder]);
        Assert.Equal(1, attributeReads[executable]);
        Assert.Equal(1, attributeReads[library]);
    }

    [Fact]
    public async Task VersionedBinaryWithBlankNameDoesNotInvalidatePersistedManifest()
    {
        var directory = Directory.CreateTempSubdirectory("threatinventory-");
        try
        {
            var root = directory.FullName;
            var folder = Path.Combine(root, "editor");
            var unnamed = Path.Combine(root, " .exe");
            var named = Path.Combine(folder, "Editor.exe");
            var files = new ScanFileSystemStub
            {
                Directories = [root, folder],
                Children = new() { [folder] = [named] }
            };
            var scanner = Scanner(files, new PeReaderStub(null));
            var settings = new ThreatInventoryOptions { Discovery = new DiscoveryOptions { ScanRoots = [unnamed, folder] } };
            var path = Path.Combine(root, "state.json");
            var permissions = new FilePermissionEnforcer();
            var coordinator = new DiscoveryCoordinator([], [scanner], new JsonStateStore(path, permissions),
                Options.Create(settings), TimeProvider.System, NullLogger<DiscoveryCoordinator>.Instance);

            Assert.True(await coordinator.TryTriggerDiscoveryAsync());

            var reloaded = await new JsonStateStore(path, permissions).LoadAsync();
            Assert.NotNull(reloaded.DiscoveryManifest);
            Assert.Equal(2, reloaded.DiscoveryManifest.Entries.Count);
            Assert.Equal(" .exe", Assert.Single(reloaded.DiscoveryManifest.Entries, entry => entry.App.Id == unnamed)
                .App.ProductName);
        }
        finally { directory.Delete(recursive: true); }
    }

    [Fact]
    public async Task ScannerKeepsSeparateFingerprintsForCaseDistinctBinaries()
    {
        if (OperatingSystem.IsWindows())
            return;
        var root = Path.Combine(Path.GetTempPath(), "discovery");
        var first = Path.Combine(root, "App.exe");
        var second = Path.Combine(root, "app.exe");
        var files = new ScanFileSystemStub
        {
            Directories = [root],
            Children = new() { [root] = [first, second] },
            OpenFile = path => new MemoryStream(new byte[path == first ? 1 : 2])
        };

        var result = await Scanner(files, new PeReaderStub())
            .ScanSnapshotAsync(new DiscoveryOptions { ScanRoots = [first, second] }, default);

        Assert.Equal(2, result.Fingerprints.Count);
        Assert.Equal(1, result.Fingerprints[first].Size);
        Assert.Equal(2, result.Fingerprints[second].Size);
    }

    [Fact]
    public async Task ScannerProbesMatchingExecutableBeforeOtherFilesAndPrunesItsFolder()
    {
        var root = Path.Combine(Path.GetTempPath(), "scan");
        var folder = Path.Combine(root, "Editor");
        var nested = Path.Combine(folder, "nested");
        var library = Path.Combine(folder, "aaa.dll");
        var helper = Path.Combine(folder, "aaa.exe");
        var anchor = Path.Combine(folder, "Editor.EXE");
        var sibling = Path.Combine(root, "Viewer");
        var siblingAnchor = Path.Combine(sibling, "viewer.exe");
        var files = new ScanFileSystemStub
        {
            Directories = [root, folder, nested, sibling],
            Children = new() { [root] = [folder, sibling], [folder] = [nested, library, helper, anchor],
                [sibling] = [siblingAnchor] },
            ReadAttributes = path => Assert.DoesNotContain(path, new[] { nested, library, helper }),
            OpenFile = path =>
            {
                Assert.Contains(path, new[] { anchor, siblingAnchor });
                return new MemoryStream();
            }
        };

        var result = await Scanner(files, new PeReaderStub())
            .ScanSnapshotAsync(new DiscoveryOptions { ScanRoots = [root] }, default);

        Assert.Equal(new[] { anchor, siblingAnchor }, result.Fingerprints.Keys.Order(StringComparer.Ordinal));
        Assert.Equal(new[] { anchor, siblingAnchor }, result.Apps.Select(app => app.Id).Order(StringComparer.Ordinal));
        Assert.Empty(result.UnreadablePaths);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task ScannerContinuesBelowConfiguredRootAfterFindingTopLevelExecutable(bool includeAncestor)
    {
        var ancestor = Path.Combine(Path.GetTempPath(), "discovery");
        var root = Path.Combine(ancestor, "Downloads");
        var setup = Path.Combine(root, "setup.exe");
        var helper = Path.Combine(root, "setup-helper.dll");
        var folder = Path.Combine(root, "Editor");
        var anchor = Path.Combine(folder, "Editor.exe");
        var files = new ScanFileSystemStub
        {
            Directories = [ancestor, root, folder],
            Children = new() { [ancestor] = [root], [root] = [setup, helper, folder], [folder] = [anchor] },
            OpenFile = path => path == helper ? throw new InvalidOperationException("Opened an extra root binary.") :
                new MemoryStream()
        };
        var result = await Scanner(files, new PeReaderStub()).ScanSnapshotAsync(
            new DiscoveryOptions { ScanRoots = includeAncestor ? [ancestor, root] : [root] }, default);

        Assert.Equal(new[] { anchor, setup }, result.Apps.Select(app => app.Id).Order(StringComparer.Ordinal));
        Assert.Equal(folder, Assert.Single(result.PrunedPaths));
    }

    [Theory]
    [InlineData(DiscoverySource.Registry)]
    [InlineData(DiscoverySource.Msix)]
    [InlineData(DiscoverySource.Winget)]
    public async Task CoordinatorPrunesRegisteredInstallLocationsIncludingExplicitDescendantRoots(DiscoverySource source)
    {
        var directory = Directory.CreateTempSubdirectory("threatinventory-");
        try
        {
            var root = directory.FullName;
            var installed = Path.Combine(root, "Installed");
            var descendant = Path.Combine(installed, "bin", "program.exe");
            var sibling = Path.Combine(root, "InstalledPortable");
            var anchor = Path.Combine(sibling, "InstalledPortable.exe");
            var files = new ScanFileSystemStub
            {
                Directories = [root, installed, sibling],
                Children = new() { [root] = [installed, sibling], [sibling] = [anchor] },
                ReadAttributes = path => Assert.DoesNotContain(path, new[] { installed, descendant })
            };
            var settings = new ThreatInventoryOptions { Discovery = new DiscoveryOptions { ScanRoots = [root, descendant] } };
            var store = new JsonStateStore(Path.Combine(root, "state.json"), new FilePermissionEnforcer());
            var registryApp = new InstalledApp("installed", "Registered App", "1.0")
            {
                InstallDirectory = $"\"{installed}{Path.DirectorySeparatorChar}\"",
                Evidence = [new(source, "1.0")]
            };
            var coordinator = new DiscoveryCoordinator([new RegisteredSnapshotStub(source, registryApp)],
                [Scanner(files, new PeReaderStub())], store, Options.Create(settings), TimeProvider.System,
                NullLogger<DiscoveryCoordinator>.Instance);

            Assert.True(await coordinator.TryTriggerDiscoveryAsync());

            var manifest = Assert.IsType<ScanManifest>((await store.LoadAsync()).DiscoveryManifest);
            Assert.Equal(2, manifest.Entries.Count);
            Assert.Equal(registryApp.Id, Assert.Single(manifest.Entries, entry => entry.Source == source).App.Id);
            Assert.Equal(anchor, Assert.Single(manifest.Entries, entry => entry.Source == DiscoverySource.FileSystem).App.Id);
            var explicitRoot = await Scanner(files, new PeReaderStub()).ScanSnapshotAsync(
                new DiscoveryOptions { ScanRoots = [descendant] }, [installed], null, default);
            Assert.Empty(explicitRoot.Apps);
        }
        finally { directory.Delete(recursive: true); }
    }

    [Fact]
    public async Task UnreadablePreferredAnchorIsRetainedWhenFallbackPrunesFolder()
    {
        var directory = Directory.CreateTempSubdirectory("threatinventory-");
        try
        {
            var root = directory.FullName;
            var folder = Path.Combine(root, "Editor");
            var preferred = Path.Combine(folder, "Editor.exe");
            var fallback = Path.Combine(folder, "helper.exe");
            var unreadable = false;
            var files = new ScanFileSystemStub
            {
                Directories = [root, folder],
                Children = new() { [root] = [folder], [folder] = [fallback, preferred] },
                OpenFile = path => unreadable && path == preferred
                    ? throw new UnauthorizedAccessException() : new MemoryStream()
            };
            var store = new JsonStateStore(Path.Combine(root, "state.json"), new FilePermissionEnforcer());
            var options = Options.Create(new ThreatInventoryOptions { Discovery = new DiscoveryOptions { ScanRoots = [root] } });

            var original = Assert.Single(await Scan());
            Assert.Equal(preferred, original.App.Id);
            unreadable = true;
            var withFallback = await Scan();
            Assert.Equal(original.App.InstalledVersion,
                Assert.Single(withFallback, entry => entry.App.Id == preferred).App.InstalledVersion);
            Assert.Equal(original.Binary, Assert.Single(withFallback, entry => entry.App.Id == preferred).Binary);
            Assert.Contains(withFallback, entry => entry.App.Id == fallback);

            files.Children[folder] = [fallback];
            Assert.Equal(fallback, Assert.Single(await Scan()).App.Id);

            async Task<IReadOnlyList<ScanManifestEntry>> Scan()
            {
                var coordinator = new DiscoveryCoordinator([], [Scanner(files, new PeReaderStub())], store, options,
                    TimeProvider.System, NullLogger<DiscoveryCoordinator>.Instance);
                Assert.True(await coordinator.TryTriggerDiscoveryAsync());
                return (await store.LoadAsync()).DiscoveryManifest!.Entries;
            }
        }
        finally { directory.Delete(recursive: true); }
    }

    [Fact]
    public async Task AppFirstScansRetirePrunedEntriesAndTrackAnchorChangesAndRemovals()
    {
        var directory = Directory.CreateTempSubdirectory("threatinventory-");
        try
        {
            var root = directory.FullName;
            var folder = Path.Combine(root, "Editor");
            var nested = Path.Combine(folder, "nested");
            var anchor = Path.Combine(folder, "Editor.exe");
            var legacyBinary = Path.Combine(nested, "helper.dll");
            var contents = "initial"u8.ToArray();
            var files = new ScanFileSystemStub
            {
                Directories = [root, folder, nested],
                Children = new() { [root] = [folder], [folder] = [nested], [nested] = [legacyBinary] },
                OpenFile = _ => new MemoryStream(contents)
            };
            var path = Path.Combine(root, "state.json");
            var permissions = new FilePermissionEnforcer();
            var store = new JsonStateStore(path, permissions);

            Assert.Equal(legacyBinary, (await Scan(new PeReaderStub())).App.Id);

            files.Children[folder] = [nested, anchor];
            var added = await Scan(new PeReaderStub());
            Assert.Equal(anchor, added.App.Id);
            Assert.Equal("1.2", added.App.InstalledVersion);
            contents = "revised"u8.ToArray();
            var updated = await Scan(new PeReaderStub(version: "2.0"));
            Assert.Equal("2.0", updated.App.InstalledVersion);
            Assert.NotEqual(added.Binary!.Md5, updated.Binary!.Md5);

            files.Children[root] = [];
            Assert.True(await Coordinator(new PeReaderStub()).TryTriggerDiscoveryAsync());
            var removed = await store.LoadAsync();
            Assert.Empty(removed.DiscoveryManifest!.Entries);
            Assert.Empty(removed.Apps);

            async Task<ScanManifestEntry> Scan(IPeVersionInfoReader reader)
            {
                Assert.True(await Coordinator(reader).TryTriggerDiscoveryAsync());
                return Assert.Single((await store.LoadAsync()).DiscoveryManifest!.Entries);
            }

            DiscoveryCoordinator Coordinator(IPeVersionInfoReader reader) => new([], [Scanner(files, reader)],
                new JsonStateStore(path, permissions), Options.Create(new ThreatInventoryOptions
                { Discovery = new DiscoveryOptions { ScanRoots = [root] } }), TimeProvider.System,
                NullLogger<DiscoveryCoordinator>.Instance);
        }
        finally { directory.Delete(recursive: true); }
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task ScannerSkipsRootsUnderReparseParents(bool scanDirectory)
    {
        var root = Path.Combine(Path.GetTempPath(), "discovery");
        var link = Path.Combine(root, "link");
        var folder = Path.Combine(link, "folder");
        var file = Path.Combine(folder, "app.exe");
        var files = new ScanFileSystemStub
        {
            Directories = [root, folder],
            Links = [link],
            Children = new() { [folder] = [file] },
            OpenFile = _ => throw new InvalidOperationException("Opened a file through a reparse point.")
        };

        var result = await Scanner(files, new PeReaderStub()).ScanSnapshotAsync(
            new DiscoveryOptions { ScanRoots = [scanDirectory ? folder : file] }, default);

        Assert.Empty(result.Apps);
        Assert.Empty(result.UnreadablePaths);
    }

    [Fact]
    public async Task ScannerDoesNotTraverseExcludedResolvedDescendantsThroughAllowedLink()
    {
        var root = Path.Combine(Path.GetTempPath(), "scan");
        var link = Path.Combine(root, "link");
        var target = Path.Combine(Path.GetTempPath(), "target");
        var excluded = Path.Combine(target, "excluded");
        var linkedExcluded = Path.Combine(link, "excluded");
        var linkedGlob = Path.Combine(link, "cache");
        var included = Path.Combine(link, "included.exe");
        var files = new ScanFileSystemStub
        {
            Directories = [root, link, linkedExcluded, linkedGlob],
            Links = [link],
            LinkTargets = new() { [link] = target },
            Children = new() { [root] = [link], [link] = [included, linkedExcluded, linkedGlob] }
        };
        var options = new DiscoveryOptions
        {
            ScanRoots = [root], ExcludePaths = [excluded],
            ExcludeGlobs = [Path.Combine(target, "cache")], SkipReparsePoints = false
        };
        var result = await Scanner(files, new PeReaderStub()).ScanSnapshotAsync(options, default);
        Assert.Equal(included, Assert.Single(result.Apps).Id);
        Assert.Empty(result.UnreadablePaths);
    }

    [Fact]
    public async Task ScannerReadsDifferentVolumesTogetherButKeepsSameVolumeWorkBounded()
    {
        var root = Path.Combine(Path.GetTempPath(), "discovery");
        var first = Path.Combine(root, "first.exe");
        var alias = Path.Combine(root, "alias.dll");
        var second = Path.Combine(root, "second.exe");
        using var overlap = new Barrier(2);
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        var volumes = new ConcurrentDictionary<string, int>();
        var firstSeen = new ConcurrentDictionary<string, byte>();
        var files = new ScanFileSystemStub
        {
            VolumeFor = path => path == second ? "second" : "first",
            OpenFile = path =>
            {
                var volume = path == second ? "second" : "first";
                Assert.Equal(1, volumes.AddOrUpdate(volume, 1, (_, active) => active + 1));
                if (firstSeen.TryAdd(volume, 0))
                    Assert.True(overlap.SignalAndWait(TimeSpan.FromSeconds(5), timeout.Token));
                return new TrackedStream(() => volumes.AddOrUpdate(volume, 0, (_, active) => active - 1));
            }
        };
        var options = new DiscoveryOptions { ScanRoots = [first, alias, second], MaxConcurrencyPerDisk = 1 };
        var result = await Scanner(files, new PeReaderStub()).ScanAsync(options, timeout.Token);
        Assert.Equal(3, result.Count);
        Assert.All(volumes, volume => Assert.Equal(0, volume.Value));
    }

    private static WindowsFileSystemScanner Scanner(IScanFileSystem files, IPeVersionInfoReader reader) =>
        new(files, reader, NullLogger<WindowsFileSystemScanner>.Instance);

    private sealed class RegistryStub(UninstallEntry[]? entries) : IUninstallRegistry
    {
        public IEnumerable<UninstallEntry> Read() => entries ?? throw new UnauthorizedAccessException();
    }

    private sealed class PackageCommands(string? output) : IWindowsPackageCommands
    {
        public Task<string?> GetMsixAsync(CancellationToken cancellationToken) => Task.FromResult(output);
        public Task<string?> GetWingetAsync(CancellationToken cancellationToken) => Task.FromResult(output);
    }

    private sealed class RegisteredSnapshotStub(DiscoverySource source, InstalledApp app) : IRegisteredAppSnapshot
    {
        public DiscoverySource Source => source;

        public Task<IReadOnlyList<InstalledApp>> CollectAsync(CancellationToken cancellationToken) =>
            Task.FromResult<IReadOnlyList<InstalledApp>>([app]);

        public Task<IReadOnlyList<InstalledApp>?> TryCollectSnapshotAsync(CancellationToken cancellationToken) =>
            Task.FromResult<IReadOnlyList<InstalledApp>?>([app]);
    }

    private sealed class PeReaderStub(string? productName = "Editor", string version = "1.2") : IPeVersionInfoReader
    {
        public int ReadCap { get; private set; }
        public PeVersionInfo Read(Stream file, int maxBytes)
        {
            ReadCap = maxBytes;
            return new(productName, "Vendor", version, "1.2.3");
        }
    }

    private sealed class ScanFileSystemStub : IScanFileSystem
    {
        public string[] Directories { get; init; } = [];
        public string[] Unreadable { get; init; } = [];
        public string[] Links { get; init; } = [];
        public Dictionary<string, string[]> Children { get; init; } = new();
        public Dictionary<string, string> LinkTargets { get; init; } = new();
        public Func<string, string> VolumeFor { get; init; } = _ => "volume";
        public Action<string>? ReadAttributes { get; init; }
        public Func<string, Stream> OpenFile { get; init; } = _ => new MemoryStream();
        public string Volume(string path) => VolumeFor(path);
        public FileAttributes Attributes(string path)
        {
            ReadAttributes?.Invoke(path);
            return Unreadable.Contains(path) ? throw new UnauthorizedAccessException() :
                Links.Contains(path) ? FileAttributes.Directory | FileAttributes.ReparsePoint :
                Directories.Contains(path) ? FileAttributes.Directory : FileAttributes.Normal;
        }
        public IEnumerable<string> Entries(string path) => Children.GetValueOrDefault(path) ??
            throw new InvalidOperationException("An excluded directory was traversed.");
        public string? ResolveDirectoryLink(string path) => LinkTargets.GetValueOrDefault(path) ??
            throw new InvalidOperationException("Followed a reparse point.");
        public DateTime GetLastWriteTimeUtc(string path) => DateTime.UnixEpoch;
        public Stream Open(string path) => OpenFile(path);
    }

    private sealed class TrackedStream(Action closed) : MemoryStream
    {
        protected override void Dispose(bool disposing)
        {
            if (disposing)
                closed();
            base.Dispose(disposing);
        }
    }

    private sealed class CountingStream(Stream inner, long? length = null) : Stream
    {
        public int BytesRead { get; private set; }
        public override bool CanRead => true;
        public override bool CanSeek => true;
        public override bool CanWrite => false;
        public override long Length => length ?? inner.Length;
        public override long Position { get => inner.Position; set => inner.Position = value; }
        public override long Seek(long offset, SeekOrigin origin) => inner.Seek(offset, origin);
        public override int Read(byte[] buffer, int offset, int count) => Read(buffer.AsSpan(offset, count));
        public override int Read(Span<byte> buffer)
        {
            var count = inner.Read(buffer);
            BytesRead += count;
            return count;
        }
        public override void Flush() => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
    }
}
