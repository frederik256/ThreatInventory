using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using ThreatInventory.Core.Abstractions;
using ThreatInventory.Core.Models;
using ThreatInventory.Core.Secrets;
using ThreatInventory.Core.State;
using Xunit;

namespace ThreatInventory.UnitTests;

[CollectionDefinition("Systemd credentials", DisableParallelization = true)]
public sealed class SystemdCredentialsCollection;

[Collection("Systemd credentials")]
public sealed class FilePersistenceTests : IDisposable
{
    private readonly string _directory = Path.Combine(Path.GetTempPath(), "ThreatInventory-" + Guid.NewGuid().ToString("N"));
    private readonly FilePermissionEnforcer _permissions = new();
    private string StatePath => Path.Combine(_directory, "data", "state.json");
    private string SecretsPath => Path.Combine(_directory, "data", "secrets.dat");

    [Fact]
    public async Task MissingFilesReturnFreshEmptyModels()
    {
        var state = await new JsonStateStore(StatePath, _permissions).LoadAsync();
        var secrets = await CreateSecretsStore().LoadAsync();

        Assert.Equal(1, state.SchemaVersion);
        Assert.Empty(state.Apps);
        Assert.Empty(state.Findings);
        Assert.Empty(state.Snoozes);
        Assert.Empty(state.FeedCache);
        Assert.Equal(1, secrets.SchemaVersion);
        Assert.Null(secrets.SmtpPassword);
        Assert.Null(secrets.McpBearerToken);
        Assert.False(Directory.Exists(_directory));
    }

    [Fact]
    public async Task StateRoundTripsAndOverwrites()
    {
        var store = new JsonStateStore(StatePath, _permissions);
        var now = DateTimeOffset.UtcNow;
        var state = new ThreatInventoryState
        {
            LastDiscoveryScanUtc = now,
            LastIntelScanUtc = now,
            Apps = [new("app", "Editor", "1.0") { Evidence = [new(DiscoverySource.FileSystem, "1.0")] }],
            Findings = [new("finding", "app", FindingType.Outdated, FindingSeverity.Medium)],
            Snoozes = [new("finding", now.AddDays(1), "Later")],
            FeedCache = [new("vendor", now) { ETag = "\"example\"" }]
        };

        await store.SaveAsync(state);
        var loaded = await store.LoadAsync();
        Assert.Equal(now, loaded.LastDiscoveryScanUtc);
        Assert.Equal(now, loaded.LastIntelScanUtc);
        Assert.Equal("1.0", Assert.Single(Assert.Single(loaded.Apps).Evidence).Version);
        Assert.Equal(state.Findings, loaded.Findings);
        Assert.Equal(state.Snoozes, loaded.Snoozes);
        Assert.Equal(state.FeedCache, loaded.FeedCache);

        var previous = await File.ReadAllBytesAsync(StatePath);
        await store.SaveAsync(new());
        Assert.Empty((await store.LoadAsync()).Apps);
        Assert.Equal(previous, await File.ReadAllBytesAsync(StatePath + ".bak"));
        Assert.Equal(2, Directory.GetFiles(Path.GetDirectoryName(StatePath)!).Length);
    }

    [Fact]
    public async Task IntelligenceSnapshotPayloadAndValidatorsRoundTrip()
    {
        var store = new JsonStateStore(StatePath, _permissions);
        var snapshot = new FeedCacheEntry("vendor", DateTimeOffset.UnixEpoch)
        {
            SourceUrl = "https://example.com/releases",
            ETag = "\"snapshot\"",
            LastModifiedUtc = DateTimeOffset.UnixEpoch,
            Payload = "{}"u8.ToArray()
        };

        await store.SaveAsync(new() { FeedCache = [snapshot] });
        var loaded = Assert.Single((await store.LoadAsync()).FeedCache);

        Assert.Equal(snapshot.SourceUrl, loaded.SourceUrl);
        Assert.Equal(snapshot.ETag, loaded.ETag);
        Assert.Equal(snapshot.LastModifiedUtc, loaded.LastModifiedUtc);
        Assert.Equal(snapshot.Payload, loaded.Payload);
    }

    [Fact]
    public async Task FailedReplacementPreservesStateAndCleansTemporaryFile()
    {
        var store = new JsonStateStore(StatePath, _permissions);
        await store.SaveAsync(new() { Apps = [new("app", "Editor", "1.0")] });

        var failingStore = new JsonStateStore(StatePath, new FailingWriter(_permissions));
        await Assert.ThrowsAsync<NotSupportedException>(() => failingStore.SaveAsync(new()));

        Assert.Single((await store.LoadAsync()).Apps);
        Assert.Equal(StatePath, Assert.Single(Directory.GetFiles(Path.GetDirectoryName(StatePath)!)));
    }

    [Fact]
    public async Task MismatchedReadBackLeavesStateUntouched()
    {
        var store = new JsonStateStore(StatePath, _permissions);
        await store.SaveAsync(new() { Apps = [new("app", "Editor", "1.0")] });
        var before = await File.ReadAllBytesAsync(StatePath);

        var corruptingStore = new JsonStateStore(StatePath, new CorruptingWriter(_permissions));
        var error = await Assert.ThrowsAsync<InvalidDataException>(() => corruptingStore.SaveAsync(new()));

        Assert.Contains("did not match the intended contents", error.Message);
        Assert.Equal(before, await File.ReadAllBytesAsync(StatePath));
        Assert.Equal(StatePath, Assert.Single(Directory.GetFiles(Path.GetDirectoryName(StatePath)!)));
    }

    [Fact]
    public async Task ConcurrentLoadsSeeOnlyWholeStateSnapshots()
    {
        var store = new JsonStateStore(StatePath, _permissions);
        await store.SaveAsync(new() { Apps = [new("0", "Editor", "0")] });

        var operations = Enumerable.Range(1, 12).Select(async index =>
        {
            var version = index.ToString();
            await store.SaveAsync(new() { Apps = [new(version, "Editor", version)] });
            var app = Assert.Single((await store.LoadAsync()).Apps);
            Assert.Equal(app.Id, app.InstalledVersion);
        });

        await Task.WhenAll(operations);
        Assert.True(File.Exists(StatePath));
        Assert.True(File.Exists(StatePath + ".bak"));
        Assert.Equal(2, Directory.GetFiles(Path.GetDirectoryName(StatePath)!).Length);
    }

    [Theory]
    [InlineData("{\"schemaVersion\":2}")]
    [InlineData("{}")]
    [InlineData("{")]
    public async Task RejectsUnsupportedOrMalformedState(string json)
    {
        _permissions.EnsureDirectory(Path.GetDirectoryName(StatePath)!);
        await File.WriteAllTextAsync(StatePath, json);

        await Assert.ThrowsAsync<InvalidDataException>(() => new JsonStateStore(StatePath, _permissions).LoadAsync());
    }

    [Theory]
    [InlineData("[]")]
    [InlineData("{\"schemaVersion\":2,\"entries\":[]}")]
    [InlineData("{\"schemaVersion\":1,\"entries\":[null]}")]
    [InlineData("{\"schemaVersion\":1,\"entries\":[{\"source\":\"Registry\",\"app\":null}]}")]
    public async Task InvalidManifestDoesNotDiscardAnOtherwiseValidState(string manifest)
    {
        _permissions.EnsureDirectory(Path.GetDirectoryName(StatePath)!);
        await File.WriteAllTextAsync(StatePath, $$"""
            {"schemaVersion":1,"discoveryManifest":{{manifest}},
             "apps":[{"id":"app","productName":"Editor","installedVersion":"1.0"}]}
            """);

        var state = await new JsonStateStore(StatePath, _permissions).LoadAsync();

        Assert.Null(state.DiscoveryManifest);
        Assert.Equal("Editor", Assert.Single(state.Apps).ProductName);
    }

    [Fact]
    public async Task LegacyManifestKeepsBinaryMetadataWithoutAnMd5Hash()
    {
        _permissions.EnsureDirectory(Path.GetDirectoryName(StatePath)!);
        await File.WriteAllTextAsync(StatePath, """
            {
              "schemaVersion": 1,
              "discoveryManifest": {
                "schemaVersion": 1,
                "entries": [{
                  "source": "FileSystem",
                  "app": {"id": "editor.exe", "productName": "Editor", "installedVersion": "1.0"},
                  "binary": {
                    "size": 4096,
                    "lastWriteTimeUtc": "1970-01-01T00:00:00Z",
                    "sha256": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
                  }
                }]
              }
            }
            """);

        var state = await new JsonStateStore(StatePath, _permissions).LoadAsync();

        var manifest = Assert.IsType<ScanManifest>(state.DiscoveryManifest);
        var entry = Assert.Single(manifest.Entries);
        Assert.Equal("editor.exe", entry.App.Id);
        Assert.Equal(new BinaryFingerprint(4096, DateTime.UnixEpoch, null), entry.Binary);
    }

    [Fact]
    public async Task SecretsRoundTripAndReplaceOldValues()
    {
        var store = CreateSecretsStore();
        var now = DateTimeOffset.UtcNow;
        await store.SaveAsync(new() { SmtpPassword = "old-password", McpBearerToken = "old-token" });
        var previous = await File.ReadAllBytesAsync(SecretsPath);
        await store.SaveAsync(new() { McpBearerToken = "new-token", UpdatedAtUtc = now });
        var loaded = await store.LoadAsync();

        Assert.Null(loaded.SmtpPassword);
        Assert.Equal("new-token", loaded.McpBearerToken);
        Assert.Equal(now, loaded.UpdatedAtUtc);
        Assert.Equal(previous, await File.ReadAllBytesAsync(SecretsPath + ".bak"));
        Assert.Equal(2, Directory.GetFiles(Path.GetDirectoryName(SecretsPath)!).Length);
        await Assert.ThrowsAsync<InvalidDataException>(() => store.SaveAsync(new() { SchemaVersion = 42 }));
    }

    [Fact]
    public async Task FailedSecretsReadBackLeavesLiveAndBackupUntouched()
    {
        var store = CreateSecretsStore();
        await store.SaveAsync(new() { McpBearerToken = "old-token" });
        await store.SaveAsync(new() { McpBearerToken = "current-token" });
        var liveBefore = await File.ReadAllBytesAsync(SecretsPath);
        var backupBefore = await File.ReadAllBytesAsync(SecretsPath + ".bak");

        var failingStore = new FileSecretsStore(SecretsPath, new UnreadableSecretsProtector(), _permissions);
        await Assert.ThrowsAsync<CryptographicException>(() => failingStore.SaveAsync(new() { McpBearerToken = "new-token" }));

        Assert.Equal(liveBefore, await File.ReadAllBytesAsync(SecretsPath));
        Assert.Equal(backupBefore, await File.ReadAllBytesAsync(SecretsPath + ".bak"));
        Assert.Equal(2, Directory.GetFiles(Path.GetDirectoryName(SecretsPath)!).Length);
    }

    [Fact]
    public async Task LinuxFilesUseOwnerOnlyPermissions()
    {
        if (!OperatingSystem.IsLinux())
            return;

        var secrets = CreateSecretsStore();
        var state = new JsonStateStore(StatePath, _permissions);
        await secrets.SaveAsync(new() { SmtpPassword = "test-password" });
        await secrets.SaveAsync(new() { SmtpPassword = "new-password" });
        await state.SaveAsync(new());
        await state.SaveAsync(new());

        var fileMode = UnixFileMode.UserRead | UnixFileMode.UserWrite;
        Assert.Equal(fileMode, File.GetUnixFileMode(SecretsPath));
        Assert.Equal(fileMode, File.GetUnixFileMode(SecretsPath + ".bak"));
        Assert.Equal(fileMode, File.GetUnixFileMode(StatePath));
        Assert.Equal(fileMode, File.GetUnixFileMode(StatePath + ".bak"));
        Assert.Equal(fileMode | UnixFileMode.UserExecute, File.GetUnixFileMode(Path.GetDirectoryName(StatePath)!));
    }

    [Fact]
    public async Task LinuxLoadsSystemdCredentialWithoutWritingToIt()
    {
        if (!OperatingSystem.IsLinux())
            return;

        _permissions.EnsureDirectory(_directory);
        var credential = Path.Combine(_directory, FileSecretsStore.CredentialName);
        await File.WriteAllTextAsync(credential, "{\"schemaVersion\":1,\"smtpPassword\":\"systemd-value\"}");
        File.SetUnixFileMode(credential, UnixFileMode.UserRead);
        var original = Environment.GetEnvironmentVariable("CREDENTIALS_DIRECTORY");
        try
        {
            Environment.SetEnvironmentVariable("CREDENTIALS_DIRECTORY", _directory);
            var store = CreateSecretsStore();

            Assert.Equal("systemd-value", (await store.LoadAsync()).SmtpPassword);
            await Assert.ThrowsAsync<InvalidOperationException>(() => store.SaveAsync(new()));
            Assert.Equal(UnixFileMode.UserRead, File.GetUnixFileMode(credential));
            Assert.False(File.Exists(SecretsPath));
        }
        finally
        {
            Environment.SetEnvironmentVariable("CREDENTIALS_DIRECTORY", original);
        }
    }

    [Fact]
    public async Task WindowsUsesMachineDpapiAndRestrictedNtfsAcls()
    {
        if (!OperatingSystem.IsWindows())
            return;

        var serviceSid = new SecurityIdentifier(WellKnownSidType.LocalServiceSid, null);
        var serviceAccount = serviceSid.Translate(typeof(NTAccount)).Value;
        var permissionEnforcer = new FilePermissionEnforcer(serviceAccount);
        var store = new FileSecretsStore(SecretsPath, new DpapiSecretsProtector(), permissionEnforcer);
        await store.SaveAsync(new() { SmtpPassword = "previous-password" });
        await store.SaveAsync(new() { SmtpPassword = "test-password", McpBearerToken = "test-token" });
        var state = new JsonStateStore(StatePath, permissionEnforcer);
        await state.SaveAsync(new());
        await state.SaveAsync(new());

        var protectedBytes = await File.ReadAllBytesAsync(SecretsPath);
        Assert.DoesNotContain("test-password", System.Text.Encoding.UTF8.GetString(protectedBytes));
        var json = ProtectedData.Unprotect(protectedBytes, null, DataProtectionScope.LocalMachine);
        Assert.Contains("test-password", System.Text.Encoding.UTF8.GetString(json));
        Assert.Equal("test-token", (await store.LoadAsync()).McpBearerToken);

        var expected = new[]
        {
            serviceSid.Value,
            new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null).Value,
            new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null).Value
        }.Order();
        foreach (var security in new FileSystemSecurity[]
        {
            new FileInfo(SecretsPath).GetAccessControl(),
            new FileInfo(SecretsPath + ".bak").GetAccessControl(),
            new FileInfo(StatePath).GetAccessControl(),
            new FileInfo(StatePath + ".bak").GetAccessControl(),
            new DirectoryInfo(Path.GetDirectoryName(SecretsPath)!).GetAccessControl()
        })
        {
            Assert.True(security.AreAccessRulesProtected);
            var actual = new List<string>();
            foreach (FileSystemAccessRule rule in security.GetAccessRules(true, true, typeof(SecurityIdentifier)))
            {
                Assert.False(rule.IsInherited);
                Assert.Equal(AccessControlType.Allow, rule.AccessControlType);
                actual.Add(rule.IdentityReference.Value);
            }
            Assert.Equal(expected, actual.Order());
        }
    }

    public void Dispose()
    {
        if (Directory.Exists(_directory))
            Directory.Delete(_directory, recursive: true);
    }

    private FileSecretsStore CreateSecretsStore()
    {
        ISecretsProtector protector = OperatingSystem.IsWindows() ? new DpapiSecretsProtector() :
            OperatingSystem.IsLinux() ? new LinuxSecretsProtector() : throw new PlatformNotSupportedException();
        return new FileSecretsStore(SecretsPath, protector, _permissions);
    }

    private sealed class FailingWriter(IFilePermissionEnforcer permissions) : IFilePermissionEnforcer
    {
        public void EnsureDirectory(string path) => permissions.EnsureDirectory(path);

        public FileStream CreatePrivateFile(string path)
        {
            permissions.CreatePrivateFile(path).Dispose();
            return File.OpenRead(path);
        }

        public void RestrictFile(string path) => permissions.RestrictFile(path);
    }

    private sealed class CorruptingWriter(IFilePermissionEnforcer permissions) : IFilePermissionEnforcer
    {
        public void EnsureDirectory(string path) => permissions.EnsureDirectory(path);

        public FileStream CreatePrivateFile(string path) => permissions.CreatePrivateFile(path);

        public void RestrictFile(string path)
        {
            permissions.RestrictFile(path);
            if (Path.GetExtension(path) == ".tmp")
            {
                using var stream = File.OpenWrite(path);
                stream.WriteByte((byte)'[');
            }
        }
    }

    private sealed class UnreadableSecretsProtector : ISecretsProtector
    {
        public byte[] Protect(byte[] plaintext) => [0];

        public byte[] Unprotect(byte[] ciphertext) => throw new CryptographicException("Cannot unprotect staged secrets.");
    }
}
