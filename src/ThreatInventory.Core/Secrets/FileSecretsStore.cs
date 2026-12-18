using System.Security.Cryptography;
using System.Text.Json;
using ThreatInventory.Core.Abstractions;
using ThreatInventory.Core.Persistence;

namespace ThreatInventory.Core.Secrets;

public sealed class FileSecretsStore : ISecretsStore
{
    public const string CredentialName = "secrets.json";

    private readonly AtomicPrivateFile _file;
    private readonly ISecretsProtector _protector;
    private readonly string? _credentialPath;
    private readonly SemaphoreSlim _gate = new(1, 1);

    public FileSecretsStore(string path, ISecretsProtector protector, IFilePermissionEnforcer permissions)
        : this(path, protector, permissions, OperatingSystem.IsLinux()
            ? Environment.GetEnvironmentVariable("CREDENTIALS_DIRECTORY")
            : null)
    {
    }

    internal FileSecretsStore(string path, ISecretsProtector protector, IFilePermissionEnforcer permissions,
        string? credentialsDirectory)
    {
        _file = new AtomicPrivateFile(path, permissions);
        _protector = protector;
        if (!string.IsNullOrEmpty(credentialsDirectory))
        {
            if (!Path.IsPathFullyQualified(credentialsDirectory))
                throw new ArgumentException("The systemd credentials directory must be an absolute path.",
                    nameof(credentialsDirectory));

            var candidate = Path.Combine(credentialsDirectory, CredentialName);
            if (File.Exists(candidate))
                _credentialPath = candidate;
        }
    }

    public async Task<ThreatInventorySecrets> LoadAsync(CancellationToken cancellationToken = default)
    {
        await _gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            var bytes = _credentialPath is null
                ? await _file.ReadAsync(cancellationToken).ConfigureAwait(false)
                : await File.ReadAllBytesAsync(_credentialPath, cancellationToken).ConfigureAwait(false);
            if (bytes is null)
                return new ThreatInventorySecrets();

            try
            {
                return _credentialPath is null ? UnprotectAndDeserialize(bytes) : Deserialize(bytes);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(bytes);
            }
        }
        finally
        {
            _gate.Release();
        }
    }

    public async Task SaveAsync(ThreatInventorySecrets secrets, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(secrets);
        if (_credentialPath is not null)
            throw new InvalidOperationException("Rotate systemd credentials at their configured source.");
        if (secrets.SchemaVersion != ThreatInventorySecrets.CurrentSchemaVersion)
            throw new InvalidDataException("Unsupported ThreatInventory secrets schema.");

        await _gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            var plaintext = JsonSerializer.SerializeToUtf8Bytes(secrets, AtomicPrivateFile.JsonOptions);
            try
            {
                var bytes = _protector.Protect(plaintext);
                try
                {
                    await _file.WriteAsync(bytes, cancellationToken, staged => UnprotectAndDeserialize(staged))
                        .ConfigureAwait(false);
                }
                finally
                {
                    CryptographicOperations.ZeroMemory(bytes);
                }
            }
            finally
            {
                CryptographicOperations.ZeroMemory(plaintext);
            }
        }
        finally
        {
            _gate.Release();
        }
    }

    private ThreatInventorySecrets UnprotectAndDeserialize(byte[] bytes)
    {
        var plaintext = _protector.Unprotect(bytes);
        try
        {
            return Deserialize(plaintext);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(plaintext);
        }
    }

    private static ThreatInventorySecrets Deserialize(byte[] plaintext)
    {
        try
        {
            var secrets = JsonSerializer.Deserialize<ThreatInventorySecrets>(plaintext, AtomicPrivateFile.JsonOptions);
            if (secrets?.SchemaVersion != ThreatInventorySecrets.CurrentSchemaVersion)
                throw new InvalidDataException("Unsupported ThreatInventory secrets schema.");

            return secrets;
        }
        catch (JsonException)
        {
            throw new InvalidDataException("Invalid ThreatInventory secrets data.");
        }
    }
}
