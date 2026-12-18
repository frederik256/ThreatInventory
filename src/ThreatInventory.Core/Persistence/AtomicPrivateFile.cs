using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Serialization;
using ThreatInventory.Core.Abstractions;

namespace ThreatInventory.Core.Persistence;

internal sealed class AtomicPrivateFile(string path, IFilePermissionEnforcer permissions)
{
    internal const string BackupSuffix = ".bak";

    internal static readonly JsonSerializerOptions JsonOptions = new(JsonSerializerDefaults.Web)
    {
        Converters = { new JsonStringEnumConverter(allowIntegerValues: false) },
        RespectNullableAnnotations = true
    };

    private readonly string _path = Path.GetFullPath(path);

    public async Task<byte[]?> ReadAsync(CancellationToken cancellationToken)
    {
        var directory = Path.GetDirectoryName(_path)!;
        if (!Directory.Exists(directory))
            return null;

        permissions.EnsureDirectory(directory);
        try
        {
            permissions.RestrictFile(_path);
            return await File.ReadAllBytesAsync(_path, cancellationToken).ConfigureAwait(false);
        }
        catch (FileNotFoundException)
        {
            return null;
        }
    }

    public async Task WriteAsync(byte[] bytes, CancellationToken cancellationToken, Action<byte[]>? verify = null)
    {
        var directory = Path.GetDirectoryName(_path)!;
        permissions.EnsureDirectory(directory);
        var temporaryPath = Path.Combine(directory, $".threatinventory-{Guid.NewGuid():N}.tmp");
        var created = false;
        try
        {
            await using (var stream = permissions.CreatePrivateFile(temporaryPath))
            {
                created = true;
                await stream.WriteAsync(bytes, cancellationToken).ConfigureAwait(false);
                stream.Flush(flushToDisk: true);
            }

            permissions.RestrictFile(temporaryPath);
            var stagedBytes = await File.ReadAllBytesAsync(temporaryPath, cancellationToken).ConfigureAwait(false);
            try
            {
                if (!bytes.AsSpan().SequenceEqual(stagedBytes))
                    throw new InvalidDataException("The staged ThreatInventory file did not match the intended contents.");

                verify?.Invoke(stagedBytes);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(stagedBytes);
            }

            cancellationToken.ThrowIfCancellationRequested();
            if (TryRestrictFile(_path))
            {
                var backupPath = _path + BackupSuffix;
                TryRestrictFile(backupPath);
                cancellationToken.ThrowIfCancellationRequested();
                File.Replace(temporaryPath, _path, backupPath);
                created = false;
                permissions.RestrictFile(backupPath);
            }
            else
            {
                File.Move(temporaryPath, _path, overwrite: false);
                created = false;
            }
        }
        finally
        {
            if (created)
                File.Delete(temporaryPath);
        }
    }

    private bool TryRestrictFile(string path)
    {
        try
        {
            permissions.RestrictFile(path);
            return true;
        }
        catch (FileNotFoundException)
        {
            return false;
        }
    }
}
