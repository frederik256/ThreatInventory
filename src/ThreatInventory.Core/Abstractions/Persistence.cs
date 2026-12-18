using ThreatInventory.Core.Models;
using ThreatInventory.Core.Secrets;

namespace ThreatInventory.Core.Abstractions;

public interface IStateStore
{
    Task<ThreatInventoryState> LoadAsync(CancellationToken cancellationToken = default);
    Task SaveAsync(ThreatInventoryState state, CancellationToken cancellationToken = default);
    Task UpdateAsync(Func<ThreatInventoryState, ThreatInventoryState> update,
        CancellationToken cancellationToken = default);
}

public interface ISecretsStore
{
    Task<ThreatInventorySecrets> LoadAsync(CancellationToken cancellationToken = default);
    Task SaveAsync(ThreatInventorySecrets secrets, CancellationToken cancellationToken = default);
}

public interface ISecretsProtector
{
    byte[] Protect(byte[] plaintext);
    byte[] Unprotect(byte[] ciphertext);
}

public interface IFilePermissionEnforcer
{
    void EnsureDirectory(string path);
    FileStream CreatePrivateFile(string path);
    void RestrictFile(string path);
}
