using System.Text.Json;
using ThreatInventory.Core.Abstractions;
using ThreatInventory.Core.Models;
using ThreatInventory.Core.Persistence;

namespace ThreatInventory.Core.State;

public sealed class JsonStateStore(string path, IFilePermissionEnforcer permissions) : IStateStore
{
    private readonly AtomicPrivateFile _file = new(path, permissions);
    private readonly SemaphoreSlim _gate = new(1, 1);

    public async Task<ThreatInventoryState> LoadAsync(CancellationToken cancellationToken = default)
    {
        await _gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            var bytes = await _file.ReadAsync(cancellationToken).ConfigureAwait(false);
            if (bytes is null)
                return new ThreatInventoryState();

            return Deserialize(bytes);
        }
        finally
        {
            _gate.Release();
        }
    }

    public async Task SaveAsync(ThreatInventoryState state, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(state);
        if (state.SchemaVersion != ThreatInventoryState.CurrentSchemaVersion)
            throw new InvalidDataException("Unsupported ThreatInventory state schema.");

        await _gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            var bytes = JsonSerializer.SerializeToUtf8Bytes(state, AtomicPrivateFile.JsonOptions);
            await _file.WriteAsync(bytes, cancellationToken, staged => Deserialize(staged)).ConfigureAwait(false);
        }
        finally
        {
            _gate.Release();
        }
    }

    private static ThreatInventoryState Deserialize(byte[] bytes)
    {
        try
        {
            var state = JsonSerializer.Deserialize<ThreatInventoryState>(bytes, AtomicPrivateFile.JsonOptions);
            if (state?.SchemaVersion != ThreatInventoryState.CurrentSchemaVersion)
                throw new InvalidDataException("Unsupported ThreatInventory state schema.");

            return state;
        }
        catch (JsonException exception)
        {
            throw new InvalidDataException("Invalid ThreatInventory state data.", exception);
        }
    }
}
