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
            return await ReadAsync(cancellationToken).ConfigureAwait(false);
        }
        finally
        {
            _gate.Release();
        }
    }

    public async Task SaveAsync(ThreatInventoryState state, CancellationToken cancellationToken = default)
    {
        await _gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            await WriteAsync(state, cancellationToken).ConfigureAwait(false);
        }
        finally
        {
            _gate.Release();
        }
    }

    public async Task UpdateAsync(Func<ThreatInventoryState, ThreatInventoryState> update,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(update);
        await _gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            var state = await ReadAsync(cancellationToken).ConfigureAwait(false);
            var updated = update(state);
            if (!ReferenceEquals(updated, state))
                await WriteAsync(updated, cancellationToken).ConfigureAwait(false);
        }
        finally
        {
            _gate.Release();
        }
    }

    private async Task<ThreatInventoryState> ReadAsync(CancellationToken cancellationToken)
    {
        var bytes = await _file.ReadAsync(cancellationToken).ConfigureAwait(false);
        return bytes is null ? new ThreatInventoryState() : Deserialize(bytes);
    }

    private Task WriteAsync(ThreatInventoryState state, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(state);
        if (state.SchemaVersion != ThreatInventoryState.CurrentSchemaVersion)
            throw new InvalidDataException("Unsupported ThreatInventory state schema.");

        var bytes = JsonSerializer.SerializeToUtf8Bytes(state, AtomicPrivateFile.JsonOptions);
        return _file.WriteAsync(bytes, cancellationToken, staged => Deserialize(staged));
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
