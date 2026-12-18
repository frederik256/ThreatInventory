using System.Text.Json;
using ThreatInventory.Core.Abstractions;
using ThreatInventory.Core.Persistence;

namespace ThreatInventory.Core.Intelligence;

internal sealed record NvdCve(string Id, DateTimeOffset Modified, bool Rejected, JsonElement? Configurations, double? Score);

internal sealed record NvdSnapshot(int Version, int MappingRevision, DateTimeOffset Through,
    DateTimeOffset Baseline, Dictionary<string, NvdCve> Records);

internal sealed class NvdIndex(string path, IFilePermissionEnforcer permissions)
{
    internal const int Version = 1;
    internal const int MaxRecords = 25_000;
    internal const int MaxIndexBytes = 64 * 1024 * 1024;
    private readonly AtomicPrivateFile _file = new(path, permissions);

    internal async Task<NvdSnapshot?> LoadAsync(CancellationToken token)
    {
        var info = new FileInfo(path);
        if (info.Exists && info.Length > MaxIndexBytes)
            throw new InvalidDataException("NVD index exceeds its byte limit.");
        if (await _file.ReadAsync(token).ConfigureAwait(false) is not { } bytes)
            return null;
        var snapshot = JsonSerializer.Deserialize<NvdSnapshot>(bytes, AtomicPrivateFile.JsonOptions);
        return snapshot is { Version: Version, MappingRevision: CpeDesktopIdentity.MappingRevision } &&
            snapshot.Records is { Count: <= MaxRecords } && snapshot.Through >= snapshot.Baseline &&
            snapshot.Baseline != default ? snapshot : null;
    }

    internal Task SaveAsync(NvdSnapshot snapshot, CancellationToken token)
    {
        var bytes = JsonSerializer.SerializeToUtf8Bytes(snapshot, AtomicPrivateFile.JsonOptions);
        if (bytes.Length > MaxIndexBytes)
            throw new InvalidDataException("NVD index exceeds its byte limit.");
        return _file.WriteAsync(bytes, token);
    }
}
