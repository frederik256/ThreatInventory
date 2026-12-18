using System.Text.Json;
using System.Text.Json.Serialization;

namespace ThreatInventory.Core.Models;

public sealed record BinaryFingerprint(long Size, DateTime LastWriteTimeUtc, string? Sha256);

public sealed record ScanManifestEntry(DiscoverySource? Source, InstalledApp App, BinaryFingerprint? Binary = null)
{
    internal string KeyId => Source == DiscoverySource.FileSystem
        ? App.Evidence.FirstOrDefault(evidence => evidence.Source == Source)?.Location ?? App.Id
        : App.Id;

    internal (DiscoverySource? Source, string Id) Key => (Source,
        OperatingSystem.IsWindows() && Source is DiscoverySource.FileSystem or DiscoverySource.Registry
            ? KeyId.ToUpperInvariant() : KeyId);

    internal bool HasSameContents(ScanManifestEntry other) =>
        Binary == other.Binary && App == (other.App with { Evidence = App.Evidence }) &&
        App.Evidence.SequenceEqual(other.App.Evidence);
}

public sealed record ScanManifest
{
    [JsonRequired]
    public int SchemaVersion { get; init; } = 1;

    [JsonRequired]
    public IReadOnlyList<ScanManifestEntry> Entries { get; init; } = [];

    internal ScanManifest Reconcile(IEnumerable<ScanManifestEntry> observed, Func<ScanManifestEntry, bool> isCovered)
    {
        var previous = Entries.GroupBy(entry => entry.Key).ToDictionary(group => group.Key, group => group.ToArray());
        var current = observed.GroupBy(entry => entry.Key).ToDictionary(group => group.Key, group => group.ToArray());
        var added = current.Where(pair => !previous.ContainsKey(pair.Key)).ToArray();
        var changed = current.Where(pair => previous.TryGetValue(pair.Key, out var old) &&
            !SameEntries(old, pair.Value)).ToArray();
        var removed = previous.Where(pair => !current.ContainsKey(pair.Key) && pair.Value.All(isCovered))
            .Select(pair => pair.Key).ToArray();

        foreach (var key in removed)
            previous.Remove(key);
        foreach (var (key, entries) in added.Concat(changed))
            previous[key] = entries;

        return new ScanManifest
        {
            Entries = previous.OrderBy(pair => pair.Key.Source).ThenBy(pair => pair.Key.Id, StringComparer.Ordinal)
                .SelectMany(pair => pair.Value).ToArray()
        };
    }

    private static bool SameEntries(ScanManifestEntry[] before, ScanManifestEntry[] after) =>
        before.Length == after.Length && before.All(entry => after.Any(entry.HasSameContents)) &&
        after.All(entry => before.Any(entry.HasSameContents));
}

internal sealed class ScanManifestJsonConverter : JsonConverter<ScanManifest>
{
    public override ScanManifest? Read(ref Utf8JsonReader reader, Type typeToConvert, JsonSerializerOptions options)
    {
        using var document = JsonDocument.ParseValue(ref reader);
        try
        {
            var manifest = document.RootElement.Deserialize<ScanManifest>(options);
            return manifest is { SchemaVersion: 1 } && manifest.Entries.All(IsValid) ? manifest : null;
        }
        catch (JsonException)
        {
            return null;
        }
    }

    private static bool IsValid(ScanManifestEntry? entry) =>
        entry?.App is { } app && !string.IsNullOrWhiteSpace(app.Id) &&
        !string.IsNullOrWhiteSpace(app.ProductName) && !string.IsNullOrWhiteSpace(app.InstalledVersion) &&
        app.Evidence.All(evidence => evidence is not null && !string.IsNullOrWhiteSpace(evidence.Version)) &&
        entry.Binary is not { Size: < 0 };

    public override void Write(Utf8JsonWriter writer, ScanManifest value, JsonSerializerOptions options) =>
        JsonSerializer.Serialize(writer, value, options);
}
