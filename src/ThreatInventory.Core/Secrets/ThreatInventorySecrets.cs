using System.Text.Json.Serialization;

namespace ThreatInventory.Core.Secrets;

public sealed class ThreatInventorySecrets
{
    public const int CurrentSchemaVersion = 1;

    [JsonRequired]
    public int SchemaVersion { get; init; } = CurrentSchemaVersion;

    public string? SmtpPassword { get; init; }
    public string? McpBearerToken { get; init; }
    public string? NvdApiKey { get; init; }
    public DateTimeOffset? UpdatedAtUtc { get; init; }
}
