using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace ThreatInventory.Core.Control;

public sealed record ControlRequest(string Command)
{
    public string? Name { get; init; }
    public string? Vendor { get; init; }
    public string? Path { get; init; }
    public string? Status { get; init; }
    public string? Severity { get; init; }
    public string? Type { get; init; }
    public string? Target { get; init; }
    public Guid[]? ScanIds { get; init; }
    public string? FindingId { get; init; }
    public string? Reason { get; init; }
    public DateTimeOffset? UntilUtc { get; init; }
    public string? SmtpPassword { get; init; }
    public string? McpBearerToken { get; init; }
    public string? NvdApiKey { get; init; }
    public bool ClearNvdApiKey { get; init; }
}

public sealed record ControlResponse(bool Ok, JsonElement? Data, string? Error);

public sealed record ControlResult(bool Ok, object? Data, string? Error)
{
    public static ControlResult Success(object data) => new(true, data, null);
    public static ControlResult Failure(string error) => new(false, null, error);
}

internal static class ControlProtocol
{
    internal const int RequestLimit = 64 * 1024;
    internal const int ResponseLimit = 2 * 1024 * 1024;
    internal static readonly TimeSpan Timeout = TimeSpan.FromSeconds(10);

    private static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web)
    {
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
        Converters = { new JsonStringEnumConverter(JsonNamingPolicy.CamelCase, allowIntegerValues: false) }
    };

    internal static async Task<T> ReadAsync<T>(Stream stream, int limit, CancellationToken token)
    {
        var header = new byte[sizeof(int)];
        await stream.ReadExactlyAsync(header, token);
        var size = BinaryPrimitives.ReadInt32BigEndian(header);
        if (size <= 0 || size > limit)
            throw new InvalidDataException("Invalid control message size.");

        var bytes = new byte[size];
        try
        {
            await stream.ReadExactlyAsync(bytes, token);
            return JsonSerializer.Deserialize<T>(bytes, Json) ??
                throw new InvalidDataException("Missing control message.");
        }
        finally { CryptographicOperations.ZeroMemory(bytes); }
    }

    internal static async Task WriteAsync<T>(Stream stream, T value, int limit, CancellationToken token)
    {
        var bytes = new byte[limit];
        try
        {
            using var buffer = new MemoryStream(bytes);
            buffer.SetLength(0);
            try { JsonSerializer.Serialize(buffer, value, Json); }
            catch (NotSupportedException)
            {
                throw new InvalidDataException("Control message exceeds its size limit.");
            }

            var header = new byte[sizeof(int)];
            BinaryPrimitives.WriteInt32BigEndian(header, (int)buffer.Length);
            await stream.WriteAsync(header, token);
            await stream.WriteAsync(bytes.AsMemory(0, (int)buffer.Length), token);
        }
        finally { CryptographicOperations.ZeroMemory(bytes); }
    }
}
