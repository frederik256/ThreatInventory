using System.IO.Compression;
using System.Security.Cryptography;
using System.Text.Json;

namespace ThreatInventory.Core.Intelligence;

internal static class NvdAnnualFeed
{
    internal const long MaxUncompressedBytes = 2L * 1024 * 1024 * 1024;
    private const int MaxRecordBytes = 4 * 1024 * 1024;

    internal static async Task ReadAsync(Stream compressed, long size, byte[] expectedHash,
        Action<JsonElement> onRecord, CancellationToken token)
    {
        using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        await using var gzip = new GZipStream(compressed, CompressionMode.Decompress, leaveOpen: true);
        var buffer = new byte[64 * 1024];
        var pending = 0;
        long length = 0;
        var parser = new Parser(onRecord);
        while (true)
        {
            if (pending == buffer.Length)
            {
                if (buffer.Length == MaxRecordBytes)
                    throw new InvalidDataException("NVD annual record exceeds its byte limit.");
                Array.Resize(ref buffer, Math.Min(buffer.Length * 2, MaxRecordBytes));
            }
            var read = await gzip.ReadAsync(buffer.AsMemory(pending), token).ConfigureAwait(false);
            length += read;
            if (length > size || length > MaxUncompressedBytes)
                throw new InvalidDataException("NVD annual feed exceeds its declared size or byte limit.");
            hash.AppendData(buffer.AsSpan(pending, read));
            var available = pending + read;
            var consumed = parser.Consume(buffer.AsSpan(0, available), read == 0, token);
            pending = available - consumed;
            if (read == 0)
                break;
            buffer.AsSpan(consumed, pending).CopyTo(buffer);
        }

        if (!parser.Complete || pending != 0 || length != size ||
            !hash.GetHashAndReset().AsSpan().SequenceEqual(expectedHash))
            throw new InvalidDataException("NVD annual feed did not match its metadata or contained no complete records array.");
    }

    private sealed class Parser(Action<JsonElement> onRecord)
    {
        private JsonReaderState _state;
        private bool _expectArray;
        private bool _inArray;
        private bool _finishedArray;
        private int _recordCount;

        internal bool Complete => _finishedArray && _recordCount > 0;

        internal int Consume(ReadOnlySpan<byte> data, bool isFinal, CancellationToken token)
        {
            var reader = new Utf8JsonReader(data, isFinal, _state);
            var stableBytes = 0;
            while (reader.Read())
            {
                if (_expectArray)
                {
                    if (reader.TokenType != JsonTokenType.StartArray || _finishedArray)
                        throw new InvalidDataException("NVD annual feed requires one vulnerabilities array.");
                    _expectArray = false;
                    _inArray = true;
                }
                else if (_inArray)
                {
                    if (reader.TokenType == JsonTokenType.EndArray)
                    {
                        _inArray = false;
                        _finishedArray = true;
                    }
                    else
                    {
                        token.ThrowIfCancellationRequested();
                        if (reader.TokenType != JsonTokenType.StartObject)
                            throw new InvalidDataException("NVD annual feed contains a non-object record.");
                        if (!JsonDocument.TryParseValue(ref reader, out var record))
                            return stableBytes;
                        using (record)
                            onRecord(record.RootElement);
                        _recordCount++;
                    }
                }
                else if (reader.CurrentDepth == 1 && reader.TokenType == JsonTokenType.PropertyName &&
                         reader.ValueTextEquals("vulnerabilities"))
                    _expectArray = true;

                stableBytes = (int)reader.BytesConsumed;
                _state = reader.CurrentState;
            }
            _state = reader.CurrentState;
            return (int)reader.BytesConsumed;
        }
    }
}
