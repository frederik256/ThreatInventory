using System.Net;
using System.Net.Http.Headers;
using System.Text.Json;
using Microsoft.Extensions.Options;
using ThreatInventory.Core.Configuration;
using ThreatInventory.Core.Models;

namespace ThreatInventory.Core.Intelligence;

public sealed class FeedHttpClient(HttpClient client, IOptions<ThreatInventoryOptions> options, TimeProvider timeProvider)
    : IDisposable
{
    public void Dispose() => client.Dispose();

    internal async Task<FeedCacheEntry> GetAsync(string name, string url, FeedCacheEntry? cache, CancellationToken token,
        int? maxBytes = null)
    {
        var cap = maxBytes ?? options.Value.Intelligence.MaxResponseBytes;
        using var request = new HttpRequestMessage(HttpMethod.Get, url);
        if (cache?.SourceUrl != url || cache.Payload is null
            || cache.Payload.Length > cap)
            cache = null;
        if (EntityTagHeaderValue.TryParse(cache?.ETag, out var tag) && tag != EntityTagHeaderValue.Any)
            request.Headers.IfNoneMatch.Add(tag);
        request.Headers.IfModifiedSince = cache?.LastModifiedUtc;

        return await SendAsync(request, async (response, ct) =>
        {
            if (response.StatusCode == HttpStatusCode.NotModified)
                return cache ?? throw new InvalidDataException("Feed returned 304 without a usable snapshot.");
            return new FeedCacheEntry(name, timeProvider.GetUtcNow())
            {
                SourceUrl = url,
                Payload = await ReadAsync(response, ct, cap).ConfigureAwait(false),
                ETag = response.Headers.ETag?.ToString(),
                LastModifiedUtc = response.Content.Headers.LastModified
            };
        }, token).ConfigureAwait(false);
    }

    internal Task<byte[]> ReadJsonAsync(HttpRequestMessage request, CancellationToken token) =>
        SendAsync(request, (response, ct) => ReadAsync(response, ct, options.Value.Intelligence.MaxResponseBytes), token);

    internal async Task<T> SendAsync<T>(HttpRequestMessage request,
        Func<HttpResponseMessage, CancellationToken, Task<T>> read, CancellationToken token, TimeSpan? requestTimeout = null)
    {
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(token);
        timeout.CancelAfter(requestTimeout ?? options.Value.Intelligence.RequestTimeout);
        using var response = await client.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, timeout.Token)
            .ConfigureAwait(false);
        return await read(response, timeout.Token).ConfigureAwait(false);
    }

    internal static async Task<byte[]> ReadAsync(HttpResponseMessage response, CancellationToken token, int cap)
    {
        response.EnsureSuccessStatusCode();
        if (response.Content.Headers.ContentLength > cap)
            throw new InvalidDataException("Intelligence response exceeded the configured byte limit.");
        await using var stream = await response.Content.ReadAsStreamAsync(token).ConfigureAwait(false);
        using var bytes = new MemoryStream();
        var buffer = new byte[8192];
        while (true)
        {
            var read = await stream.ReadAsync(buffer.AsMemory(0, (int)Math.Min(buffer.Length, cap - bytes.Length + 1)), token)
                .ConfigureAwait(false);
            if (read == 0)
                return bytes.ToArray();
            if (read > cap - bytes.Length)
                throw new InvalidDataException("Intelligence response exceeded the configured byte limit.");
            bytes.Write(buffer, 0, read);
        }
    }

    internal static JsonDocument Parse(FeedCacheEntry cache) => JsonDocument.Parse(cache.Payload!);
}
