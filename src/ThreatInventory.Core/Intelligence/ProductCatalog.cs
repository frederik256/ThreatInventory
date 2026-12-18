using System.IO.Compression;
using System.Text.Json;
using Microsoft.Data.Sqlite;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using ThreatInventory.Core.Configuration;
using ThreatInventory.Core.Models;

namespace ThreatInventory.Core.Intelligence;

public sealed class ProductCatalog(FeedHttpClient http, IOptions<ThreatInventoryOptions> options, TimeProvider clock,
    ILogger<ProductCatalog> logger)
{
    internal const string FeedName = "winget-catalog";
    private const int MaxMsixBytes = 64 * 1024 * 1024;
    private const int MaxIndexBytes = 128 * 1024 * 1024;
    private static readonly TimeSpan RefreshInterval = TimeSpan.FromDays(1);

    internal async Task<(WingetPackage[] Packages, FeedCacheEntry? Snapshot)> RefreshAsync(FeedCacheEntry? cache,
        CancellationToken token)
    {
        var url = options.Value.Intelligence.WingetCatalogUrl;
        WingetPackage[]? packages = null;
        if (cache?.SourceUrl == url && cache.Payload is { Length: <= MaxMsixBytes } payload)
        {
            try { packages = JsonSerializer.Deserialize<WingetPackage[]>(payload); }
            catch (JsonException) { }
        }
        if (packages is not null && clock.GetUtcNow() - cache!.RetrievedAtUtc < RefreshInterval)
            return (packages, cache);

        try
        {
            var snapshot = await http.GetAsync(FeedName, url, packages is null ? null : cache, token, MaxMsixBytes)
                .ConfigureAwait(false);
            if (ReferenceEquals(snapshot, cache))
                return (packages!, snapshot with { RetrievedAtUtc = clock.GetUtcNow() });
            var entries = await ReadWingetAsync(snapshot.Payload!, token).ConfigureAwait(false);
            return (entries, snapshot with { Payload = JsonSerializer.SerializeToUtf8Bytes(entries) });
        }
        catch (Exception ex) when (ex is HttpRequestException or IOException or InvalidDataException or SqliteException ||
                                   ex is OperationCanceledException && !token.IsCancellationRequested)
        {
            logger.LogWarning("The winget product catalog could not be refreshed.");
            return (packages ?? [], packages is null ? null : cache);
        }
    }

    private static async Task<WingetPackage[]> ReadWingetAsync(byte[] payload, CancellationToken token)
    {
        using var archive = new ZipArchive(new MemoryStream(payload, writable: false), ZipArchiveMode.Read);
        if (archive.GetEntry("Public/index.db") is not { Length: > 0 and <= MaxIndexBytes } index)
            throw new InvalidDataException("The winget package did not contain a bounded index.");
        var directory = Directory.CreateTempSubdirectory("threatinventory-catalog-");
        try
        {
            var path = Path.Combine(directory.FullName, "index.db");
            await using (var input = index.Open())
            await using (var output = File.Create(path))
            {
                var buffer = new byte[81920];
                for (long remaining = index.Length; remaining > 0;)
                {
                    var count = (int)Math.Min(remaining, buffer.Length);
                    await input.ReadExactlyAsync(buffer.AsMemory(0, count), token).ConfigureAwait(false);
                    await output.WriteAsync(buffer.AsMemory(0, count), token).ConfigureAwait(false);
                    remaining -= count;
                }
                if (input.ReadByte() != -1)
                    throw new InvalidDataException("The winget index exceeded its declared size.");
            }
            using var database = new SqliteConnection(new SqliteConnectionStringBuilder
                { DataSource = path, Mode = SqliteOpenMode.ReadOnly, Pooling = false }.ToString());
            database.Open();
            using var command = database.CreateCommand();
            command.CommandText = "PRAGMA trusted_schema = OFF";
            command.ExecuteNonQuery();
            command.CommandText = """
                SELECT DISTINCT i.id, n.name, p.norm_publisher
                FROM manifest m
                JOIN ids i ON i.rowid = m.id
                JOIN names n ON n.rowid = m.name
                LEFT JOIN norm_publishers_map pm ON pm.manifest = m.rowid
                LEFT JOIN norm_publishers p ON p.rowid = pm.norm_publisher
                """;
            using var rows = command.ExecuteReader();
            var packages = new List<WingetPackage>();
            while (rows.Read())
            {
                token.ThrowIfCancellationRequested();
                packages.Add(new(rows.GetString(0), rows.GetString(1), rows.IsDBNull(2) ? null : rows.GetString(2)));
            }
            return packages.ToArray();
        }
        finally { directory.Delete(recursive: true); }
    }

    internal sealed record WingetPackage(string Id, string Name, string? Publisher);

    internal sealed record Product(string Key, IReadOnlyList<string> Names, string? Publisher = null);

    internal Lookup Build(IEnumerable<Product> products, IEnumerable<WingetPackage> winget) =>
        new(products.Concat(options.Value.Intelligence.OsvPackages.Keys.Select(key =>
            new Product(ProductIdentity.CanonicalName(key), [key]))), winget);

    internal sealed class Lookup
    {
        private readonly ILookup<string, Candidate> _exact;
        private readonly ILookup<string, Candidate> _tokens;
        private readonly ILookup<string, string[]> _uncoveredPublishers;

        internal Lookup(IEnumerable<Product> products, IEnumerable<WingetPackage> winget)
        {
            var targets = products.Select(product => product.Key switch
                {
                    "chrome" => product with { Publisher = product.Publisher ?? "Google" },
                    "firefox" or "firefox-esr" => product with { Publisher = product.Publisher ?? "Mozilla" },
                    _ => product
                })
                .GroupBy(product => product.Key).Where(group => group.Key.Length > 0)
                .ToDictionary(group => group.Key, group =>
                    (Names: group.SelectMany(product => product.Names).Append(group.Key)
                        .Select(FuzzyProductMatcher.Name).Where(name => name.Length > 0).Distinct().ToArray(),
                     Publishers: group.Select(product => FuzzyProductMatcher.Publisher(product.Publisher))
                         .Where(publisher => publisher.Length > 0).Distinct().ToArray()));
            var byName = targets.SelectMany(target => target.Value.Names.Select(name => (Name: name, Key: target.Key)))
                .ToLookup(target => target.Name, target => target.Key, StringComparer.Ordinal);
            var aliases = new List<Candidate>();
            var uncovered = new List<(string Name, string[] Publishers)>();
            var enriched = new Dictionary<string, HashSet<string>>(StringComparer.Ordinal);
            foreach (var package in winget.GroupBy(package => package.Id, StringComparer.OrdinalIgnoreCase))
            {
                var names = package.Select(row => FuzzyProductMatcher.Name(row.Name))
                    .Where(name => name.Length > 0).Distinct().ToArray();
                var publishers = package.Select(row => FuzzyProductMatcher.WinGetPublisher(row.Publisher))
                    .Where(publisher => publisher.Length > 0).Distinct().ToArray();
                var packageKey = ProductIdentity.CanonicalName(package.Key);
                var keys = names.Append(packageKey).SelectMany(name => byName[name]).Distinct().ToArray();
                var key = keys is [var targetKey] ? targetKey : packageKey;
                if (!targets.TryGetValue(key, out var target))
                {
                    uncovered.AddRange(names.Append(packageKey).Select(name => (name, publishers)));
                    continue;
                }
                var leaf = FuzzyProductMatcher.Name(package.Key[(package.Key.IndexOf('.') + 1)..]);
                if ((target.Publishers.Length > 0 && publishers.Length > 0 &&
                     !target.Publishers.Any(publishers.Contains)) ||
                    (FuzzyProductMatcher.IsGeneric(key) && target.Publishers.Length == 0 && leaf != key))
                    continue;
                if (target.Publishers.Length == 0 && publishers.Length > 0)
                {
                    if (!enriched.TryGetValue(key, out var pool))
                        enriched[key] = pool = new(StringComparer.Ordinal);
                    pool.UnionWith(publishers);
                }
                else if (target.Publishers.Length > 0)
                    publishers = target.Publishers;
                aliases.AddRange(names.Append(packageKey).Select(name => new Candidate(key, name, publishers)));
            }
            aliases.AddRange(targets.SelectMany(target => target.Value.Names.Select(name =>
                new Candidate(target.Key, name, enriched.GetValueOrDefault(target.Key)?.ToArray() ??
                    target.Value.Publishers))));
            var candidates = aliases.Select(candidate => candidate.Publishers.Count == 0 &&
                enriched.TryGetValue(candidate.Key, out var publishers)
                    ? candidate with { Publishers = publishers.ToArray() } : candidate).ToArray();
            _exact = candidates.ToLookup(candidate => candidate.Name, StringComparer.Ordinal);
            _uncoveredPublishers = uncovered.ToLookup(entry => entry.Name, entry => entry.Publishers, StringComparer.Ordinal);
            _tokens = candidates.SelectMany(candidate => candidate.Name.Split('-').Distinct()
                    .Select(token => (Token: token, Candidate: candidate)))
                .ToLookup(entry => entry.Token, entry => entry.Candidate, StringComparer.Ordinal);
        }

        internal string? Resolve(InstalledApp app)
        {
            var name = ProductIdentity.RawKey(app);
            if (name.Length == 0)
                return null;
            var exact = _exact[name].ToArray();
            if (exact.Length == 0 && _uncoveredPublishers[name].Any(publishers =>
                FuzzyProductMatcher.PublisherScore(app, publishers) >= 0))
                return name;
            var candidates = exact.Length > 0 ? exact : name.Split('-').SelectMany(token => _tokens[token]).Distinct();
            var matches = candidates.Select(candidate =>
                    (Candidate: candidate, Similarity: FuzzyProductMatcher.Similarity(name, candidate.Name),
                     Publisher: FuzzyProductMatcher.PublisherScore(app, candidate.Publishers)))
                .Where(match => match.Similarity >= 0.75 && match.Publisher >= 0 &&
                    (match.Publisher > 0 || (!FuzzyProductMatcher.IsGeneric(name) &&
                        !FuzzyProductMatcher.IsGeneric(match.Candidate.Name))))
                .OrderByDescending(match => match.Similarity).ThenByDescending(match => match.Publisher)
                .ToArray();
            if (matches.Length == 0)
                return exact.Length == 0 ? name : null;
            var best = matches[0];
            return matches.Skip(1).TakeWhile(match => match.Similarity == best.Similarity && match.Publisher == best.Publisher)
                .Any(match => match.Candidate.Key != best.Candidate.Key) ? null : best.Candidate.Key;
        }

        private sealed record Candidate(string Key, string Name, IReadOnlyList<string> Publishers);
    }
}
