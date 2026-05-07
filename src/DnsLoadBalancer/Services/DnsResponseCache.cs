using ARSoft.Tools.Net.Dns;

namespace DnsLoadBalancer.Services;

/// <summary>
/// TTL-aware DNS response cache backed by <see cref="SieveCache{TValue}"/>.
/// Wire bytes are stored and re-parsed on each hit so TTL decrement never
/// mutates cached state. Expired entries are removed lazily on lookup.
/// </summary>
internal sealed class DnsResponseCache
{
    private sealed record Entry(byte[] Wire, DateTimeOffset CachedAt, int MinTtlSeconds);

    private readonly SieveCache<Entry> _inner;
    private readonly bool _enabled;

    internal DnsResponseCache(bool enabled, int maxSize)
    {
        _enabled = enabled;
        _inner = new SieveCache<Entry>(Math.Max(maxSize, 1));
    }

    internal DnsMessage? Lookup(string domain, RecordType qtype, ushort transactionId)
    {
        if (!_enabled) return null;

        var key = Key(domain, qtype);
        if (!_inner.TryGet(key, out var entry)) return null;

        var remaining = (int)(entry.MinTtlSeconds
            - (DateTimeOffset.UtcNow - entry.CachedAt).TotalSeconds);

        if (remaining <= 0)
        {
            _inner.TryRemove(key);
            return null;
        }

        var msg = DnsMessage.Parse(entry.Wire);
        if (msg is null) return null;

        msg.TransactionID = transactionId;
        foreach (var r in msg.AnswerRecords)    r.TimeToLive = Math.Min(r.TimeToLive, remaining);
        foreach (var r in msg.AuthorityRecords) r.TimeToLive = Math.Min(r.TimeToLive, remaining);
        return msg;
    }

    internal void Store(string domain, RecordType qtype, DnsMessage response)
    {
        if (!_enabled) return;
        if (response.ReturnCode != ReturnCode.NoError) return;
        if (response.AnswerRecords.Count == 0) return;

        var minTtl = response.AnswerRecords
            .Concat(response.AuthorityRecords)
            .Select(r => r.TimeToLive)
            .Where(t => t > 0)
            .DefaultIfEmpty(0)
            .Min();

        if (minTtl <= 0) return;

        try
        {
            var wire = DnsMessageEncoding.EncodeToArray(response);
            _inner.Set(Key(domain, qtype), new Entry(wire, DateTimeOffset.UtcNow, minTtl));
        }
        catch { /* encoding failure is non-fatal; entry simply won't be cached */ }
    }

    private static string Key(string domain, RecordType qtype) => $"{domain}|{(int)qtype}";
}
