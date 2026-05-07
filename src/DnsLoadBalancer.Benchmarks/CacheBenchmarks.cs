using System.Net;
using ARSoft.Tools.Net.Dns;
using BenchmarkDotNet.Attributes;
using DnsLoadBalancer.Services;

namespace DnsLoadBalancer.Benchmarks;

/// <summary>
/// Benchmarks the SIEVE eviction cache and the DNS response cache that sits on top of it.
///
/// dnsdist context
/// ---------------
/// dnsdist's packet cache is sharded across multiple locks to reduce contention at
/// high QPS.  A cache hit in dnsdist returns raw bytes directly from a pre-allocated
/// ring without re-parsing; the lookup itself costs ~50–150 ns per thread.
///
/// DnsLoadBalancer's DnsResponseCache stores wire bytes in a single-lock SieveCache.
/// On a hit the wire bytes are re-parsed into an ARSoft DnsMessage so the TTL check
/// can be applied without mutating stored state.  That re-parse adds ~200–500 ns on
/// top of the dictionary lookup, making the cache useful for reducing upstream I/O
/// but not a zero-cost path.
///
/// These benchmarks isolate three layers:
///   1. SieveCache<string>  — the raw eviction cache with a trivial value type.
///   2. DnsResponseCache    — the DNS-aware wrapper (store + lookup including re-parse).
/// </summary>
[MemoryDiagnoser]
[SimpleJob]
public class CacheBenchmarks
{
    // ── Wire bytes for a minimal A-query (example.com IN A) ──────────────
    private static readonly byte[] QueryWire =
    [
        0x00, 0x01,                                         // Transaction ID
        0x01, 0x00,                                         // Flags: RD=1
        0x00, 0x01,                                         // QDCOUNT = 1
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00,                // AN/NS/AR = 0
        0x07, 0x65, 0x78, 0x61, 0x6d, 0x70, 0x6c, 0x65,   // \x07example
        0x03, 0x63, 0x6f, 0x6d,                            // \x03com
        0x00,                                               // root label
        0x00, 0x01,                                         // QTYPE  = A
        0x00, 0x01,                                         // QCLASS = IN
    ];

    // ── SieveCache state ──────────────────────────────────────────────────

    // Partially-filled cache — hits always succeed, no eviction on Set.
    private SieveCache<string> _sievePartial = null!;

    // Cache at exactly capacity — every Set triggers an eviction.
    private SieveCache<string> _sieveFull = null!;

    // ── DnsResponseCache state ────────────────────────────────────────────

    private DnsResponseCache _dnsCache = null!;
    private DnsMessage _storedResponse = null!;

    [GlobalSetup]
    public void Setup()
    {
        // SieveCache: 1 000 entries in a 10 000-slot cache — no eviction pressure.
        _sievePartial = new SieveCache<string>(10_000);
        for (var i = 0; i < 1_000; i++)
            _sievePartial.Set($"key-{i}", $"value-{i}");

        // SieveCache: exactly at capacity — each Set must evict one entry.
        _sieveFull = new SieveCache<string>(1_000);
        for (var i = 0; i < 1_000; i++)
            _sieveFull.Set($"key-{i}", $"value-{i}");

        // DnsResponseCache: pre-populate "example.com|1" so lookups can hit.
        _dnsCache = new DnsResponseCache(enabled: true, maxSize: 10_000);
        _storedResponse = BuildResponse();
        _dnsCache.Store("example.com", RecordType.A, _storedResponse);
    }

    // ── SieveCache<string> benchmarks ────────────────────────────────────

    [Benchmark(Description = "SieveCache.TryGet — hit (key exists, Visited set)")]
    public bool SieveCache_TryGet_Hit() =>
        _sievePartial.TryGet("key-500", out _);

    [Benchmark(Description = "SieveCache.TryGet — miss (key absent)")]
    public bool SieveCache_TryGet_Miss() =>
        _sievePartial.TryGet("key-99999", out _);

    [Benchmark(Description = "SieveCache.Set — insert below capacity (no eviction)")]
    public void SieveCache_Set_BelowCapacity()
    {
        // Overwrite an existing key — no structural change, just value + Visited update.
        _sievePartial.Set("key-500", "updated-value");
    }

    [Benchmark(Description = "SieveCache.Set — insert at capacity (SIEVE eviction)")]
    public void SieveCache_Set_WithEviction()
    {
        // Use a unique-ish key so we always insert a new entry and trigger eviction.
        _sieveFull.Set($"bench-{Environment.TickCount64 & 0xFFF}", "v");
    }

    // ── DnsResponseCache benchmarks ───────────────────────────────────────

    [Benchmark(Description = "DnsResponseCache.Lookup — hit (wire re-parse included)")]
    public DnsMessage? DnsCache_Lookup_Hit() =>
        _dnsCache.Lookup("example.com", RecordType.A, 0x0001);

    [Benchmark(Description = "DnsResponseCache.Lookup — miss (key absent)")]
    public DnsMessage? DnsCache_Lookup_Miss() =>
        _dnsCache.Lookup("notcached.example.com", RecordType.A, 0x0001);

    [Benchmark(Description = "DnsResponseCache.Store — positive response with TTL")]
    public void DnsCache_Store() =>
        _dnsCache.Store("bench.example.com", RecordType.A, _storedResponse);

    // ── Helper ────────────────────────────────────────────────────────────

    private static DnsMessage BuildResponse()
    {
        var query = DnsMessage.Parse(QueryWire)!;
        var response = new DnsMessage
        {
            TransactionID = query.TransactionID,
            IsQuery       = false,
            ReturnCode    = ReturnCode.NoError,
            OperationCode = query.OperationCode,
        };
        response.Questions.Add(query.Questions[0]);
        response.AnswerRecords.Add(
            new ARecord(query.Questions[0].Name, 300, IPAddress.Parse("93.184.216.34")));
        return response;
    }
}
