using System.Collections.Concurrent;
using BenchmarkDotNet.Attributes;
using DnsLoadBalancer.Configuration;

namespace DnsLoadBalancer.Benchmarks;

/// <summary>
/// Benchmarks all five load-balancing strategies: the selection cost when choosing
/// an upstream for a forwarded query.
///
/// dnsdist context
/// ---------------
/// dnsdist's server selection policies are implemented in C++ and typically run in
/// under 100 ns for pools up to ~20 backends.  The default policy (leastOutstanding)
/// uses a sorted list walk; roundrobin uses an atomic counter; whashed uses xxHash.
///
/// DnsLoadBalancer's GetNextUpstream is a switch on the configured strategy.  These
/// benchmarks test each branch in isolation so the algorithmic complexity is visible
/// independently of I/O or Polly overhead.
///
/// Pool sizes of 3 and 10 backends cover the most common deployment shapes; the
/// "healthy filter" LINQ (.Where(u => u.IsHealthy).ToList()) is included because it
/// runs on every call in the current implementation.
/// </summary>
[MemoryDiagnoser]
[SimpleJob]
public class LoadBalancingBenchmarks
{
    private List<UpstreamSettings> _upstreams3  = null!;
    private List<UpstreamSettings> _upstreams10 = null!;

    // Separate counters so concurrent benchmark runs don't share state.
    private long _rrIndex3;
    private long _rrIndex10;

    // In-flight counters for LeastConnections — mirrors LoadBalancer._inFlightCounts.
    private ConcurrentDictionary<string, int> _inFlight3  = null!;
    private ConcurrentDictionary<string, int> _inFlight10 = null!;

    [GlobalSetup]
    public void Setup()
    {
        _upstreams3  = MakeUpstreams(3);
        _upstreams10 = MakeUpstreams(10);

        _inFlight3  = new ConcurrentDictionary<string, int>(
            _upstreams3.Select(u => KeyValuePair.Create(u.Name, 0)));
        _inFlight10 = new ConcurrentDictionary<string, int>(
            _upstreams10.Select(u => KeyValuePair.Create(u.Name, 0)));
    }

    private static List<UpstreamSettings> MakeUpstreams(int count) =>
        Enumerable.Range(1, count)
            .Select(i => new UpstreamSettings
            {
                Name     = $"upstream-{i}",
                Address  = $"10.0.0.{i}",
                Port     = 53,
                Protocol = "UDP",
                Weight   = i * 10,
                IsHealthy = true,
            })
            .ToList();

    // ── RoundRobin ────────────────────────────────────────────────────────────

    [Benchmark(Description = "RoundRobin — 3 upstreams (incl. healthy filter)")]
    public UpstreamSettings RoundRobin_3()
    {
        var healthy = _upstreams3.Where(u => u.IsHealthy).ToList();
        var idx = Interlocked.Increment(ref _rrIndex3);
        return healthy[(int)(idx % healthy.Count)];
    }

    [Benchmark(Description = "RoundRobin — 10 upstreams (incl. healthy filter)")]
    public UpstreamSettings RoundRobin_10()
    {
        var healthy = _upstreams10.Where(u => u.IsHealthy).ToList();
        var idx = Interlocked.Increment(ref _rrIndex10);
        return healthy[(int)(idx % healthy.Count)];
    }

    // ── Random ────────────────────────────────────────────────────────────────

    [Benchmark(Description = "Random — 3 upstreams (incl. healthy filter)")]
    public UpstreamSettings Random_3()
    {
        var healthy = _upstreams3.Where(u => u.IsHealthy).ToList();
        return healthy[Random.Shared.Next(healthy.Count)];
    }

    [Benchmark(Description = "Random — 10 upstreams (incl. healthy filter)")]
    public UpstreamSettings Random_10()
    {
        var healthy = _upstreams10.Where(u => u.IsHealthy).ToList();
        return healthy[Random.Shared.Next(healthy.Count)];
    }

    // ── WeightedRoundRobin ────────────────────────────────────────────────────

    [Benchmark(Description = "WeightedRoundRobin — 3 upstreams")]
    public UpstreamSettings WeightedRoundRobin_3()
    {
        var healthy = _upstreams3.Where(u => u.IsHealthy).ToList();
        return SelectWeighted(healthy);
    }

    [Benchmark(Description = "WeightedRoundRobin — 10 upstreams")]
    public UpstreamSettings WeightedRoundRobin_10()
    {
        var healthy = _upstreams10.Where(u => u.IsHealthy).ToList();
        return SelectWeighted(healthy);
    }

    // ── Hashed ────────────────────────────────────────────────────────────────

    // Mirrors LoadBalancer.GetNextUpstream: hash the query name so the same
    // domain always routes to the same upstream (cache-affinity).

    [Benchmark(Description = "Hashed — 3 upstreams (query-name hash)")]
    public UpstreamSettings Hashed_3()
    {
        var healthy = _upstreams3.Where(u => u.IsHealthy).ToList();
        const string queryName = "mail.example.com";
        return healthy[(queryName.GetHashCode() & 0x7FFFFFFF) % healthy.Count];
    }

    [Benchmark(Description = "Hashed — 10 upstreams (query-name hash)")]
    public UpstreamSettings Hashed_10()
    {
        var healthy = _upstreams10.Where(u => u.IsHealthy).ToList();
        const string queryName = "mail.example.com";
        return healthy[(queryName.GetHashCode() & 0x7FFFFFFF) % healthy.Count];
    }

    // ── LeastConnections ──────────────────────────────────────────────────────
    // Mirrors LoadBalancer: select the upstream with the smallest in-flight
    // counter from ConcurrentDictionary via MinBy.

    [Benchmark(Description = "LeastConnections — 3 upstreams")]
    public UpstreamSettings LeastConnections_3()
    {
        var healthy = _upstreams3.Where(u => u.IsHealthy).ToList();
        return healthy.MinBy(u => _inFlight3.GetValueOrDefault(u.Name, 0))!;
    }

    [Benchmark(Description = "LeastConnections — 10 upstreams")]
    public UpstreamSettings LeastConnections_10()
    {
        var healthy = _upstreams10.Where(u => u.IsHealthy).ToList();
        return healthy.MinBy(u => _inFlight10.GetValueOrDefault(u.Name, 0))!;
    }

    // ── Healthy filter alone (overhead attribution) ───────────────────────────

    [Benchmark(Description = "Healthy-filter LINQ only — 3 upstreams (no selection)")]
    public List<UpstreamSettings> HealthyFilter_3() =>
        _upstreams3.Where(u => u.IsHealthy).ToList();

    [Benchmark(Description = "Healthy-filter LINQ only — 10 upstreams (no selection)")]
    public List<UpstreamSettings> HealthyFilter_10() =>
        _upstreams10.Where(u => u.IsHealthy).ToList();

    // ── Helper (mirrors LoadBalancer.GetWeightedNext) ─────────────────────────

    private static UpstreamSettings SelectWeighted(List<UpstreamSettings> healthy)
    {
        var total = healthy.Sum(u => u.Weight);
        if (total <= 0)
            return healthy[Random.Shared.Next(healthy.Count)];

        int rng = Random.Shared.Next(total), cumulative = 0;
        foreach (var u in healthy)
        {
            cumulative += u.Weight;
            if (rng < cumulative) return u;
        }
        return healthy[0];
    }
}
