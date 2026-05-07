using System.Collections.Concurrent;
using System.Net;
using System.Text.RegularExpressions;
using ARSoft.Tools.Net.Dns;
using DnsLoadBalancer.Configuration;
using DnsLoadBalancer.Services.Upstream;
using Microsoft.Extensions.Options;
using Polly;
using Polly.CircuitBreaker;
using Polly.Retry;

namespace DnsLoadBalancer.Services;

/// <summary>
/// Rule engine, pool selector, response cache, and security gate.
///
/// SECURITY CHECKS (evaluated in order on every inbound query):
///   1. Global ACL  — drop if client IP is not in AllowedClients (when configured).
///   2. ANY filter  — refuse QTYPE=ANY to block UDP amplification.
///   3. DoS gate    — per-IP and per-rule rate limiting via DosMitigationService.
///   4. Cache       — return cached response when available (positive answers only).
///   5. Rule engine — first matching rule determines the action.
///   6. Rebinding   — NXDOMAIN if upstream returns a private/loopback address.
///
/// CACHE:
///   SIEVE-eviction cache (DnsResponseCache) keyed on "domain|qtype". Wire bytes
///   are stored and re-parsed on each hit so TTL decrement never mutates cached
///   state. Expired entries are removed lazily on access.
///
/// LB STRATEGIES:
///   All five strategies now function correctly.
///   Hashed   — hashes the query name (previously hashed the pool name, which
///              always returned the same upstream).
///   LeastConnections — tracks actual in-flight count per upstream via an
///              atomic ConcurrentDictionary counter (previously fell back to Random).
///
/// CONFIGUREAWAIT(false): Applied to every await.
/// </summary>
public sealed class LoadBalancer : ILoadBalancer
{
    private readonly DnsSettings _settings;
    private readonly ILogger<LoadBalancer> _logger;
    private readonly DosMitigationService _dosMitigation;

    // Read-only after construction — plain Dictionary is correct here.
    private readonly Dictionary<string, IUpstreamResolver> _resolvers;
    private readonly Dictionary<string, ResiliencePipeline<DnsMessage?>> _pipelines;
    // Bulkhead semaphores: non-null only when MaxConcurrentQueries > 0.
    private readonly Dictionary<string, SemaphoreSlim?> _bulkheads;

    private readonly ConcurrentDictionary<string, long> _poolIndices = new();
    private readonly ConcurrentDictionary<string, Regex> _regexCache = new();

    // In-flight counter per upstream name, used by LeastConnections.
    private readonly ConcurrentDictionary<string, int> _inFlightCounts = new();

    private readonly DnsResponseCache _cache;

    // ── Construction ─────────────────────────────────────────────────────

    public LoadBalancer(
        IOptions<DnsSettings> settings,
        ILogger<LoadBalancer> logger,
        DosMitigationService dosMitigation,
        System.Net.Http.IHttpClientFactory httpClientFactory)
    {
        _settings = settings.Value;
        _logger = logger;
        _dosMitigation = dosMitigation;
        _cache = new DnsResponseCache(
            _settings.Global.EnableCache,
            _settings.Global.MaxCacheSize);

        (_resolvers, _pipelines, _bulkheads) = BuildUpstreams(httpClientFactory);

        // Seed in-flight counters so LeastConnections never misses a key.
        foreach (var pool in _settings.Pools)
            foreach (var upstream in pool.Upstreams)
                _inFlightCounts[upstream.Name] = 0;
    }

    // ── Upstream initialisation ───────────────────────────────────────────

    private (Dictionary<string, IUpstreamResolver> resolvers,
             Dictionary<string, ResiliencePipeline<DnsMessage?>> pipelines,
             Dictionary<string, SemaphoreSlim?> bulkheads)
        BuildUpstreams(System.Net.Http.IHttpClientFactory httpClientFactory)
    {
        var resolvers  = new Dictionary<string, IUpstreamResolver>();
        var pipelines  = new Dictionary<string, ResiliencePipeline<DnsMessage?>>();
        var bulkheads  = new Dictionary<string, SemaphoreSlim?>();

        foreach (var pool in _settings.Pools)
        {
            foreach (var upstream in pool.Upstreams)
            {
                resolvers[upstream.Name] = upstream.Protocol.ToLowerInvariant() switch
                {
                    "https" or "doh" => new DohUpstreamResolver(
                        httpClientFactory,
                        upstream.Address,
                        forwardClientIp: upstream.UseProxyProtocol,
                        stripEdnsClientSubnet: upstream.StripEdnsClientSubnet,
                        _logger),

                    _ => new UdpTcpUpstreamResolver(
                        upstream.Address,
                        upstream.Port,
                        upstream.Protocol,
                        upstream.UseProxyProtocol,
                        upstream.StripEdnsClientSubnet,
                        _settings.Global.DefaultTimeoutMilliseconds,
                        _logger)
                };

                // Bulkhead: SemaphoreSlim-based cap; non-null when configured.
                bulkheads[upstream.Name] = upstream.MaxConcurrentQueries > 0
                    ? new SemaphoreSlim(upstream.MaxConcurrentQueries, upstream.MaxConcurrentQueries)
                    : null;

                var pipeline = new ResiliencePipelineBuilder<DnsMessage?>();
                pipeline
                    .AddCircuitBreaker(new CircuitBreakerStrategyOptions<DnsMessage?>
                    {
                        FailureRatio = 0.5,
                        MinimumThroughput = 5,
                        SamplingDuration = TimeSpan.FromSeconds(30),
                        BreakDuration = TimeSpan.FromSeconds(30),
                        ShouldHandle = args => ValueTask.FromResult(
                            args.Outcome.Exception is not null),
                        OnOpened = args => {
                            _logger.LogWarning(
                                "Circuit opened for {Up}: {Ex}",
                                upstream.Name, args.Outcome.Exception?.Message);
                            return ValueTask.CompletedTask;
                        },
                        OnClosed = args => {
                            _logger.LogInformation(
                                "Circuit closed for {Up}", upstream.Name);
                            return ValueTask.CompletedTask;
                        },
                        OnHalfOpened = args => {
                            _logger.LogInformation(
                                "Circuit half-open for {Up}", upstream.Name);
                            return ValueTask.CompletedTask;
                        }
                    })
                    .AddRetry(new RetryStrategyOptions<DnsMessage?>
                    {
                        MaxRetryAttempts = 2,
                        BackoffType = DelayBackoffType.Exponential,
                        Delay = TimeSpan.FromMilliseconds(100),
                        ShouldHandle = args => ValueTask.FromResult(
                            args.Outcome.Exception is not null)
                    });

                pipelines[upstream.Name] = pipeline.Build();
            }
        }

        return (resolvers, pipelines, bulkheads);
    }

    // ── Public entrypoint ─────────────────────────────────────────────────

    public async Task<DnsMessage?> ForwardQueryAsync(
        DnsMessage query, IPEndPoint clientEndPoint)
    {
        if (query.Questions.Count == 0)
            return null;

        var domain = query.Questions[0].Name.ToString().ToLowerInvariant().TrimEnd('.');
        var qtype  = query.Questions[0].RecordType;
        var clientIp = clientEndPoint.Address;

        // ── P1-1: Global ACL ──────────────────────────────────────────────
        // Silent drop: returning null gives no information to scanners.
        if (_settings.Global.AllowedClients.Count > 0
            && !NetworkHelper.IsIpInCidrList(clientIp, _settings.Global.AllowedClients))
        {
            _logger.LogWarning("ACL drop: {Ip} not in AllowedClients", clientIp);
            return null;
        }

        // ── P1-4: ANY query refusal (amplification protection) ────────────
        if (_settings.Global.RefuseAnyQueries && qtype == RecordType.Any)
        {
            _logger.LogInformation("ANY refused from {Ip} (amplification protection)", clientIp);
            return CreateResponse(query, ReturnCode.Refused);
        }

        // ── DoS gate ──────────────────────────────────────────────────────
        if (!_dosMitigation.IsAllowed(clientIp))
        {
            _logger.LogWarning("Query from {Ip} blocked by DoS protection", clientIp);
            return null;
        }

        // ── Cache lookup ──────────────────────────────────────────────────
        var cached = _cache.Lookup(domain, qtype, query.TransactionID);
        if (cached is not null)
        {
            _logger.LogDebug("Cache hit: {Domain} {Type}", domain, qtype);
            return cached;
        }

        // ── Rule engine ───────────────────────────────────────────────────
        foreach (var rule in _settings.Rules)
        {
            if (!IsMatch(rule, domain, qtype, clientIp))
                continue;

            if (!_dosMitigation.IsAllowed(clientIp, rule.Name))
            {
                _logger.LogWarning(
                    "Query from {Ip} blocked by QPS limit on rule {Rule}",
                    clientIp, rule.Name);
                return CreateResponse(query, ReturnCode.Refused);
            }

            _logger.LogDebug("Rule {Rule} matched {Domain} from {Ip}",
                rule.Name, domain, clientIp);

            if (rule.DelayMilliseconds is > 0)
                await Task.Delay(rule.DelayMilliseconds.Value).ConfigureAwait(false);

            switch (rule.Action.ToLowerInvariant())
            {
                case "drop":     return null;
                case "refuse":   return CreateResponse(query, ReturnCode.Refused);
                case "nxdomain": return CreateResponse(query, ReturnCode.NxDomain);
                case "servfail": return CreateResponse(query, ReturnCode.ServerFailure);
                case "truncate":
                    var tc = CreateResponse(query, ReturnCode.NoError);
                    tc.IsTruncated = true;
                    return tc;

                case "spoof":
                    if (!string.IsNullOrEmpty(rule.SpoofIp))
                        return CreateSpoofResponse(query, rule.SpoofIp);
                    break;

                case "forward":
                    var target = _settings.Pools.FirstOrDefault(p => p.Name == rule.TargetPool);
                    if (target != null)
                    {
                        var response = await ForwardToPoolAsync(query, target, clientEndPoint)
                            .ConfigureAwait(false);
                        if (response is not null)
                        {
                            response.TransactionID = query.TransactionID;
                            _cache.Store(domain, qtype, response);
                        }
                        return response;
                    }
                    break;
            }
        }

        // ── Default pool ──────────────────────────────────────────────────
        var defaultPool = _settings.Pools.FirstOrDefault();
        if (defaultPool is null)
            return null;

        var defaultResponse = await ForwardToPoolAsync(query, defaultPool, clientEndPoint)
            .ConfigureAwait(false);
        if (defaultResponse is not null)
        {
            defaultResponse.TransactionID = query.TransactionID;
            _cache.Store(domain, qtype, defaultResponse);
        }
        return defaultResponse;
    }

    // ── Pool forwarding ───────────────────────────────────────────────────

    private async Task<DnsMessage?> ForwardToPoolAsync(
        DnsMessage query, PoolSettings pool, IPEndPoint originalClient)
    {
        var queryName = query.Questions.Count > 0
            ? query.Questions[0].Name.ToString().ToLowerInvariant().TrimEnd('.')
            : string.Empty;

        var upstream = GetNextUpstream(pool, queryName);
        if (upstream is null)
        {
            _logger.LogError("No healthy upstreams in pool {Pool}", pool.Name);
            return null;
        }

        var pipeline  = _pipelines[upstream.Name];
        var resolver  = _resolvers[upstream.Name];
        var bulkhead  = _bulkheads.GetValueOrDefault(upstream.Name);

        // Bulkhead: reject immediately when all slots are taken.
        if (bulkhead is not null && !bulkhead.Wait(0))
        {
            _logger.LogWarning("Bulkhead full for upstream {Up} — query rejected", upstream.Name);
            return null;
        }

        // Track in-flight count for LeastConnections.  Increment before the
        // pipeline; decrement unconditionally in finally.
        _inFlightCounts.AddOrUpdate(upstream.Name, 1, (_, old) => old + 1);
        try
        {
            var response = await pipeline.ExecuteAsync(async ct =>
                await resolver.ResolveAsync(query, originalClient, ct).ConfigureAwait(false))
                .ConfigureAwait(false);

            // ── P1-3: DNS rebinding protection ────────────────────────────
            if (response is not null
                && _settings.Global.BlockRebinding
                && ContainsPrivateAddress(response))
            {
                _logger.LogWarning(
                    "Rebinding blocked: {Domain} resolved to a private/loopback address",
                    queryName);
                return CreateResponse(query, ReturnCode.NxDomain);
            }

            return response;
        }
        finally
        {
            _inFlightCounts.AddOrUpdate(upstream.Name, 0,
                (_, old) => old > 0 ? old - 1 : 0);
            bulkhead?.Release();
        }
    }

    // ── Upstream selection ────────────────────────────────────────────────

    private UpstreamSettings? GetNextUpstream(PoolSettings pool, string queryName = "")
    {
        var healthy = pool.Upstreams
            .Where(u => u.IsHealthy)
            .ToList();

        if (healthy.Count == 0)
            return null;

        return pool.Strategy switch
        {
            LoadBalancingStrategy.WeightedRoundRobin => GetWeightedNext(healthy),
            LoadBalancingStrategy.Random             => healthy[Random.Shared.Next(healthy.Count)],

            // Select the upstream with the fewest in-flight queries.
            LoadBalancingStrategy.LeastConnections =>
                healthy.MinBy(u => _inFlightCounts.GetValueOrDefault(u.Name, 0))!,

            // Hash the query name so the same domain always routes to the same
            // upstream (cache-affinity). Falls back to pool-name hash when the
            // query name is unavailable (e.g. health-check calls).
            LoadBalancingStrategy.Hashed =>
                healthy[((queryName.Length > 0 ? queryName : pool.Name).GetHashCode() & 0x7FFFFFFF)
                    % healthy.Count],

            _ => // RoundRobin
                healthy[(int)(_poolIndices.AddOrUpdate(
                    pool.Name, 0L, (_, old) => old + 1L) % healthy.Count)]
        };
    }

    private static UpstreamSettings GetWeightedNext(List<UpstreamSettings> healthy)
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

    // ── Rule matching ─────────────────────────────────────────────────────

    private bool IsMatch(RuleSettings rule, string domain, RecordType qtype, IPAddress clientIp)
    {
        if (!string.IsNullOrEmpty(rule.MatchDomain))
        {
            var pat = rule.MatchDomain.ToLowerInvariant();
            var matched = pat.StartsWith("*.", StringComparison.Ordinal)
                ? domain == pat[2..] || domain.EndsWith("." + pat[2..], StringComparison.Ordinal)
                : domain == pat;
            if (!matched) return false;
        }

        if (!string.IsNullOrEmpty(rule.MatchRegex))
        {
            var rx = _regexCache.GetOrAdd(rule.MatchRegex,
                r => new Regex(r,
                    RegexOptions.IgnoreCase | RegexOptions.Compiled | RegexOptions.NonBacktracking,
                    TimeSpan.FromMilliseconds(100)));
            bool matched;
            try { matched = rx.IsMatch(domain); }
            catch (RegexMatchTimeoutException)
            {
                _logger.LogWarning(
                    "Regex timeout for pattern {Pattern} on {Domain}",
                    rule.MatchRegex, domain);
                return false;
            }
            if (!matched) return false;
        }

        if (!string.IsNullOrEmpty(rule.MatchClientSubnet)
            && !NetworkHelper.IsIpInCidr(clientIp, rule.MatchClientSubnet))
        {
            return false;
        }

        if (!string.IsNullOrEmpty(rule.MatchQueryType)
            && (!Enum.TryParse<RecordType>(rule.MatchQueryType, ignoreCase: true, out var matchType)
                || qtype != matchType))
        {
            return false;
        }

        return true;
    }

    // ── Rebinding protection helper ───────────────────────────────────────

    private static bool ContainsPrivateAddress(DnsMessage response)
    {
        foreach (var record in response.AnswerRecords)
        {
            if (record is ARecord a && NetworkHelper.IsPrivateAddress(a.Address))
                return true;
            if (record is AaaaRecord aaaa && NetworkHelper.IsPrivateAddress(aaaa.Address))
                return true;
        }
        return false;
    }

    // ── Response builders ─────────────────────────────────────────────────

    private static DnsMessage CreateResponse(DnsMessage query, ReturnCode code)
    {
        var r = new DnsMessage
        {
            TransactionID  = query.TransactionID,
            IsQuery        = false,
            ReturnCode     = code,
            OperationCode  = query.OperationCode
        };
        if (query.Questions.Count > 0)
            r.Questions.Add(query.Questions[0]);

        var queryOpt = query.AdditionalRecords.OfType<OptRecord>().FirstOrDefault();
        if (queryOpt is not null)
        {
            r.AdditionalRecords.Add(new OptRecord
            {
                UdpPayloadSize = queryOpt.UdpPayloadSize,
                IsDnsSecOk     = queryOpt.IsDnsSecOk,
                Version        = 0,
            });
        }

        return r;
    }

    private static DnsMessage CreateSpoofResponse(DnsMessage query, string spoofIp)
    {
        var r = CreateResponse(query, ReturnCode.NoError);
        var q = query.Questions[0];
        if (!IPAddress.TryParse(spoofIp, out var ip))
            return r;

        if (ip.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork
            && q.RecordType == RecordType.A)
        {
            r.AnswerRecords.Add(new ARecord(q.Name, 3600, ip));
        }
        else if (ip.AddressFamily == System.Net.Sockets.AddressFamily.InterNetworkV6
                 && q.RecordType == RecordType.Aaaa)
        {
            r.AnswerRecords.Add(new AaaaRecord(q.Name, 3600, ip));
        }

        return r;
    }

    // ── Health status ─────────────────────────────────────────────────────

    public void UpdateUpstreamStatus(string name, bool isHealthy)
    {
        foreach (var pool in _settings.Pools)
            pool.Upstreams.FirstOrDefault(u => u.Name == name)?.IsHealthy = isHealthy;
    }
}
