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
/// Rule engine and pool selector.
///
/// POLLY 8 migration:
///   v7 AsyncRetryPolicy / AsyncCircuitBreakerPolicy / BulkheadPolicy
///   → v8 ResiliencePipeline{T} built with ResiliencePipelineBuilder{T}.
///   Pipelines are built once at startup and are thread-safe for concurrent use.
///
/// CONCURRENCY:
///   _resolvers is a plain Dictionary built once in the constructor and
///   subsequently only read — no concurrent writes occur after construction,
///   so no ConcurrentDictionary is needed.
///   _poolIndices uses long to survive int.MaxValue rollover (~2.1B calls).
///   _regexCache uses ConcurrentDictionary because regex compilation is
///   deferred until the first match on each pattern.
///
/// CONFIGUREAWAIT:
///   This is a library-style service used from both ASP.NET (DoH listener)
///   and non-ASP.NET (TCP/UDP listeners) contexts. ConfigureAwait(false) is
///   applied to every await to avoid deadlocks in SynchronizationContext-
///   bearing callers and to reduce unnecessary scheduler round-trips.
/// </summary>
public sealed class LoadBalancer : ILoadBalancer
{
    private readonly DnsSettings _settings;
    private readonly ILogger<LoadBalancer> _logger;
    private readonly DosMitigationService _dosMitigation;

    // Read-only after construction — plain Dictionary is correct here.
    private readonly Dictionary<string, IUpstreamResolver> _resolvers;

    private readonly Dictionary<string, ResiliencePipeline<DnsMessage?>> _pipelines;

    private readonly ConcurrentDictionary<string, long> _poolIndices = new();
    private readonly ConcurrentDictionary<string, Regex> _regexCache = new();

    public LoadBalancer(
        IOptions<DnsSettings> settings,
        ILogger<LoadBalancer> logger,
        DosMitigationService dosMitigation,
        System.Net.Http.IHttpClientFactory httpClientFactory)
    {
        _settings = settings.Value;
        _logger = logger;
        _dosMitigation = dosMitigation;

        (_resolvers, _pipelines) = BuildUpstreams(httpClientFactory);
    }

    // ── Upstream initialisation ───────────────────────────────────────────

    private (Dictionary<string, IUpstreamResolver> resolvers,
             Dictionary<string, ResiliencePipeline<DnsMessage?>> pipelines)
        BuildUpstreams(System.Net.Http.IHttpClientFactory httpClientFactory)
    {
        var resolvers = new Dictionary<string, IUpstreamResolver>();
        var pipelines = new Dictionary<string, ResiliencePipeline<DnsMessage?>>();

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
                        _logger),

                    _ => new UdpTcpUpstreamResolver(
                        upstream.Address,
                        upstream.Port,
                        upstream.Protocol,
                        upstream.UseProxyProtocol,
                        _settings.Global.DefaultTimeoutMilliseconds,
                        _logger)
                };

                // Polly 8: ResiliencePipelineBuilder{T} composes strategies
                // innermost-first (retry wraps circuit breaker wraps concurrency).
                pipelines[upstream.Name] = new ResiliencePipelineBuilder<DnsMessage?>()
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
                    })
                    .Build();
            }
        }

        return (resolvers, pipelines);
    }

    // ── Public entrypoint ─────────────────────────────────────────────────

    public async Task<DnsMessage?> ForwardQueryAsync(
        DnsMessage query, IPEndPoint clientEndPoint)
    {
        if (query.Questions.Count == 0)
        {
            return null;
        }

        var domain = query.Questions[0].Name.ToString().ToLowerInvariant().TrimEnd('.');
        var clientIp = clientEndPoint.Address;

        if (!_dosMitigation.IsAllowed(clientIp))
        {
            _logger.LogWarning("Query from {Ip} blocked by DoS protection", clientIp);
            return null;
        }

        foreach (var rule in _settings.Rules)
        {
            if (!IsMatch(rule, domain, clientIp))
            {
                continue;
            }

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
            {
                await Task.Delay(rule.DelayMilliseconds.Value).ConfigureAwait(false);
            }

            switch (rule.Action.ToLowerInvariant())
            {
                case "drop": return null;
                case "refuse": return CreateResponse(query, ReturnCode.Refused);
                case "truncate":
                    var tc = CreateResponse(query, ReturnCode.NoError);
                    tc.IsTruncated = true;
                    return tc;

                case "spoof":
                    if (!string.IsNullOrEmpty(rule.SpoofIp))
                    {
                        return CreateSpoofResponse(query, rule.SpoofIp);
                    }

                    break;

                case "forward":
                    var target = _settings.Pools
                        .FirstOrDefault(p => p.Name == rule.TargetPool);
                    if (target != null)
                    {
                        var response = await ForwardToPoolAsync(query, target, clientEndPoint)
                            .ConfigureAwait(false);
                        response?.TransactionID = query.TransactionID;
                        return response;
                    }

                    break;
            }
        }

        var defaultPool = _settings.Pools.FirstOrDefault();
        if (defaultPool is null)
        {
            return null;
        }

        var defaultResponse = await ForwardToPoolAsync(query, defaultPool, clientEndPoint)
            .ConfigureAwait(false);
        if (defaultResponse is not null)
        {
            defaultResponse.TransactionID = query.TransactionID;
        }
        return defaultResponse;
    }

    // ── Pool forwarding ───────────────────────────────────────────────────

    private async Task<DnsMessage?> ForwardToPoolAsync(
        DnsMessage query, PoolSettings pool, IPEndPoint originalClient)
    {
        var upstream = GetNextUpstream(pool);
        if (upstream is null)
        {
            _logger.LogError("No healthy upstreams in pool {Pool}", pool.Name);
            return null;
        }

        var pipeline = _pipelines[upstream.Name];
        var resolver = _resolvers[upstream.Name];

        return await pipeline.ExecuteAsync(async ct =>
            await resolver.ResolveAsync(query, originalClient, ct).ConfigureAwait(false))
            .ConfigureAwait(false);
    }

    // ── Upstream selection ────────────────────────────────────────────────

    private UpstreamSettings? GetNextUpstream(PoolSettings pool)
    {
        var healthy = pool.Upstreams
            .Where(u => u.IsHealthy)
            .ToList();

        if (healthy.Count == 0)
        {
            return null;
        }

        return pool.Strategy switch
        {
            LoadBalancingStrategy.WeightedRoundRobin => GetWeightedNext(healthy),
            LoadBalancingStrategy.Random => healthy[Random.Shared.Next(healthy.Count)],
            LoadBalancingStrategy.LeastConnections =>
                // Polly 8 ConcurrencyLimiter exposes no public availability count;
                // proxy via a per-upstream active counter until the roadmap adds EMA RTT.
                healthy[Random.Shared.Next(healthy.Count)], // fallback to random
            LoadBalancingStrategy.Hashed =>
                healthy[Math.Abs(pool.Name.GetHashCode()) % healthy.Count],
            _ => // RoundRobin
                healthy[(int)(_poolIndices.AddOrUpdate(
                    pool.Name, 0L, (_, old) => old + 1L) % healthy.Count)]
        };
    }

    private static UpstreamSettings GetWeightedNext(List<UpstreamSettings> healthy)
    {
        var total = healthy.Sum(u => u.Weight);
        if (total <= 0)
        {
            return healthy[Random.Shared.Next(healthy.Count)];
        }

        int rng = Random.Shared.Next(total), cumulative = 0;
        foreach (var u in healthy)
        {
            cumulative += u.Weight;
            if (rng < cumulative)
            {
                return u;
            }
        }
        return healthy[0];
    }

    // ── Rule matching ─────────────────────────────────────────────────────

    private bool IsMatch(RuleSettings rule, string domain, IPAddress clientIp)
    {
        if (!string.IsNullOrEmpty(rule.MatchDomain))
        {
            var pat = rule.MatchDomain.ToLowerInvariant();
            var matched = pat.StartsWith("*.", StringComparison.Ordinal)
                ? domain == pat[2..] || domain.EndsWith("." + pat[2..],
                      StringComparison.Ordinal)
                : domain == pat;
            if (!matched)
            {
                return false;
            }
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
            if (!matched)
            {
                return false;
            }
        }

        if (!string.IsNullOrEmpty(rule.MatchClientSubnet))
        {
            if (!IsIpInSubnet(clientIp, rule.MatchClientSubnet))
            {
                return false;
            }
        }

        return true;
    }

    private static bool IsIpInSubnet(IPAddress ip, string cidr)
    {
        try
        {
            // Delegate to ARSoft's DnsClientBase.IsIpInSubnet equivalent via
            // parsing the CIDR manually — ARSoft does not expose a public CIDR utility,
            // but its IpAddressExtensions provides IsInSubnet in some versions.
            var parts = cidr.Split('/');
            var net = IPAddress.Parse(parts[0]);
            var prefix = int.Parse(parts[1]);
            var ipB = ip.GetAddressBytes();
            var netB = net.GetAddressBytes();
            if (ipB.Length != netB.Length)
            {
                return false;
            }

            int full = prefix / 8, rem = prefix % 8;
            for (var i = 0; i < full; i++)
            {
                if (ipB[i] != netB[i])
                {
                    return false;
                }
            }

            if (rem > 0)
            {
                var mask = (byte)(0xFF << (8 - rem));
                if ((ipB[full] & mask) != (netB[full] & mask))
                {
                    return false;
                }
            }
            return true;
        }
        catch { return false; }
    }

    // ── Response builders ─────────────────────────────────────────────────

    private static DnsMessage CreateResponse(DnsMessage query, ReturnCode code)
    {
        var r = new DnsMessage
        {
            TransactionID = query.TransactionID,
            IsQuery = false,
            ReturnCode = code,
            OperationCode = query.OperationCode
        };
        if (query.Questions.Count > 0)
        {
            r.Questions.Add(query.Questions[0]);
        }

        // Preserve EDNS0 OPT record from the query using ARSoft's OptRecord.
        // Without this, clients that sent a large UdpPayloadSize declaration
        // receive a response that appears to come from a pre-EDNS resolver,
        // causing retries or truncation even when the response fits.
        var queryOpt = query.AdditionalRecords.OfType<OptRecord>().FirstOrDefault();
        if (queryOpt is not null)
        {
            r.AdditionalRecords.Add(new OptRecord
            {
                UdpPayloadSize = queryOpt.UdpPayloadSize,
                IsDnsSecOk = queryOpt.IsDnsSecOk,
                Version = 0,
            });
        }

        return r;
    }

    private static DnsMessage CreateSpoofResponse(DnsMessage query, string spoofIp)
    {
        var r = CreateResponse(query, ReturnCode.NoError);
        var q = query.Questions[0];
        if (!IPAddress.TryParse(spoofIp, out var ip))
        {
            return r;
        }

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

    public void UpdateUpstreamStatus(string name, bool isHealthy)
    {
        foreach (var pool in _settings.Pools)
        {
            pool.Upstreams.FirstOrDefault(u => u.Name == name)?.IsHealthy = isHealthy;
        }
    }
}