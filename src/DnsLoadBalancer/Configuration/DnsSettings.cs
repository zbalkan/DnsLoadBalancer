using DnsLoadBalancer.ProxyProtocol;

namespace DnsLoadBalancer.Configuration;

public class DnsSettings
{
    public List<ListenerSettings> Listeners { get; set; } = new();
    public List<PoolSettings> Pools { get; set; } = new();
    public List<RuleSettings> Rules { get; set; } = new();
    public GlobalSettings Global { get; set; } = new();
}

public class GlobalSettings
{
    public int HealthCheckIntervalSeconds { get; set; } = 30;
    public int DefaultTimeoutMilliseconds { get; set; } = 2000;
    public int MaxConcurrentQueries { get; set; } = 10000;
    public int MaxDnsMessageSizeBytes { get; set; } = 4096;
    public DynamicBlockSettings? DynamicBlocking { get; set; }

    /// <summary>
    /// Source CIDRs allowed to send queries. Empty list = allow all (open resolver).
    /// Set to your LAN prefixes to prevent abuse: ["192.168.0.0/16", "127.0.0.1/32"].
    /// </summary>
    public List<string> AllowedClients { get; set; } = [];

    /// <summary>
    /// Refuse QTYPE=ANY queries with RCODE=REFUSED to eliminate UDP reflection
    /// amplification. Default: true.
    /// </summary>
    public bool RefuseAnyQueries { get; set; } = true;

    /// <summary>
    /// Return NXDOMAIN when an upstream response contains RFC 1918, loopback,
    /// or link-local addresses, blocking DNS rebinding attacks. Default: true.
    /// </summary>
    public bool BlockRebinding { get; set; } = true;

    /// <summary>
    /// Enable the in-memory positive response cache. Default: true.
    /// </summary>
    public bool EnableCache { get; set; } = true;

    /// <summary>
    /// Maximum cached entries. New entries are dropped when the limit is
    /// reached; existing entries expire naturally by TTL. Default: 10 000.
    /// </summary>
    public int MaxCacheSize { get; set; } = 10_000;
}

public class DynamicBlockSettings
{
    public bool Enabled { get; set; } = false;
    public int QueryThreshold { get; set; } = 100;
    public int BlockDurationMinutes { get; set; } = 10;
}

public class ListenerSettings
{
    public string Name { get; set; } = string.Empty;
    public string Type { get; set; } = "UDP";
    public string Address { get; set; } = "0.0.0.0";
    public int Port { get; set; } = 53;
    public int MaxConnections { get; set; } = 1000;
    public string? CertificatePath { get; set; }

    /// <summary>
    /// WARNING: Do not store certificate passwords in config files in production.
    /// Use environment variables or a secrets manager instead.
    /// </summary>
    public string? CertificatePassword { get; set; }

    /// <summary>
    /// HAProxy PROXY Protocol v2 mode for inbound connections on this listener.
    ///
    ///   None     — no PROXY Protocol expected; use raw connection address.
    ///   Optional — parse if the 12-byte signature is present; fall back to
    ///              connection address for direct clients (health checks, etc.).
    ///   Required — reject connections without a valid PROXY Protocol header.
    ///              Use when this listener is exclusively reached through a
    ///              trusted load balancer or forwarding tier.
    ///
    /// Default: None.  Set to Required on any listener sitting behind HAProxy,
    /// AWS NLB (with PROXY Protocol enabled), or another DnsLoadBalancer
    /// instance that forwards with UseProxyProtocol = true.
    /// </summary>
    public ProxyProtocolMode ProxyProtocol { get; set; } = ProxyProtocolMode.None;

    /// <summary>
    /// CIDRs from which PROXY Protocol headers are accepted. Empty = accept
    /// from any sender (backward-compatible default). Explicitly set this when
    /// ProxyProtocol is Optional or Required to prevent untrusted clients from
    /// spoofing source IPs via injected PROXY headers.
    /// Example: ["10.0.0.0/8", "127.0.0.1/32"]
    /// </summary>
    public List<string> TrustedProxies { get; set; } = [];
}

public class PoolSettings
{
    public string Name { get; set; } = string.Empty;
    public List<UpstreamSettings> Upstreams { get; set; } = new();
    public LoadBalancingStrategy Strategy { get; set; } = LoadBalancingStrategy.RoundRobin;
}

public class UpstreamSettings
{
    public string Name { get; set; } = string.Empty;
    public string Address { get; set; } = string.Empty;
    public int Port { get; set; } = 53;
    public string Protocol { get; set; } = "UDP";
    public int Weight { get; set; } = 1;

    private int _isHealthy = 1;

    public bool IsHealthy {
        get => Volatile.Read(ref _isHealthy) == 1;
        set => Volatile.Write(ref _isHealthy, value ? 1 : 0);
    }

    public HealthCheckSettings? HealthCheck { get; set; }

    /// <summary>
    /// When true, prepend a PROXY Protocol v2 header to every query forwarded
    /// to this upstream over TCP or UDP, carrying the original client endpoint.
    ///
    /// The upstream must understand PROXY Protocol v2 (dnsdist does out of the box;
    /// Technitium does not). For DoH upstreams, X-Forwarded-For is used instead —
    /// this flag has no effect on HTTPS upstream protocol.
    /// </summary>
    public bool UseProxyProtocol { get; set; } = false;

    /// <summary>
    /// Maximum simultaneous in-flight queries to this upstream (bulkhead isolation).
    /// 0 = unlimited. When the limit is reached, the query is rejected immediately
    /// (no queuing) so callers can try the next upstream.
    /// </summary>
    public int MaxConcurrentQueries { get; set; } = 0;

    /// <summary>
    /// Remove the EDNS Client Subnet option (type 8, RFC 7871) from queries before
    /// forwarding to this upstream. Prevents the upstream resolver from seeing the
    /// client's IP prefix, improving privacy at the cost of geo-accuracy.
    /// </summary>
    public bool StripEdnsClientSubnet { get; set; } = false;
}

public class HealthCheckSettings
{
    public string Type { get; set; } = "DNS";
    public string Domain { get; set; } = "example.com";
    public int IntervalSeconds { get; set; } = 10;

    /// <summary>
    /// Consecutive successful probes required before a down upstream is re-enabled.
    /// Prevents flapping on transient recoveries. Default: 2.
    /// </summary>
    public int RiseThreshold { get; set; } = 2;

    /// <summary>
    /// Consecutive failed probes required before a healthy upstream is disabled.
    /// Prevents flapping on transient errors. Default: 3.
    /// </summary>
    public int FallThreshold { get; set; } = 3;
}

public class RuleSettings
{
    public string Name { get; set; } = string.Empty;
    public string? MatchDomain { get; set; }
    public string? MatchRegex { get; set; }
    public string? MatchClientSubnet { get; set; }

    /// <summary>
    /// DNS query type to match (e.g. "A", "AAAA", "MX", "TXT", "PTR"). Case-insensitive.
    /// Null or empty matches all query types.
    /// </summary>
    public string? MatchQueryType { get; set; }

    public string Action { get; set; } = "Forward";
    public string? TargetPool { get; set; }
    public string? SpoofIp { get; set; }
    public int? DelayMilliseconds { get; set; }
    public int? QpsLimit { get; set; }
}

public enum LoadBalancingStrategy
{
    RoundRobin,
    Random,
    WeightedRoundRobin,
    LeastConnections,
    Hashed
}