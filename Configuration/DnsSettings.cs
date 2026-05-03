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
}

public class HealthCheckSettings
{
    public string Type { get; set; } = "DNS";
    public string Domain { get; set; } = "example.com";
    public int IntervalSeconds { get; set; } = 10;
}

public class RuleSettings
{
    public string Name { get; set; } = string.Empty;
    public string? MatchDomain { get; set; }
    public string? MatchRegex { get; set; }
    public string? MatchClientSubnet { get; set; }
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