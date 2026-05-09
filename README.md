# DnsLoadBalancer

A high-performance DNS load balancer and privacy proxy written in C# on .NET 9. Accepts plain DNS over UDP and TCP from LAN clients, forwards all upstream traffic over encrypted protocols (DoH, DoT, DoQ), and preserves original client identity across proxy hops using the HAProxy PROXY Protocol v2.

Designed for enterprise and MSSP environments where per-client policy enforcement, confidential upstream resolution, and multi-protocol listener flexibility are non-negotiable.

---

## Architecture

```
                        ┌──────────────────────────────────────────────────┐
                        │               DnsLoadBalancer                    │
                        │                                                  │
  Clients (UDP/TCP) ───►│  UdpListenerService   ┐                         │
  Clients (DoT)     ───►│  TlsListenerService   ├─► DnsProcessor          │
  Clients (DoH)     ───►│  DohListenerService   │        │                │
  Clients (DoQ)     ───►│  DoqListenerService   ┘        ▼                │
  HAProxy (PP v2)   ───►│  TcpListenerService        LoadBalancer         │
                        │                          (rule engine +         │
                        │  ┌───────────────────────  pool selector)       │
                        │  │ PROXY Protocol Parser │        │              │
                        │  │ restores real client  │        ▼              │
                        │  │ IP from PP v2 header  │  IUpstreamResolver   │
                        │  └───────────────────────┘  ┌────┴────────┐     │
                        │                             │             │     │
                        │                    UdpTcpResolver  DohResolver  │
                        │                    (+ PP v2 out)  (+ XFF out)  │
                        └──────────────┬──────────────┴─────────────┘─────┘
                                       │
                    ┌──────────────────┼──────────────────┐
                    ▼                  ▼                   ▼
             UDP/TCP upstream    DoH upstream         dnsdist backend
             (plain or PP v2)    (HTTPS/HTTP2)        (PP v2 aware)
```

### Identity Preservation

The central design invariant is that the **real client IP never leaves the forwarding pipeline**. When a PROXY Protocol header is present on an inbound connection, the listener extracts the original client endpoint before any processing begins. That endpoint flows unchanged through `DnsProcessor` → `LoadBalancer` → `IUpstreamResolver`, where it becomes either a PROXY Protocol v2 header on TCP/UDP upstreams, or an `X-Forwarded-For` header on DoH upstreams. No downstream backend sees the load balancer's own address as the query source.

---

## Features

### Inbound Protocols

| Protocol | Transport | Port (default) | Listener |
|---|---|---|---|
| Plain DNS | UDP | 53 | `UdpListenerService` |
| Plain DNS | TCP | 53 | `TcpListenerService` |
| DNS-over-TLS (DoT) | TLS 1.2/1.3 | 853 | `TlsListenerService` |
| DNS-over-HTTPS (DoH) | HTTPS GET + POST | 443 | `DohListenerService` |
| DNS-over-QUIC (DoQ) | QUIC | 853 | `DoqListenerService` |

### Upstream Protocols

| Protocol | Implementation | Notes |
|---|---|---|
| UDP | ARSoft `DnsClient` (pooled per upstream) | Default |
| TCP | Raw `TcpClient` per query | Used when `protocol: TCP` |
| DoH | `IHttpClientFactory` named client | HTTP/2 multiplexed; one TLS connection per upstream |

DoT and DoQ upstream support are on the roadmap (Phase 6).

### Load Balancing Strategies

Configured per pool via `strategy:` in `appsettings.yaml`.

| Strategy | Behaviour |
|---|---|
| `RoundRobin` | Rotating index; overflow-safe (`long` counter) |
| `WeightedRoundRobin` | Probabilistic weight selection; zero-weight safe |
| `Random` | Uniform random selection across healthy upstreams |
| `LeastConnections` | Selects upstream with fewest in-flight queries (atomic `ConcurrentDictionary` counter) |
| `Hashed` | Stable query-name hash; same domain always routes to the same upstream (cache-affinity) |

### Resilience (Polly)

Each upstream gets two independent Polly policies composed as a pipeline:

- **Retry** — 2 attempts with exponential backoff (100 ms, 200 ms) on any exception.
- **Circuit Breaker** — opens when ≥ 50 % of the last 5+ queries fail within a 30 s window; half-open probe after 30 s; logs on break, reset, and half-open.

Per-upstream concurrency is capped independently via a `SemaphoreSlim` bulkhead controlled by `maxConcurrentQueries` on the upstream config (0 = unlimited). Queries that arrive when the bulkhead is full are rejected immediately with no queuing.

### Rate Limiting and DoS Mitigation

Implemented in `DosMitigationService` using `System.Threading.RateLimiting` primitives — no hand-rolled counters, no TOCTOU races.

- **Per-IP dynamic blocking** — `FixedWindowRateLimiter` per source address; clients exceeding `queryThreshold` queries/second are added to a timed block list. Blocked clients are dropped before DNS parsing (zero allocation, zero response).
- **Per-rule QPS limiting** — `TokenBucketRateLimiter` per named rule; excess queries receive `REFUSED`.

### Rule Engine

Rules are evaluated in order against each inbound query. The first match wins.

| Match field | Type | Example |
|---|---|---|
| `matchDomain` | Exact or `*.` wildcard | `*.internal.corp` |
| `matchRegex` | Compiled regex with 100 ms timeout | `^.*\.example\.com$` |
| `matchClientSubnet` | CIDR | `192.168.1.0/24` |
| `matchQueryType` | DNS record type name (case-insensitive) | `A`, `AAAA`, `MX`, `TXT`, `ANY` |

| Action | Behaviour |
|---|---|
| `Forward` | Route to named pool |
| `Drop` | Silent discard; no response allocated |
| `Refuse` | Return `REFUSED` |
| `NxDomain` | Return `NXDOMAIN` (e.g. block-page alternative to Drop) |
| `ServFail` | Return `SERVFAIL` |
| `Truncate` | Set TC bit; forces client TCP retry |
| `Spoof` | Return configured IPv4 or IPv6 address |
| `Delay` | Artificial delay then forward (testing) |

### PROXY Protocol v2 (HAProxy format)

Full inbound parse and outbound write of HAProxy PROXY Protocol v2 (binary format), as specified in the [HAProxy documentation §2.2](https://www.haproxy.org/download/1.8/doc/proxy-protocol.txt) and used by [dnsdist](https://dnsdist.org/advanced/proxying.html).

**Why this matters:** Without PROXY Protocol, any backend sitting downstream of this load balancer sees the proxy's own IP as the query source, making per-client rate limiting, per-tenant policy enforcement, and per-device logging impossible. PROXY Protocol v2 carries the original client IP and port in a binary header that the backend reads before any DNS processing.

**Inbound (parsing)** — configured per listener with `proxyProtocol:`:

| Mode | Behaviour |
|---|---|
| `None` (default) | No PROXY Protocol expected; use raw connection address |
| `Optional` | Parse header if the 12-byte signature is present; fall back to connection address for direct clients (health checks, on-call access) |
| `Required` | Reject connections whose first bytes do not match the PROXY Protocol v2 signature |

**Ordering constraint for DoT:** The PROXY Protocol header arrives in plaintext *before* the TLS ClientHello. The `TlsListenerService` reads it from the raw TCP stream before calling `AuthenticateAsServerAsync`. Reversing this order would cause the TLS handshake to fail or misparse the header bytes as a ClientHello.

**Outbound (writing)** — configured per upstream with `useProxyProtocol: true`:

| Upstream protocol | Mechanism |
|---|---|
| UDP | 28-byte (IPv4) or 52-byte (IPv6) PROXY header prepended to every datagram |
| TCP | Header written once per connection, before the 2-byte DNS length prefix |
| DoH | `X-Forwarded-For` HTTP header (PROXY Protocol is a TCP-level mechanism; HTTP already has a standardised identity header) |

### Security

- **TLS 1.2 / TLS 1.3** — enforced on all encrypted listeners; older protocol versions rejected.
- **ArrayPool buffer management** — zero heap allocation per query for buffer lifecycle; pool slots returned in `finally` blocks.
- **Message size bounds** — inbound TCP/TLS/DoQ connections with declared message length exceeding `maxDnsMessageSizeBytes` are dropped before any allocation (prevents 65 KB exhaustion attack on the 2-byte length prefix).
- **DoH body bounds** — GET `?dns=` parameter length and POST `Content-Length` are validated before decoding; oversized requests receive HTTP 413.
- **Transaction ID decoupling** — every forwarded query receives a fresh random transaction ID via `Random.Shared.Next(1, 65536)`. This decouples the upstream TxID space from the client's TxID space, preventing birthday-attack-based DNS cache poisoning through a compromised upstream.
- **Connection limits** — TCP and TLS listeners gate `AcceptTcpClientAsync` behind a `SemaphoreSlim` with a configurable ceiling (`maxConnections`), preventing task exhaustion under SYN flood or slow-loris attacks.
- **Regex match timeout** — compiled rule regexes run with a 100 ms per-match timeout; patterns that cause catastrophic backtracking are caught, logged, and treated as non-matching rather than hanging a thread.
- **Wildcard label boundary** — `*.example.com` matches `sub.example.com` and `example.com` but not `notexample.com`. The boundary check requires a `.` separator, closing the suffix-hijack bypass present in many naive implementations.

### Logging

[Serilog](https://serilog.net/) with two sinks:

- Console — structured template with timestamp, level, message, and property bag.
- Rolling file — daily rotation under `logs/dns-loadbalancer-<date>.log`.

Microsoft framework logs are suppressed to `Warning` level to reduce noise.

---

## Configuration

All configuration lives in `appsettings.yaml`. Environment variables loaded via `AddEnvironmentVariables()` override YAML values, enabling secrets injection in containerised deployments without modifying the file.

### Global settings

```yaml
global:
  # How often the health check probe runs against each upstream.
  healthCheckIntervalSeconds: 30

  # Per-upstream query timeout in milliseconds.
  defaultTimeoutMilliseconds: 2000

  # Maximum simultaneous in-flight queries across all listeners.
  maxConcurrentQueries: 10000

  # Maximum DNS message size in bytes accepted from TCP/TLS/DoQ transports.
  # Rejects oversized length-prefix declarations before allocating any buffer.
  # Legitimate DNS messages are almost never above 4096 bytes over TCP.
  maxDnsMessageSizeBytes: 4096

  # Dynamic per-IP rate limiting. Disabled by default.
  dynamicBlocking:
    enabled: true
    queryThreshold: 100     # Queries per second per source IP before blocking
    blockDurationMinutes: 10
```

### Listeners

```yaml
listeners:
  - name: "lan-udp"
    type: "UDP"             # UDP | TCP | TLS | HTTPS | QUIC
    address: "0.0.0.0"
    port: 53
    proxyProtocol: "None"   # None | Optional | Required

  - name: "lan-tcp"
    type: "TCP"
    address: "0.0.0.0"
    port: 53
    maxConnections: 1000    # TCP/TLS only; caps concurrent connections
    proxyProtocol: "None"

  - name: "dot-listener"
    type: "TLS"
    address: "0.0.0.0"
    port: 853
    maxConnections: 500
    certificatePath: "/etc/certs/server.pfx"
    # certificatePassword: set via environment variable, not here
    proxyProtocol: "Optional"

  - name: "doh-listener"
    type: "HTTPS"
    address: "0.0.0.0"
    port: 443
    certificatePath: "/etc/certs/server.pfx"
    proxyProtocol: "None"

  - name: "doq-listener"
    type: "QUIC"
    address: "0.0.0.0"
    port: 853
    certificatePath: "/etc/certs/server.pfx"
    proxyProtocol: "None"
```

> **Security:** Never store `certificatePassword` in `appsettings.yaml`. Inject it at runtime via an environment variable or a secrets manager. The field is documented in `DnsSettings.cs` with an explicit warning.

### Pools and upstreams

```yaml
pools:
  - name: "doh-pool"
    strategy: "WeightedRoundRobin"  # RoundRobin | WeightedRoundRobin | Random | LeastConnections | Hashed
    upstreams:
      - name: "cloudflare-doh"
        address: "https://1.1.1.1/dns-query"
        protocol: "DoH"             # UDP | TCP | DoH
        weight: 3
        useProxyProtocol: true      # DoH: sends X-Forwarded-For header with real client IP
        healthCheck:
          type: "DNS"
          domain: "example.com"

      - name: "quad9-doh"
        address: "https://9.9.9.9/dns-query"
        protocol: "DoH"
        weight: 2
        useProxyProtocol: true
        healthCheck:
          type: "DNS"
          domain: "example.com"

  - name: "dnsdist-pool"
    strategy: "RoundRobin"
    upstreams:
      - name: "dnsdist-1"
        address: "10.0.0.10"
        port: 5300
        protocol: "TCP"
        useProxyProtocol: true      # TCP: sends PROXY Protocol v2 header; backend must understand it
        healthCheck:
          type: "DNS"
          domain: "example.com"
```

### Rules

```yaml
rules:
  - name: "block-malware"
    matchDomain: "*.malware.example"   # wildcard: boundary-correct label matching
    action: "Refuse"

  - name: "route-internal"
    matchClientSubnet: "192.168.1.0/24"
    matchDomain: "*.internal.corp"
    action: "Forward"
    targetPool: "doh-pool"

  - name: "spoof-captive"
    matchDomain: "captive.example.com"
    action: "Spoof"
    spoofIp: "192.168.1.1"

  - name: "rate-limit-guests"
    matchClientSubnet: "10.10.0.0/16"
    action: "Forward"
    targetPool: "doh-pool"
    qpsLimit: 20                       # queries per second for this rule

  - name: "block-regex"
    matchRegex: "^.*\\.(ru|cn|kp)$"
    action: "Refuse"
```

---

## Deployment Topologies

### Topology 1 — Direct (single instance)

Clients resolve against the load balancer directly. All upstream traffic is encrypted via DoH.

```
LAN Clients ──UDP/TCP:53──► DnsLoadBalancer ──DoH (HTTPS/H2)──► Upstream Resolvers
```

```yaml
listeners:
  - { name: lan-udp, type: UDP, port: 53, proxyProtocol: None }
  - { name: lan-tcp, type: TCP, port: 53, proxyProtocol: None }

pools:
  - name: doh-pool
    strategy: WeightedRoundRobin
    upstreams:
      - { name: cf, address: "https://1.1.1.1/dns-query", protocol: DoH, weight: 3 }
      - { name: q9, address: "https://9.9.9.9/dns-query", protocol: DoH, weight: 2 }
```

### Topology 2 — Behind HAProxy (horizontal scale)

HAProxy terminates inbound connections and forwards with PROXY Protocol v2, enabling multiple load balancer instances behind a single VIP while preserving client IP through the full stack.

```
Clients ──► HAProxy VIP ──PROXY v2──► DnsLoadBalancer ×N ──DoH──► Upstream
```

HAProxy configuration:

```haproxy
frontend dns_tcp
    bind *:53
    mode tcp
    default_backend dns_lb

backend dns_lb
    mode tcp
    balance leastconn
    server lb1 10.0.0.1:5300 send-proxy-v2
    server lb2 10.0.0.2:5300 send-proxy-v2
```

DnsLoadBalancer listener:

```yaml
listeners:
  - name: haproxy-tcp
    type: TCP
    address: "0.0.0.0"
    port: 5300
    maxConnections: 2000
    proxyProtocol: Required   # reject connections without a valid PROXY Protocol header
```

### Topology 3 — DnsLoadBalancer → dnsdist → Authoritative/Recursive

DnsLoadBalancer acts as the policy and routing layer; dnsdist handles recursive resolution and advanced filtering. The full client IP chain is preserved end-to-end via PROXY Protocol on the internal leg.

```
Clients ──UDP/TCP──► DnsLoadBalancer ──TCP + PP v2──► dnsdist ──► Resolvers
```

DnsLoadBalancer upstream:

```yaml
pools:
  - name: dnsdist-pool
    strategy: RoundRobin
    upstreams:
      - name: dnsdist-1
        address: "10.0.0.10"
        port: 5300
        protocol: TCP
        useProxyProtocol: true
```

dnsdist configuration:

```lua
addLocal("0.0.0.0:5300", {useProxyProtocol = true})
setACL({"10.0.0.0/8"})  -- restrict to load balancer subnet
```

---

## Project Structure

```
DnsLoadBalancer/
├── Configuration/
│   └── DnsSettings.cs          — All configuration model classes and enums
├── ProxyProtocol/
│   ├── ProxyProtocolHeader.cs  — Wire format constants and Build() factory
│   ├── ProxyProtocolParser.cs  — Inbound TCP stream and UDP datagram parsing
│   └── ProxyProtocolWriter.cs  — Outbound TCP stream write and UDP prepend
├── Services/
│   ├── DnsProcessor.cs         — Buffer parsing, query logging, response dispatch
│   ├── DosMitigationService.cs — Per-IP and per-rule rate limiting
│   ├── HealthCheckService.cs   — Background upstream health probe
│   ├── ILoadBalancer.cs        — Load balancer interface
│   ├── LoadBalancer.cs         — Rule engine, pool selection, Polly resilience
│   ├── DohListenerService.cs   — Kestrel-based DoH listener (GET + POST)
│   ├── DoqListenerService.cs   — System.Net.Quic DoQ listener
│   ├── TcpListenerService.cs   — TCP listener with connection semaphore
│   ├── TlsListenerService.cs   — DoT listener (PROXY Protocol before TLS handshake)
│   ├── UdpListenerService.cs   — UDP listener with ArrayPool buffer management
│   └── Upstream/
│       ├── IUpstreamResolver.cs       — Resolver interface (query + originalClient)
│       ├── DohUpstreamResolver.cs     — DoH with HTTP/2 and X-Forwarded-For
│       └── UdpTcpUpstreamResolver.cs  — UDP/TCP with optional PROXY Protocol v2
├── Program.cs                  — DI registration, HttpClient configuration, host setup
└── appsettings.yaml            — Single authoritative configuration source
```

---

## Dependencies

| Package | Purpose |
|---|---|
| `ARSoft.Tools.Net` | DNS message parsing and serialisation |
| `Polly` | Circuit breaker, bulkhead, retry policies |
| `Serilog` | Structured logging with console and rolling file sinks |
| `YamlDotNet` | YAML configuration deserialisation |
| `System.Net.Quic` | DoQ listener (built into .NET 9) |
| `System.Threading.RateLimiting` | Lock-free rate limiter primitives (built into .NET 7+) |

---

## Building

Requires .NET 10 SDK.

```bash
dotnet build
dotnet run --project DnsLoadBalancer
```

For production:

```bash
dotnet publish -c Release -r linux-x64 --self-contained true -o ./publish
./publish/DnsLoadBalancer
```

The process needs `CAP_NET_BIND_SERVICE` (Linux) or administrator privileges (Windows) to bind to ports below 1024. For production deployments, run as a non-root user and grant the capability explicitly:

```bash
sudo setcap 'cap_net_bind_service=+ep' ./publish/DnsLoadBalancer
```

---

## Security Notes

**Certificate passwords** must not appear in `appsettings.yaml`. Inject via environment variable:

```bash
export DnsSettings__Listeners__0__CertificatePassword="your-password"
```

**PROXY Protocol Required mode** should only be set on listeners that are exclusively reachable through a trusted forwarding tier. If a direct client can reach a `Required` listener, the connection will be rejected regardless of the client's intent.

**Open resolver risk:** If any listener is bound to `0.0.0.0` without a global ACL, the proxy is reachable from any network interface. Configure `global.allowedClients` with your LAN prefixes (e.g. `["192.168.0.0/16", "10.0.0.0/8"]`); an empty list allows all sources.

**DoH GET parameter validation:** The `?dns=` base64url parameter is size-bounded before decoding. The maximum length is derived from `maxDnsMessageSizeBytes` (default 4096), preventing allocation of large byte arrays before any DNS parsing occurs.

---

## Roadmap

The following features are planned in priority order. Each corresponds to a gap identified in the comparative analysis against [sdproxy](https://github.com/cbuijs/sdproxy).

### Phase 1 — Security Hardening ✅ Complete
- ✅ **DNS rebinding protection** — `global.blockRebinding` (default `true`): upstream A/AAAA answers containing RFC 1918 / loopback / link-local addresses return `NXDOMAIN`.
- ✅ **Global CIDR ACL** — `global.allowedClients` CIDR list; empty = allow all. Checked before any rule processing.
- ✅ **ANY query drop** — `global.refuseAnyQueries` (default `true`): `QTYPE=ANY` returns `REFUSED` before rule evaluation.
- ✅ **Penalty box** — Timed per-IP block list swept every minute; configurable duration via `global.dynamicBlocking`.

### Phase 2 — Response Cache ⚠️ Partial
- ✅ **SIEVE eviction cache** — Positive responses cached by `domain|qtype` key, TTL-based lazy expiry, wire-byte storage with re-parse on hit.
- ❌ **Negative caching (RFC 2308)** — `NXDOMAIN` and `NODATA` responses still hit upstream on every query.
- ❌ **Serve-stale (RFC 8767)** — Expired entries are evicted rather than served during upstream failures.
- ❌ **Request coalescing** — SingleFlight pattern: identical concurrent cache-miss queries generate one upstream exchange; all waiters receive the same response.

### Phase 3 — Connection Efficiency
- **HTTP/2 verified upstream multiplexing** — Validate that the named `HttpClient` with `SocketsHttpHandler` correctly shares one TLS connection per DoH upstream under load.
- **EMA latency tracking** — Per-upstream exponential moving average of observed RTT; add `Fastest` strategy (epsilon-greedy: exploit lowest EMA, explore with 5% random selection).
- **DoT upstream support** — `DotUpstreamResolver` using pooled TCP/TLS connections (up to N idle per endpoint).

### Phase 4 — Threat Detection
- **DGA detection** — O(n) zero-allocation logistic regression on the query hot path. Extracts Shannon entropy, vowel/consonant skew, digit ratio, and consonant run length. Configurable threshold; per-domain allowlist.
- **DNS exfiltration detection** — EMA byte-rate profiling per source IP. Flags anomalous volumetric bursts above a configurable multiplier of the client's baseline. Default action: `LOG` before switching to `DROP`.

### Phase 5 — Observability
- **OpenTelemetry metrics** — `System.Diagnostics.Metrics` counters and histograms (total queries, cache hits, DGA blocks, rebinding blocks, exfil blocks, rate-limit drops, query duration). Prometheus exporter endpoint.
- **Config validation CLI** — `--test` flag: parse, validate constraint rules, emit errors, exit with non-zero status. Suitable for CI/CD pipeline integration and IaC change gates.

### Phase 6 — Protocol Completeness
- **DoT upstream** — DNS-over-TLS on port 853 with TLS 1.2/1.3 and connection pooling.
- **EDNS padding** — RFC 7830 padding on encrypted upstream queries to prevent traffic-analysis-based domain inference from TLS record sizes.
- **DNSSEC cache key hardening** — Include `DO` and `CD` EDNS bits in cache keys to prevent cross-contamination between DNSSEC-aware and DNSSEC-unaware clients.
- ✅ **ECS stripping** — `stripEdnsClientSubnet: true` per upstream; EDNS option type 8 (Client Subnet) is removed before forwarding. Configurable per upstream so geo-aware and privacy upstreams can coexist in one pool.

### Phase 7 — Advanced
- **Consensus upstream mode** — Query all upstreams in a pool simultaneously; return the response only if all healthy upstreams agree on the CNAME chain and final IP set. Drop with `SERVFAIL` on divergence.
- **ECH outbound** — Encrypt the SNI during TLS handshakes to upstream DoH/DoT resolvers using ECH keys advertised in their HTTPS/SVCB records. Requires .NET 10 ECH API availability.

---

## License

Not yet specified.
