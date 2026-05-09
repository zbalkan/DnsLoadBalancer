# Feature & Gap Analysis: DnsLoadBalancer vs dnsdist

**dnsdist version baseline:** 1.9 (current stable as of 2025)
**DnsLoadBalancer version baseline:** current `master` branch

> **Implementation note (2025-05):** All Priority 1 security issues and all
> Priority 2 correctness bugs have been resolved. Three RFC 5625 (*DNS Proxy
> Implementation Guidelines*) compliance gaps have been addressed: EDNS0 option
> transparency (§7 MUST), automatic UDP→TCP retry on TC=1 (§5 SHOULD), and
> automatic UDP response size capping against the client's EDNS0 payload limit
> (§4.3 SHOULD). The response cache has been upgraded from a bounded
> `ConcurrentDictionary` to a SIEVE eviction cache. Additional features now
> implemented: health-check rise/fall thresholds (P2-3), QTYPE rule matching
> (P4-2), ECS stripping on a per-upstream basis (P4-6), NXDOMAIN/SERVFAIL
> synthetic rule actions (P4-8), `--test` config validation CLI (P3-2), and
> systemd WATCHDOG=1 heartbeat service (P3-4). Items marked ✅ **fixed** below
> were addressed in the same branch as this document.

---

## 1. Inbound Protocols (Listeners)

| Protocol | dnsdist | DnsLoadBalancer | Notes |
|---|---|---|---|
| Plain DNS / UDP | ✅ Multi-threaded, `addLocal()` | ✅ `UdpListenerService` | dnsdist supports `reusePort`, CPU pinning, multiple sockets per thread |
| Plain DNS / TCP | ✅ Concurrent, configurable worker threads | ✅ `TcpListenerService`, `SemaphoreSlim` cap | dnsdist supports max concurrent connections per frontend |
| DNS-over-TLS (DoT) | ✅ Full, ALPN `dot`, OCSP stapling, mTLS | ✅ `TlsListenerService`, TLS 1.2/1.3 | dnsdist: OCSP stapling, SNI routing, certificate hot reload; DnsLB: none of those |
| DNS-over-HTTPS (DoH) | ✅ HTTP/1.1 + HTTP/2, path routing, GET+POST | ✅ `DohListenerService` (Kestrel), GET+POST | dnsdist: per-path routing, custom headers, HTTP/3 planned; DnsLB: single path |
| DNS-over-QUIC (DoQ) | ✅ Since 1.9 | ✅ `DoqListenerService` | Both implement RFC 9250 |
| DNSCrypt | ✅ Inbound + optional forwarding | ❌ Not present | Significant gap if DNSCrypt clients are in scope |
| Unix domain socket | ✅ `addLocal("unix:/path")` | ❌ Not present | Useful for containerised / same-host deployments |

**Gap summary:** DnsLoadBalancer covers all five mainstream encrypted protocols. The gaps are DNSCrypt (niche but widely used by privacy-focused clients) and Unix sockets (operational convenience).

---

## 2. Upstream / Backend Protocols

| Protocol | dnsdist | DnsLoadBalancer | Notes |
|---|---|---|---|
| UDP | ✅ Default | ✅ `UdpTcpUpstreamResolver` | |
| TCP | ✅ With connection pooling | ✅ `UdpTcpUpstreamResolver`, fresh socket per query | **Gap:** DnsLoadBalancer opens a new TCP socket for every forwarded query; dnsdist maintains a connection pool per backend |
| DNS-over-TLS (DoT) | ✅ `newServer({tls="dot"})` | ❌ Not yet (Phase 6 roadmap) | Major gap: encrypted upstream requires DoT or DoH |
| DNS-over-HTTPS (DoH) | ✅ `newServer({tls="doh"})` | ✅ `DohUpstreamResolver`, HTTP/2 multiplexed | dnsdist supports h3 (HTTP/3) backend; DnsLB HTTP/2 only |
| DNS-over-QUIC (DoQ) | ✅ Since 1.9 | ❌ Not present, not yet on roadmap | |
| DNSCrypt upstream | ✅ `newServer({dnscrypt=...})` | ❌ Not present | |

**Gap summary:** DnsLoadBalancer lacks DoT upstream (the most common encrypted-upstream protocol), DoQ upstream, and TCP connection pooling for UDP/TCP backends. Every TCP upstream query opens a fresh socket — acceptable at low QPS but degrades at scale.

---

## 3. Rule Engine — Match Types

| Match type | dnsdist | DnsLoadBalancer | Notes |
|---|---|---|---|
| Exact qname | ✅ `QNameRule` | ✅ `matchDomain` (no `*.` prefix) | |
| qname suffix / wildcard | ✅ `SuffixMatchNodeRule` (trie) | ✅ `matchDomain: "*.example.com"` | dnsdist uses a compiled trie; DnsLB does string suffix comparison — O(n) per rule |
| qname set (bulk) | ✅ `QNameSetRule` / `SuffixMatchNodeRule` with list | ❌ No bulk import | dnsdist can load millions of names from a file into a compiled trie |
| Query type (QTYPE) | ✅ `QTypeRule(DNSQType.A)` | ✅ **fixed** `matchQueryType` in `RuleSettings`; `Enum.TryParse<RecordType>` in `IsMatch` | |
| Query class (QCLASS) | ✅ `QClassRule` | ❌ Not present | |
| Regex on qname | ✅ `RegexRule` (C++ RE2 / PCRE) | ✅ `matchRegex` (compiled NonBacktracking .NET) | Both compiled; dnsdist RE2 has no timeout needed; DnsLB adds 100 ms safety timeout |
| Source IP / CIDR | ✅ `NetmaskGroupRule` | ✅ `matchClientSubnet` | dnsdist accepts pre-loaded `NetmaskGroup` with thousands of CIDRs; DnsLB parses CIDR string per call |
| Tag (arbitrary metadata) | ✅ `TagRule` — set/match tags across rule chains | ❌ Not present | Tags allow multi-pass rule evaluation with stateful context |
| EDNS Client Subnet | ✅ `EDNSSubnetRule` | ❌ Not present | Match on the ECS option inside the query |
| Payload size | ✅ `PayloadSizeRule` | ❌ Not present | |
| Response code (on answers) | ✅ `RCodeRule` — match upstream return code | ❌ Not present | Enables retry-on-SERVFAIL routing logic in rules |
| Rate-based | ✅ `MaxQPSIPRule`, `MaxQPSRule` inline in rules | ⚠️ Only via separate `DosMitigationService` | dnsdist integrates QPS matching directly in rule predicates |
| Opcode | ✅ `OpcodeRule` | ❌ Not present | Block NOTIFY, UPDATE, etc. |
| Trailing data | ✅ `TrailingDataRule` | ❌ Not present | |
| Boolean combinators | ✅ `AndRule`, `OrRule`, `NotRule` | ❌ Not present | DnsLB only supports AND within a single rule (all fields must match); cannot do `OR` across conditions |
| Lua custom | ✅ Full Lua function as predicate | ❌ Not present | Arbitrary programmable match logic |
| Probability | ✅ `ProbabilityRule(0.1)` — match 10% | ❌ Not present | Useful for sampling |

**Gap summary:** DnsLoadBalancer's match vocabulary covers the most common cases (name, wildcard, regex, source CIDR) but lacks QTYPE filtering, bulk name sets, tag-based multi-pass logic, boolean combinators, and any form of programmable/Lua matching. The absence of `OrRule`/`NotRule` means complex policies require duplicating rules rather than composing them.

---

## 4. Rule Engine — Actions

| Action | dnsdist | DnsLoadBalancer | Notes |
|---|---|---|---|
| Drop (no response) | ✅ `DropAction` | ✅ `Drop` | |
| Refuse | ✅ `RCodeAction(DNSRCode.REFUSED)` | ✅ `Refuse` | |
| NXDOMAIN | ✅ `NXDomainAction` | ✅ **fixed** `action: nxdomain` in rule config | |
| SERVFAIL | ✅ `ServFailAction` | ✅ **fixed** `action: servfail` in rule config | |
| Truncate (TC bit) | ✅ `TCAction` | ✅ `Truncate` | |
| Spoof A / AAAA | ✅ `SpoofAction` | ✅ `Spoof` (A + AAAA only) | dnsdist: also CNAME, raw bytes, multiple IPs, TTL override |
| Spoof CNAME | ✅ `SpoofCNAMEAction` | ❌ Not present | |
| Spoof raw | ✅ `SpoofRawAction` (arbitrary wire bytes) | ❌ Not present | |
| Forward to pool | ✅ `PoolAction("name")` | ✅ `Forward` with `targetPool` | |
| Delay | ✅ `DelayAction(ms)` | ✅ `Delay` with `delayMilliseconds` | |
| Log | ✅ `LogAction`, `RemoteLogAction` (dnstap) | ❌ No explicit Log action (logging is always-on background) | dnsdist: selective per-rule logging to file or remote dnstap endpoint |
| Set tag | ✅ `SetTagAction` | ❌ Not present | |
| Set ECS | ✅ `SetECSAction` | ❌ Not present | |
| Strip ECS | ✅ `SetECSDisableAction` | ❌ Not present | |
| Add EDNS option | ✅ `SetEDNSOptionAction` | ❌ Not present | |
| Set min TTL | ✅ `SetMinTTLAction` | ❌ Not present | |
| Set max TTL | ✅ `SetMaxTTLAction` | ❌ Not present | |
| Set DNSSEC | ✅ `SetEDNSOKAction` | ❌ Not present | |
| Continue (fall-through) | ✅ `ContinueAction(wrappedAction)` | ❌ Not present — rules stop at first match | dnsdist can apply an action and continue evaluating further rules |
| Lua custom | ✅ Full Lua function as action | ❌ Not present | |
| No-op / Skip | ✅ `NoneAction` | ❌ Not present | |
| Set QPS limit | ✅ `QPSAction` / `QPSPoolAction` | ❌ Not present | |
| Cache flush | ✅ `expungeAllForQName()` / `PacketCache:expunge()` (CLI/API) | ❌ Not applicable (no cache) | |
| SNI routing | ✅ Implicit via DoT/DoH frontend config | ❌ Not present | |

**Gap summary:** DnsLoadBalancer covers forwarding, blocking, spoofing A/AAAA, truncation, and delay. dnsdist adds NXDOMAIN/SERVFAIL synthetic responses, CNAME spoofing, TTL manipulation, ECS injection/stripping, selective rule logging, tag propagation, and fall-through (`ContinueAction`). The most impactful missing actions for production DNS policy enforcement are NXDOMAIN, SERVFAIL, TTL rewriting, and ECS stripping.

---

## 5. Load Balancing

| Strategy | dnsdist | DnsLoadBalancer | Notes |
|---|---|---|---|
| Round robin | ✅ `roundrobin` | ✅ `RoundRobin` | |
| Weighted round robin | ✅ `wrandom` (weighted random) | ✅ `WeightedRoundRobin` | dnsdist calls it wrandom; semantics are probabilistic weighted, same approach |
| Random | ✅ `random` | ✅ `Random` | |
| Least outstanding | ✅ `leastOutstanding` — tracks in-flight query count per backend | ✅ **fixed** `LeastConnections` — atomic per-upstream in-flight counter via `ConcurrentDictionary` | |
| Fastest (RTT) | ✅ `fastestServer` — EMA latency, epsilon-greedy | ❌ Planned (Phase 3) | dnsdist measures actual response latency per backend |
| Consistent hashing (qname) | ✅ `chashed` — hash on query name for cache affinity | ✅ **fixed** `Hashed` — hashes query name; falls back to pool name for non-query calls (health checks) | |
| Consistent hashing (source IP) | ✅ `whashed` — hash on source IP | ❌ Not present | Sticky sessions per client |
| First available | ✅ `firstAvailable` — use first healthy backend | ❌ Not present | Simple primary/fallback pattern |
| Lua custom | ✅ Full Lua function | ❌ Not present | |
| Order (priority groups) | ✅ `order` field on `newServer()` | ❌ Not present | Primary/secondary tiers within one pool |

**Gap summary:** All five implemented strategies are now correct. The remaining gaps are `fastestServer` (RTT-based selection), consistent hash on source IP (sticky sessions per client), `firstAvailable` (primary/fallback), priority groups, and Lua custom selection.

---

## 6. Health Checking

| Feature | dnsdist | DnsLoadBalancer | Notes |
|---|---|---|---|
| Active DNS probes | ✅ Configurable query, type, expected rcode | ✅ A-record query expecting `NoError` | dnsdist: configurable query name/type/rcode per backend; DnsLB: fixed A-record hardcoded in `HealthCheckSettings` |
| TCP connect probe | ✅ `checkTCP=true` on backend | ❌ DNS-type only | Useful for backends where DNS isn't available but TCP is |
| HTTP/HTTPS endpoint probe | ✅ `checkFunction` Lua + HTTP client | ❌ Not present | |
| Rise threshold | ✅ `rise=N` — N consecutive successes before marking up | ❌ Not present — first success re-enables | **Gap:** DnsLB re-enables a backend on first success; could cause flapping |
| Fall threshold | ✅ `maxCheckFailures=N` | ❌ Not present — one failure marks down | **Gap:** DnsLB flips unhealthy on first failure |
| Check interval per backend | ✅ `checkInterval` per `newServer()` | ⚠️ Global only via `healthCheckIntervalSeconds` | DnsLB applies the same interval to all upstreams |
| Check timeout per backend | ✅ `checkTimeout` per `newServer()` | ⚠️ Global only via `defaultTimeoutMilliseconds` | |
| Passive health (latency) | ✅ Integrated with `fastestServer` | ❌ Not present | |
| Force up / down via API | ✅ `getServer(0):setUp()` / `getServer(0):setDown()` | ❌ No runtime API | |
| Lazy health check | ✅ Check only when backend is needed | ❌ Not present | |

**Gap summary:** DnsLoadBalancer's health checker is functional but fragile in production: one failure marks a backend down, one success marks it back up. Rise/fall thresholds are essential to prevent flapping. Per-backend check configuration is also missing.

---

## 7. Caching

| Feature | dnsdist | DnsLoadBalancer | Notes |
|---|---|---|---|
| DNS response cache | ✅ `newPacketCache()`, sharded, lock-free | ✅ **fixed** `DnsResponseCache` — SIEVE eviction, wire-byte storage, lazy TTL expiry | dnsdist: sharded for multi-core scale; DnsLB: single lock (sufficient up to ~10 K QPS) |
| TTL management (min/max) | ✅ `minTTL`, `maxTTL`, `temporaryFailureTTL` | ⚠️ Minimum TTL respected (entry keyed on smallest record TTL); no configurable max cap | |
| Negative caching (RFC 2308) | ✅ NXDOMAIN + NODATA caching | ❌ Positive responses only | Negative caching reduces upstream load for NXDOMAINs |
| Serve-stale (RFC 8767) | ✅ `staleTTL` — serve expired entries on upstream failure | ❌ Not present | |
| ECS-aware cache sharding | ✅ Separate entries per ECS prefix | ❌ Not present | |
| DNSSEC-aware cache keying | ✅ DO + CD bits in cache key | ❌ Not present | DNSSEC-aware and unaware clients share cache entries |
| Cache warming on startup | ✅ Persist/restore from file | ❌ Not present | |
| Per-pool cache | ✅ Each pool can have its own cache | ❌ Not present | |
| Request coalescing | ✅ Implicit via cache: misses deduplicated | ❌ Planned (Phase 2) | |
| Cache hit/miss rules | ✅ `getCacheHit()`, `setCacheMiss()` as rule predicates | ❌ Not present | |
| Cache statistics | ✅ Per-cache hit rate, size, TTL distribution | ❌ Not present | |

**Gap summary:** A SIEVE-eviction cache now exists for positive responses, eliminating the most critical gap. Remaining gaps are negative caching (NXDOMAIN/NODATA still hit upstream), serve-stale, ECS-aware and DNSSEC-aware cache keying, and cache statistics. The single-lock SIEVE is sufficient for moderate QPS; sharding would be needed beyond ~10 K concurrent cache operations.

---

## 8. Rate Limiting and DoS Protection

| Feature | dnsdist | DnsLoadBalancer | Notes |
|---|---|---|---|
| Per-IP QPS limit | ✅ `MaxQPSIPRule(qps)` inline in rules | ✅ `DosMitigationService`, `FixedWindowRateLimiter` | dnsdist: fine-grained per rule position; DnsLB: global pre-rule pass |
| Per-rule QPS limit | ✅ `MaxQPSRule(qps)` | ✅ `TokenBucketRateLimiter` per rule name | Both implemented |
| Dynamic block list | ✅ `addDynBlocks()` — runtime API + rules | ✅ Timed IP penalty box, swept every 1 min | dnsdist: richer (rate, latency, ratio triggers); DnsLB: count-only trigger |
| Block duration | ✅ Configurable per dynamic rule | ✅ `blockDurationMinutes` (global) | dnsdist: per-rule duration; DnsLB: single global duration |
| Multi-window graduated blocking | ✅ Multiple `DynBlockRulesGroup` with escalation | ❌ Single window only | |
| ANY query drop | ✅ `addAction(QTypeRule(DNSQType.ANY), DropAction())` | ❌ Planned (Phase 1) | |
| Amplification protection | ✅ Response size ratio rule | ❌ Not present | |
| eBPF / XDP firewall | ✅ `BPFFilter`, `DynBPFFilter` — kernel-bypass drop | ❌ Not present (requires kernel support, C) | Packets dropped before userspace; cannot be replicated in managed .NET |
| Compiled block lists (LMDB) | ✅ Load millions of IPs/names into BPF maps | ❌ Not present | |
| Connection limits | ✅ Per-frontend `maxConcurrentConnections` | ✅ `SemaphoreSlim` per listener (`MaxConnections`) | |
| UDP truncation to force TCP | ✅ Response size threshold rule | ✅ `Truncate` action | dnsdist: automatic threshold; DnsLB: explicit rule required |

**Gap summary:** DnsLoadBalancer's rate-limiting covers the basic cases. The most significant gap is eBPF/XDP (inherently out of scope for a managed .NET process — kernel bypass requires BPF bytecode), followed by multi-window escalation and response-amplification ratio checks.

---

## 9. PROXY Protocol

| Feature | dnsdist | DnsLoadBalancer | Notes |
|---|---|---|---|
| Inbound v2 parsing (TCP) | ✅ Per-frontend `setProxyProtocolACL()` | ✅ `ProxyProtocolParser`, modes: None/Optional/Required | |
| Inbound v2 parsing (UDP) | ✅ | ✅ Parse offset extraction from datagram | |
| Outbound v2 (TCP upstream) | ✅ `addProxyProtocolValue()` | ✅ `ProxyProtocolWriter.WriteToStreamAsync()` | |
| Outbound v2 (UDP upstream) | ✅ | ✅ `ProxyProtocolWriter.PrependToDatagram()` | |
| DoH: X-Forwarded-For | ✅ `setHTTPResponseHeaders` / proxy mode | ✅ `X-Forwarded-For` header on DoH upstream | |
| Trusted proxy ACL | ✅ `setProxyProtocolACL({"127.0.0.0/8"})` — only accept from trusted sources | ✅ **fixed** `ListenerSettings.TrustedProxies` — PROXY header silently ignored from unlisted senders in UDP, TCP, and DoT listeners | |
| Custom TLV values | ✅ `addProxyProtocolValue(type, value)` | ❌ Not present | Vendor-specific extensions in the PROXY header |
| v1 (text format) | ✅ | ❌ v2 binary only | |

**Gap summary:** PROXY Protocol support is now complete for all production use cases. Minor remaining gaps are v1 text format (legacy, rarely used in new deployments) and custom TLV values (vendor-specific extensions).

---

## 10. EDNS Handling

| Feature | dnsdist | DnsLoadBalancer | Notes |
|---|---|---|---|
| OPT record propagation | ✅ Full forwarding | ✅ **fixed** OPT copied wholesale (all EDNS0 options including ECS, Cookies, NSID, CHAIN); echoed on synthetic responses | Previously only `UdpPayloadSize`, `IsDnsSecOk`, `Version` were copied — unknown options were silently dropped (RFC 5625 §7 MUST) |
| Buffer size (UdpPayloadSize) | ✅ Settable per frontend / globally | ✅ **fixed** Client's advertised size enforced on UDP responses; TC=1 set if exceeded | Previously not enforced (RFC 5625 §4.3 SHOULD) |
| DO bit preservation | ✅ | ✅ Passed through | |
| ECS add (inject source IP) | ✅ `useClientSubnet=true` on backend | ❌ Not present | Useful for geo-aware upstream resolution |
| ECS strip (privacy) | ✅ `disableECS=true` on backend | ✅ **fixed** `stripEdnsClientSubnet: true` per upstream; `ForwardQueryBuilder` skips EDNS option type 8 | |
| ECS scope caching | ✅ Cache keyed on ECS prefix | ❌ Not applicable (no cache) | |
| EDNS padding (RFC 7830) | ✅ `addEDNSOption` or built-in padding | ❌ Planned (Phase 6) | Privacy gap on encrypted transports |
| EDNS option manipulation | ✅ Add/remove arbitrary options | ❌ Not present | |
| EDNS version negotiation | ✅ Handled by ARSoft / upstream | ✅ Via ARSoft | |

---

## 11. DNSSEC

| Feature | dnsdist | DnsLoadBalancer | Notes |
|---|---|---|---|
| DO bit forwarding | ✅ | ✅ | |
| CD bit forwarding | ✅ | ❌ Not explicitly handled | |
| DNSSEC validation | ✅ Optional (delegates to a validating resolver via rules) | ❌ Not present | Neither validates locally; dnsdist can route DNSSEC-aware clients to a validating upstream |
| Cache key includes DO/CD | ✅ | ❌ Planned (Phase 6) | Without it: DNSSEC-aware and unaware clients share cache entries |
| NXDOMAIN synthesis on bogus | ✅ Via rules on upstream SERVFAIL | ❌ No SERVFAIL action | |
| NSEC/NSEC3 walk prevention | ❌ Not a dnsdist feature | ❌ Not present | Both rely on upstreams |

---

## 12. Security Features

| Feature | dnsdist | DnsLoadBalancer | Notes |
|---|---|---|---|
| Global inbound ACL | ✅ `setACL({"0.0.0.0/0"})` — default deny all but localhost | ✅ **fixed** `GlobalSettings.AllowedClients` (CIDR list); empty = allow all, checked first in `ForwardQueryAsync` | |
| TLS 1.2 / 1.3 | ✅ Configurable min version | ✅ `Tls12 \| Tls13` enforced | |
| Cipher suite selection | ✅ `ciphers`, `ciphersTLS13` per frontend | ❌ Delegated to OS/framework | |
| OCSP stapling | ✅ `ocspResponses={"cert.ocsp"}` | ❌ Not present | |
| Mutual TLS (mTLS) | ✅ `requireClientCertificate=true` | ❌ Not present | |
| SNI-based routing | ✅ Route by TLS SNI to different pools | ❌ Not present | |
| Certificate hot reload | ✅ `reloadCertificates()` via API or signal | ❌ Requires full restart | |
| DoH path restriction | ✅ `urls={"/dns-query"}` per frontend | ❌ Fixed path | |
| DoH custom headers | ✅ `setHTTPResponseHeaders` | ❌ Not present | |
| eBPF packet filtering | ✅ `BPFFilter`, `DynBPFFilter` | ❌ Out of scope (managed runtime) | |
| DNS rebinding protection | ✅ Via response inspection rules | ✅ **fixed** `GlobalSettings.BlockRebinding`; upstream A/AAAA answers with RFC 1918/loopback/link-local addresses return NXDOMAIN | |
| Transaction ID randomisation | ✅ | ✅ `Random.Shared.Next(1, 65536)` | |
| Message size bounds | ✅ Configurable | ✅ `maxDnsMessageSizeBytes`, enforced before allocation | |
| ArrayPool / zero-copy | N/A (C++ stack/heap) | ✅ `ArrayPool<byte>` on hot path | |
| Trusted proxy ACL for PROXY Protocol | ✅ `setProxyProtocolACL` | ✅ **fixed** `ListenerSettings.TrustedProxies` per listener | |

**Gap summary:** All critical security gaps have been resolved. Remaining gaps are operational hardening items: cipher suite selection (delegated to the OS/framework), OCSP stapling, mTLS, certificate hot reload, and SNI-based routing.

---

## 13. Observability

| Feature | dnsdist | DnsLoadBalancer | Notes |
|---|---|---|---|
| Structured logging | ✅ syslog / file | ✅ Serilog, console + rolling file | |
| Per-query logging | ✅ Optional (performance impact) | ✅ Always-on at Information level | DnsLB logs every query; dnsdist disables query logging by default |
| Remote query logging (dnstap) | ✅ `FrameStreamLogger`, protobuf, TCP/Unix | ❌ Not present | Standard for SOC/SIEM integration |
| Prometheus metrics | ✅ Built-in endpoint (`/metrics`) | ❌ Planned (Phase 5) | |
| Carbon / Graphite | ✅ `carbonServer()` | ❌ Not present | |
| Web API (REST) | ✅ `webserver("127.0.0.1:8083")` | ❌ Not present | |
| Interactive console | ✅ TCP control socket, `dnsdist -c` | ❌ Not present | |
| Per-backend statistics | ✅ Queries, drops, latency histogram | ❌ Not present | |
| Per-cache statistics | ✅ Hit/miss/size per cache object | ❌ Not applicable (no cache) | |
| Per-rule match counters | ✅ `rule.matches` field | ❌ Not present | |
| Query rate histogram | ✅ Rings (query ring, response ring) | ❌ Not present | |
| Latency percentiles | ✅ Built-in histogram buckets | ❌ Not present | |
| OpenTelemetry / OTLP | ❌ Not natively; via Prometheus scraper | ❌ Planned (Phase 5) | Both lack native OTLP export |
| `--test` config validation | ✅ `--check-config` flag | ❌ Planned (Phase 5) | |

**Gap summary:** DnsLoadBalancer's observability is limited to structured file/console logs. dnsdist provides a complete operational picture via Prometheus, a REST API, a live console, per-backend metrics, query rings, and dnstap streaming. Without metrics, operators cannot detect degradation, tune timeouts, or integrate with alerting systems.

---

## 14. Dynamic Configuration

| Feature | dnsdist | DnsLoadBalancer | Notes |
|---|---|---|---|
| Configuration language | Lua (full scripting) | YAML (declarative) | Trade-off: YAML is simpler; Lua enables arbitrary logic |
| Hot reload of rules | ✅ Via console or `SIGHUP` | ❌ Requires process restart | |
| Hot reload of backends | ✅ `newServer()` / `getServer():setDown()` at runtime | ❌ Restart required | |
| Hot reload of TLS certificates | ✅ `reloadCertificates()` | ❌ Restart required | |
| REST API | ✅ Full CRUD for rules, backends, caches | ❌ Not present | |
| Dynamic block list management | ✅ `addDynBlocks()`, `clearDynBlocks()` | ✅ Timed penalty box (automated only) | DnsLB has no manual runtime control |
| Config validation flag | ✅ `--check-config` | ❌ Planned (Phase 5) | |
| Lua scripting | ✅ Arbitrary Lua in config and callbacks | ❌ Not present | |

---

## 15. Protocol & RFC Compliance

| Feature | dnsdist | DnsLoadBalancer | Notes |
|---|---|---|---|
| DNS rebinding protection | ✅ Via response inspection rule | ✅ **fixed** — upstream A/AAAA records with private/loopback addresses return NXDOMAIN | |
| ANY query handling | ✅ Block/rate-limit via `QTypeRule` | ✅ **fixed** `RefuseAnyQueries` (default true) — QTYPE=ANY returns REFUSED before rule evaluation | |
| QNAME minimisation | ❌ Not a forwarder feature | ❌ Not present | Both are forwarders; minimisation is a resolver function |
| EDNS padding (RFC 7830) | ✅ | ❌ Planned (Phase 6) | |
| ECS stripping (RFC 7871 privacy) | ✅ | ❌ Planned (Phase 6) | |
| TCP pipelining | ✅ | ✅ TCP length-prefix framing | |
| TCP Fast Open | ✅ Optional | ❌ Not present | |
| UDP response size enforcement (RFC 5625 §4.3) | ✅ Automatic truncation | ✅ **fixed** — responses auto-capped to client's EDNS0 `UdpPayloadSize` (512 bytes fallback); TC=1 set, non-OPT additional records cleared | |
| UDP→TCP retry on TC=1 (RFC 5625 §5) | ✅ Automatic | ✅ **fixed** — `UdpTcpUpstreamResolver` retries over TCP when upstream UDP response has `IsTruncated=true` | |
| EDNS0 option transparency (RFC 5625 §7) | ✅ Full | ✅ **fixed** — `ForwardQueryBuilder` now copies `opt.Options` wholesale; no unknown options dropped | |
| DNSSEC forwarding | ✅ DO bit + AD bit passed through | ✅ DO bit only | AD bit not explicitly handled |
| Negative TTL capping | ✅ Via cache config | ❌ Not present | |
| EDNS0 version negotiation | ✅ | ✅ Via ARSoft | |
| Extended DNS Errors (RFC 8914) | ✅ `SetExtendedDNSErrorAction` | ❌ Not present | |
| DNS Cookies (RFC 7873) | ✅ Pass-through | ✅ Pass-through (OPT options now fully forwarded) | Neither generates/validates cookies |

---

## 16. Operational Characteristics

| Feature | dnsdist | DnsLoadBalancer | Notes |
|---|---|---|---|
| Multi-process / multi-socket | ✅ `reusePort`, CPU socket pinning | ❌ Single process | dnsdist can pin listener threads to CPU cores |
| `systemd` integration | ✅ Native notify, watchdog | ✅ **fixed** `UseSystemd()` (READY=1 on start) + `SystemdWatchdogService` (WATCHDOG=1 at WATCHDOG_USEC/2) | |
| Graceful restart | ✅ `SIGUSR2` or `restart` via API | ❌ SIGTERM only | |
| Signal handling | ✅ `SIGHUP` reload, `SIGUSR1` dump stats | ❌ Only SIGTERM for shutdown | |
| Config reload without downtime | ✅ | ❌ | |
| Memory model | C++ with explicit allocation | .NET managed GC | GC pauses visible at > ~50K QPS; dnsdist has no GC |
| Thread model | libuv event loop + explicit worker threads | `async/await` + .NET `ThreadPool` | dnsdist: predictable latency under load; DnsLB: subject to ThreadPool starvation |
| Deployment packaging | deb / rpm / Docker / FreeBSD port | `dotnet run` / self-contained binary | |

---

## 17. Prioritised Gap Analysis

### Priority 1 — Security ✅ All resolved

| # | Gap | Resolution |
|---|---|---|
| P1-1 | **No global inbound ACL** — open resolver by default | `GlobalSettings.AllowedClients` (CIDR list); empty = allow all. Checked first in `ForwardQueryAsync`. |
| P1-2 | **No trusted-proxy ACL for PROXY Protocol** | `ListenerSettings.TrustedProxies`; PROXY header silently ignored from untrusted senders in UDP, TCP, and TLS listeners. |
| P1-3 | **No DNS rebinding protection** | `GlobalSettings.BlockRebinding` (default true); upstream responses containing RFC 1918 / loopback / link-local addresses return NXDOMAIN. |
| P1-4 | **No ANY query drop** | `GlobalSettings.RefuseAnyQueries` (default true); QTYPE=ANY queries return REFUSED before rule evaluation. |

### Priority 2 — Correctness

| # | Gap | Status |
|---|---|---|
| P2-1 | **`LeastConnections` falls back to random** | ✅ **Fixed** — `ConcurrentDictionary<string,int>` in-flight counter; `MinBy` selects the least-loaded upstream. |
| P2-2 | **`Hashed` hashes pool name, not query name** | ✅ **Fixed** — hashes `query.Questions[0].Name`; pool name used only when no query name is available. |
| P2-3 | **No rise/fall thresholds in health checker** | ✅ **Fixed** — `HealthCheckSettings.RiseThreshold` (default 2) and `FallThreshold` (default 3); `HealthCheckService.UpdateThresholds()` enforces both; counters reset on direction change. |
| P2-4 | **README claims Polly bulkhead; code does not have it** | ✅ **Fixed** — Per-upstream `SemaphoreSlim` bulkhead controlled by `UpstreamSettings.MaxConcurrentQueries`; queries rejected immediately when the semaphore is exhausted; README updated to describe the actual mechanism. |
| P2-5 | **RFC 5625 §7: EDNS0 options silently dropped** | ✅ **Fixed** — `ForwardQueryBuilder` copies `opt.Options` wholesale. |
| P2-6 | **RFC 5625 §5: no UDP→TCP retry on TC=1** | ✅ **Fixed** — `UdpTcpUpstreamResolver` retries over TCP when upstream UDP response is truncated. |
| P2-7 | **RFC 5625 §4.3: UDP response size not enforced** | ✅ **Fixed** — `DnsProcessor.TruncateIfNeeded` caps responses to client's EDNS0 `UdpPayloadSize`. |

### Priority 3 — Operational gaps (needed for production operations)

| # | Gap | Impact | Effort |
|---|---|---|---|
| P3-1 | **No Prometheus / metrics endpoint** | High: no visibility into QPS, latency, upstream health, block events | Medium: add `System.Diagnostics.Metrics` counters + `OpenTelemetry.Exporter.Prometheus.AspNetCore` |
| P3-2 | **No config validation CLI (`--test`)** | ✅ **Fixed** — `--test` argument in `Program.cs`; parses YAML, validates listeners/pools/rules, prints errors, exits 0/1. | |
| P3-3 | **No hot reload** | Medium: any config change requires downtime | High: YAML file watcher + in-place rule/pool replacement while holding read lock |
| P3-4 | **systemd watchdog not implemented** | ✅ **Fixed** — `SystemdWatchdogService` sends `WATCHDOG=1` via `ISystemdNotifier` at `WATCHDOG_USEC/2` interval; no-op when not running under systemd. | |

### Priority 4 — Feature parity with common dnsdist deployments

| # | Gap | Impact | Effort |
|---|---|---|---|
| P4-1 | **No DNS response cache** | ✅ **Fixed** — `DnsResponseCache` backed by SIEVE eviction cache; positive responses, TTL-based lazy expiry. Remaining: negative caching, serve-stale, ECS/DNSSEC-aware keying, cache statistics. | |
| P4-2 | **No QTYPE matching in rules** | ✅ **Fixed** — `RuleSettings.MatchQueryType` (case-insensitive `RecordType` name); checked in `LoadBalancer.IsMatch` via `Enum.TryParse<RecordType>`. | |
| P4-3 | **No boolean rule combinators (OR / NOT)** | Medium: complex policies require duplicated rules | Medium: introduce a `conditions` list with `operator: and/or` in `RuleSettings` |
| P4-4 | **DoT upstream not implemented** | High: most encrypted upstream deployments use DoT (Cloudflare 1.1.1.1:853, Google 8.8.8.8:853) | High: implement `DotUpstreamResolver` with `SslStream` + connection pool |
| P4-5 | **No TCP connection pooling for UDP/TCP upstreams** | Medium: fresh socket per TCP query; degrades above ~1 000 QPS | Medium: replace `TcpClient` per-query with a `SocketPool<TcpClient>` per upstream |
| P4-6 | **No ECS stripping** | ✅ **Fixed** — `UpstreamSettings.StripEdnsClientSubnet` (default `false`); `ForwardQueryBuilder` skips EDNS option type 8 (ECS) when set. Per-upstream, so geo-aware upstreams and privacy upstreams can coexist in one pool. | |
| P4-7 | **No dnstap / remote logging** | Medium: cannot integrate with SIEM/SOC tooling | High: implement protobuf frame-stream encoder |
| P4-8 | **No NXDOMAIN / SERVFAIL synthetic actions** | ✅ **Fixed** — `"nxdomain"` and `"servfail"` cases in `LoadBalancer.ForwardQueryAsync` action switch; both use `CreateResponse` with the appropriate `ReturnCode`. | |
| P4-9 | **No EDNS padding on encrypted upstreams** | Low: traffic analysis possible on DoH/DoT | Low: append zero-padding EDNS option to forwarded queries |
| P4-10 | **No Extended DNS Errors (RFC 8914)** | Low: modern clients display EDE reason codes | Medium: add EDE option to synthetic responses |

### Priority 5 — Longer-term / architectural

| # | Gap | Notes |
|---|---|---|
| P5-1 | **No per-query TTL rewriting** | Needed for aggressive caching environments |
| P5-2 | **No Lua / scripting layer** | Not a realistic goal; YAML is the design choice; consider C# extension points instead |
| P5-3 | **No eBPF / XDP** | Structurally impossible in managed .NET; accept the trade-off |
| P5-4 | **No mTLS on listeners** | Useful for zero-trust deployments |
| P5-5 | **No DNSSEC validation** | Requires full recursive resolver stack; scope question |
| P5-6 | **No request coalescing (SingleFlight)** | Complements caching; implement after cache is done |
| P5-7 | **No SNI-based routing** | Requires TLS inspection; significant complexity |

---

## 18. Feature Coverage Summary

| Category | dnsdist | DnsLoadBalancer | Coverage % |
|---|---|---|---|
| Inbound protocols | 7 (incl. DNSCrypt, Unix) | 5 | 71 % |
| Upstream protocols | 6 | 3 | 50 % |
| Rule match types | ~17 | 4 | 24 % |
| Rule actions | ~20 | 6 | 30 % |
| Load balancing strategies | 8 | 5 (all correct) | 63 % |
| Health check types | 3 | 1 | 33 % |
| Caching | Full | Partial (SIEVE positive cache; no negative, serve-stale, or ECS-aware keying) | 35 % |
| Rate limiting | 6+ | 3 | 50 % |
| PROXY Protocol | Full | Near-full (missing v1 text format and custom TLV) | 95 % |
| EDNS handling | Full | Partial (all options forwarded; no ECS injection/stripping or padding) | 65 % |
| Security | Full | Partial (cipher suite selection, OCSP, mTLS, hot reload still missing) | 80 % |
| Observability | Full | Logging only | 20 % |
| Dynamic config | Full | None | 0 % |
| Protocol compliance (RFC 5625) | Full | Near-full (AD bit, negative TTL cap, EDE still missing) | 80 % |

---

## 19. Differentiators Where DnsLoadBalancer Leads or Matches

1. **All five encrypted inbound protocols in one binary** — dnsdist requires separate compilation options for DoH/DoQ on some platforms; DnsLoadBalancer ships all five out of the box via .NET.
2. **YAML configuration** — significantly more accessible than Lua for operators without scripting experience.
3. **Polly circuit breaker** — dnsdist's passive health is RTT-based; Polly adds failure-ratio circuit breaking that will automatically stop sending queries to a degraded upstream even before the active health probe detects it.
4. **Safe managed memory model** — no buffer overflows, no use-after-free. The attack surface for memory corruption exploits is structurally absent.
5. **PROXY Protocol v2 correctness** — the implementation handles Optional/Required modes with correct TLS ordering (header parsed before handshake), which is a subtle requirement many implementations get wrong.
