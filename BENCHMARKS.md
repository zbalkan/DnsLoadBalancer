# DnsLoadBalancer — Benchmark Guide

This document describes how to measure DnsLoadBalancer's internal hot-path
performance with BenchmarkDotNet **and** how to run an end-to-end throughput
comparison against [dnsdist](https://www.dnsdist.org/).

---

## Part 1 — BenchmarkDotNet (component-level)

The `DnsLoadBalancer.Benchmarks` project contains three benchmark classes that
isolate the CPU-bound code paths that both DnsLoadBalancer and dnsdist must
execute for every query.

### Running

```bash
cd src/DnsLoadBalancer.Benchmarks
dotnet run -c Release                              # all benchmarks
dotnet run -c Release -- --filter *RuleMatching*  # one class
dotnet run -c Release -- --job short              # quick smoke-test (~10 s)
```

BenchmarkDotNet drops results into `BenchmarkDotNet.Artifacts/` (git-ignored).

### Benchmark classes

| Class | What it measures |
|---|---|
| `DnsMessageBenchmarks` | ARSoft parse + encode cost per query |
| `RuleMatchingBenchmarks` | Exact / wildcard / regex / CIDR predicate cost |
| `LoadBalancingBenchmarks` | Upstream-selection cost for all five strategies |

### dnsdist reference figures (x86-64, warm L1 cache)

These figures are from the dnsdist documentation and community benchmarks and
are provided here purely for orientation — not as a formal comparison.

| Operation | dnsdist (C++) | Notes |
|---|---|---|
| Parse minimal A-query | ~50–150 ns | Zero-copy `PacketBuffer`, no object graph |
| Encode response in-place | ~20–80 ns | Mutates existing buffer |
| `QNameSuffixRule` match | ~20–60 ns | Trie or suffix-array lookup |
| Lua rule evaluation | ~200–500 ns | Per-rule Lua call overhead |
| `roundrobin` pool select | ~10–30 ns | Atomic counter only |
| `whashed` pool select | ~30–60 ns | xxHash + modulo |

DnsLoadBalancer trades some of this raw speed for:
- A full ARSoft object graph that is easier to manipulate in rules
- .NET RyuJIT JIT-compiled code (avoids C++ build complexity)
- Polly resilience pipelines around every upstream call

---

## Part 2 — End-to-end throughput (dnsperf / flamethrower)

Component benchmarks tell you *what* is expensive; end-to-end benchmarks tell
you how much QPS each service can sustain under real network conditions.

### Bind address: 127.0.0.53

Binding to `127.0.0.53:53` (the address systemd-resolved occupies by default on
Ubuntu / Debian) produces the most realistic numbers because:

- Both DnsLoadBalancer and dnsdist run on the **standard DNS port** (53), so
  there is no port-mapping overhead and dnsperf uses default flags.
- The loopback address eliminates NIC, switch, and firewall variability.
- It mirrors the actual deployment shape when DnsLoadBalancer is used as a
  drop-in stub resolver.

**Prerequisite — release 127.0.0.53 from systemd-resolved:**

```bash
# Disable the stub listener; resolved keeps running for other purposes.
sudo mkdir -p /etc/systemd/resolved.conf.d
sudo tee /etc/systemd/resolved.conf.d/no-stub.conf <<'EOF'
[Resolve]
DNSStubListener=no
EOF
sudo systemctl restart systemd-resolved

# Verify the port is now free:
sudo ss -ulnp | grep ':53 '
```

Restore with `sudo rm /etc/systemd/resolved.conf.d/no-stub.conf && sudo systemctl restart systemd-resolved`.

### Prerequisites

```bash
# Ubuntu / Debian
sudo apt install dnsperf

# macOS
brew install dnsperf

# Build flamethrower (optional — higher load generation)
# https://github.com/DNS-OARC/flamethrower
```

### Sample query file (`queries.txt`)

```
example.com A
example.com AAAA
mail.example.com MX
www.example.com A
```

### Step 1 — Baseline: DnsLoadBalancer on 127.0.0.53:53

Configure `appsettings.yaml` to listen on `127.0.0.53` and forward to a local
upstream (e.g., `8.8.8.8:53`) so upstream latency is constant across both runs.

```yaml
listeners:
  - name: udp-loopback
    type: UDP
    address: "127.0.0.53"
    port: 53
  - name: tcp-loopback
    type: TCP
    address: "127.0.0.53"
    port: 53

pools:
  - name: default
    strategy: RoundRobin
    upstreams:
      - name: google-dns
        address: "8.8.8.8"
        port: 53
        protocol: UDP
```

```bash
# Binding port 53 requires elevated privileges:
cd src/DnsLoadBalancer
sudo dotnet run -c Release

# In another terminal:
dnsperf -s 127.0.0.53 -d queries.txt -l 30 -c 20 -Q 50000
```

| dnsperf flag | Meaning |
|---|---|
| `-l 30` | Run for 30 seconds |
| `-c 20` | 20 concurrent clients |
| `-Q 50000` | Target 50 000 QPS |

### Step 2 — Comparison: dnsdist on 127.0.0.53:53

Install dnsdist (≥ 1.8) and create a minimal config:

```lua
-- /etc/dnsdist/dnsdist.conf
addLocal("127.0.0.53:53", {reusePort=true})
newServer({address="8.8.8.8:53"})
```

```bash
sudo dnsdist --supervised --disable-syslog -C /etc/dnsdist/dnsdist.conf

dnsperf -s 127.0.0.53 -d queries.txt -l 30 -c 20 -Q 50000
```

### Step 3 — Rule-matching comparison

Add equivalent rules to each service and re-run the same load:

**DnsLoadBalancer** (`appsettings.yaml`):
```yaml
rules:
  - name: block-ads
    matchDomain: "*.doubleclick.net"
    action: Drop
  - name: forward-default
    action: Forward
    targetPool: default
```

**dnsdist** (`dnsdist.conf`):
```lua
addAction(SuffixMatchNodeRule("doubleclick.net"), DropAction())
```

### Interpreting results

`dnsperf` reports:
- **Queries sent / completed** — absolute count
- **QPS** — sustained throughput
- **Latency** — min / avg / max / stddev

Key things to compare between the two services:
1. Max QPS before significant packet loss (>1 %)
2. p99 latency at 10 000 QPS
3. CPU utilisation (`top` or `perf stat`) per 10 000 QPS

---

## Part 3 — CPU profiling

To find hot spots inside DnsLoadBalancer:

```bash
# dotnet-trace (cross-platform)
dotnet tool install -g dotnet-trace
dotnet-trace collect --process-id $(pgrep -f DnsLoadBalancer) \
    --duration 00:00:30 --profile cpu-sampling

# Open the resulting .nettrace in PerfView or speedscope
```

For dnsdist use `perf record -g -p $(pgrep dnsdist)` + `perf report`.

---

## Part 4 — Known performance trade-offs

| Area | DnsLoadBalancer | dnsdist |
|---|---|---|
| Message model | Full ARSoft object graph | Zero-copy `PacketBuffer` |
| Rule engine | Sequential list scan | Compiled rule tree |
| Regex | .NET `NonBacktracking` (`RegexOptions`) | Lua `string.match` |
| Thread model | `async/await` + ThreadPool | libuv event loop + worker threads |
| GC pressure | Managed heap; GC pauses possible at high QPS | No GC |
| Upstream protocol | UDP / TCP / DoH | UDP / TCP / DoT / DoH / DoQ |
| PROXY Protocol v2 | Inbound + outbound | Inbound + outbound (native) |
