using System.Net;
using System.Text.RegularExpressions;
using ARSoft.Tools.Net.Dns;
using BenchmarkDotNet.Attributes;

namespace DnsLoadBalancer.Benchmarks;

/// <summary>
/// Benchmarks the rule-matching hot path executed for every inbound DNS query.
///
/// dnsdist context
/// ---------------
/// dnsdist evaluates rules as a linked list of C++ action objects.  A simple
/// QNameSuffixRule (wildcard) costs ~20–60 ns per rule on warm cache.  Lua-based
/// rules add ~200–500 ns for the Lua call overhead.  Regex rules are rare in
/// production dnsdist configs because Lua's string.match is used instead (~300 ns).
///
/// DnsLoadBalancer iterates _settings.Rules sequentially.  Each rule can carry
/// up to three independent predicates (domain, regex, client-subnet CIDR); all
/// must match for the rule to fire.  These benchmarks isolate each predicate so
/// the cost of each one is clear before combining them.
///
/// All predicates are inlined from LoadBalancer.IsMatch to avoid reflection
/// overhead polluting the numbers.
/// </summary>
[MemoryDiagnoser]
[SimpleJob]
public class RuleMatchingBenchmarks
{
    private static readonly IPAddress ClientIp4 = IPAddress.Parse("192.168.1.100");
    private static readonly IPAddress ClientIp6 = IPAddress.Parse("2001:db8::1");

    // Compiled once at process startup, matching LoadBalancer's _regexCache behaviour.
    private static readonly Regex CompiledRegex = new(
        @"^.*\.example\.com$",
        RegexOptions.IgnoreCase | RegexOptions.Compiled | RegexOptions.NonBacktracking,
        TimeSpan.FromMilliseconds(100));

    private const string DomainHit  = "mail.example.com";
    private const string DomainMiss = "mail.example.org";

    // ── Exact domain ─────────────────────────────────────────────────────────

    [Benchmark(Description = "Exact domain — hit")]
    public bool ExactDomain_Hit() => DomainHit == "mail.example.com";

    [Benchmark(Description = "Exact domain — miss")]
    public bool ExactDomain_Miss() => DomainMiss == "mail.example.com";

    // ── Wildcard domain ───────────────────────────────────────────────────────

    [Benchmark(Description = "Wildcard *.example.com — hit (subdomain)")]
    public bool Wildcard_SubdomainHit()
    {
        const string suffix = "example.com"; // pat[2..] where pat = "*.example.com"
        return DomainHit == suffix || DomainHit.EndsWith("." + suffix, StringComparison.Ordinal);
    }

    [Benchmark(Description = "Wildcard *.example.com — hit (apex)")]
    public bool Wildcard_ApexHit()
    {
        const string suffix = "example.com";
        const string domain = "example.com";
        return domain == suffix || domain.EndsWith("." + suffix, StringComparison.Ordinal);
    }

    [Benchmark(Description = "Wildcard *.example.com — miss")]
    public bool Wildcard_Miss()
    {
        const string suffix = "example.com";
        return DomainMiss == suffix || DomainMiss.EndsWith("." + suffix, StringComparison.Ordinal);
    }

    // ── Regex ─────────────────────────────────────────────────────────────────

    [Benchmark(Description = "Regex compiled NonBacktracking — hit")]
    public bool Regex_Hit() => CompiledRegex.IsMatch(DomainHit);

    [Benchmark(Description = "Regex compiled NonBacktracking — miss")]
    public bool Regex_Miss() => CompiledRegex.IsMatch(DomainMiss);

    // ── Client-subnet CIDR ────────────────────────────────────────────────────

    [Benchmark(Description = "CIDR /24 IPv4 — hit")]
    public bool Cidr_IPv4_Hit() => IsIpInSubnet(ClientIp4, "192.168.1.0/24");

    [Benchmark(Description = "CIDR /24 IPv4 — miss")]
    public bool Cidr_IPv4_Miss() => IsIpInSubnet(ClientIp4, "10.0.0.0/24");

    [Benchmark(Description = "CIDR /16 IPv4 — hit")]
    public bool Cidr_IPv4_Slash16_Hit() => IsIpInSubnet(ClientIp4, "192.168.0.0/16");

    [Benchmark(Description = "CIDR /32 IPv4 — hit (host route)")]
    public bool Cidr_IPv4_Slash32_Hit() => IsIpInSubnet(ClientIp4, "192.168.1.100/32");

    [Benchmark(Description = "CIDR /48 IPv6 — hit")]
    public bool Cidr_IPv6_Hit() => IsIpInSubnet(ClientIp6, "2001:db8::/48");

    // ── QTYPE matching ────────────────────────────────────────────────────
    // Mirrors LoadBalancer.IsMatch: Enum.TryParse then compare to the query type.
    // This is the last predicate checked; the parse cost is paid on every call
    // because the rule setting is a raw string.

    [Benchmark(Description = "QTYPE Enum.TryParse + compare — hit (A matches A)")]
    public bool QType_Hit() =>
        Enum.TryParse<RecordType>("A", ignoreCase: true, out var t) && RecordType.A == t;

    [Benchmark(Description = "QTYPE Enum.TryParse + compare — miss (A vs AAAA)")]
    public bool QType_Miss() =>
        Enum.TryParse<RecordType>("A", ignoreCase: true, out var t) && RecordType.Aaaa == t;

    [Benchmark(Description = "QTYPE Enum.TryParse + compare — invalid type string")]
    public bool QType_InvalidString() =>
        Enum.TryParse<RecordType>("BOGUS", ignoreCase: true, out _);

    // ── Combined: all three predicates must match ─────────────────────────────

    [Benchmark(Description = "Combined: domain + regex + CIDR — all match")]
    public bool Combined_AllMatch()
    {
        const string suffix = "example.com";
        if (!(DomainHit == suffix || DomainHit.EndsWith("." + suffix, StringComparison.Ordinal)))
            return false;
        if (!CompiledRegex.IsMatch(DomainHit))
            return false;
        if (!IsIpInSubnet(ClientIp4, "192.168.1.0/24"))
            return false;
        return true;
    }

    [Benchmark(Description = "Combined: domain + regex + CIDR + QTYPE — all match")]
    public bool Combined_AllMatch_WithQType()
    {
        const string suffix = "example.com";
        if (!(DomainHit == suffix || DomainHit.EndsWith("." + suffix, StringComparison.Ordinal)))
            return false;
        if (!CompiledRegex.IsMatch(DomainHit))
            return false;
        if (!IsIpInSubnet(ClientIp4, "192.168.1.0/24"))
            return false;
        if (!Enum.TryParse<RecordType>("A", ignoreCase: true, out var t) || RecordType.A != t)
            return false;
        return true;
    }

    // Inlined from LoadBalancer.IsIpInSubnet — no reflection overhead.
    private static bool IsIpInSubnet(IPAddress ip, string cidr)
    {
        try
        {
            var parts = cidr.Split('/');
            var net    = IPAddress.Parse(parts[0]);
            var prefix = int.Parse(parts[1]);
            var ipB    = ip.GetAddressBytes();
            var netB   = net.GetAddressBytes();
            if (ipB.Length != netB.Length) return false;

            int full = prefix / 8, rem = prefix % 8;
            for (var i = 0; i < full; i++)
                if (ipB[i] != netB[i]) return false;

            if (rem > 0)
            {
                var mask = (byte)(0xFF << (8 - rem));
                if ((ipB[full] & mask) != (netB[full] & mask)) return false;
            }
            return true;
        }
        catch { return false; }
    }
}
