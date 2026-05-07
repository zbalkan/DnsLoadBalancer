using System.Net;
using DnsLoadBalancer.ProxyProtocol;
using Microsoft.Extensions.Logging;

namespace DnsLoadBalancer.Services;

/// <summary>
/// Shared network utility methods used by listeners and the load balancer.
/// All methods are pure and allocation-free on the hot path where possible.
/// </summary>
internal static class NetworkHelper
{
    // ── CIDR matching ─────────────────────────────────────────────────────

    internal static bool IsIpInCidr(IPAddress ip, string cidr)
    {
        try
        {
            var slash = cidr.IndexOf('/');
            if (slash < 0) return ip.Equals(IPAddress.Parse(cidr));

            var net    = IPAddress.Parse(cidr[..slash]);
            var prefix = int.Parse(cidr[(slash + 1)..]);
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

    internal static bool IsIpInCidrList(IPAddress ip, IList<string> cidrs)
    {
        foreach (var cidr in cidrs)
            if (IsIpInCidr(ip, cidr)) return true;
        return false;
    }

    // ── Private / bogon address detection (RFC 1918, RFC 4193, etc.) ─────

    // Checked in order of most-frequent match for typical LAN deployments.
    private static readonly string[] PrivateCidrs =
    [
        "192.168.0.0/16",  // RFC 1918
        "10.0.0.0/8",      // RFC 1918
        "172.16.0.0/12",   // RFC 1918
        "127.0.0.0/8",     // loopback (IPv4)
        "169.254.0.0/16",  // link-local
        "100.64.0.0/10",   // RFC 6598 CGNAT shared space
        "0.0.0.0/8",       // "this" network
        "::1/128",         // loopback (IPv6)
        "fc00::/7",        // ULA (unique local)
        "fe80::/10",       // link-local (IPv6)
    ];

    internal static bool IsPrivateAddress(IPAddress ip) =>
        IsIpInCidrList(ip, PrivateCidrs);

    // ── PROXY Protocol trust gate ─────────────────────────────────────────

    /// <summary>
    /// Returns the effective PROXY Protocol mode for an incoming connection.
    /// When <paramref name="trustedProxies"/> is non-empty and <paramref name="sender"/>
    /// is not listed, the mode is downgraded to <see cref="ProxyProtocolMode.None"/>
    /// and a warning is logged to prevent header-spoofing by untrusted senders.
    /// </summary>
    internal static ProxyProtocolMode EffectiveProxyMode(
        ProxyProtocolMode configured,
        IPAddress sender,
        IList<string> trustedProxies,
        ILogger logger,
        string transport)
    {
        if (configured == ProxyProtocolMode.None) return ProxyProtocolMode.None;
        if (trustedProxies.Count == 0) return configured;  // trust all (backward compat)
        if (IsIpInCidrList(sender, trustedProxies)) return configured;

        logger.LogWarning(
            "{Transport}: PROXY header from untrusted sender {Ip} ignored — using connection address",
            transport, sender);
        return ProxyProtocolMode.None;
    }
}
