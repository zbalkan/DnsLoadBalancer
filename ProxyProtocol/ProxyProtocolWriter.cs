using System.Net;
using System.Net.Sockets;

namespace DnsLoadBalancer.ProxyProtocol;

/// <summary>
/// Writes HAProxy PROXY Protocol v2 headers to outbound TCP/TLS streams
/// and prepends them to outbound UDP datagrams.
///
/// Call once per TCP/TLS connection immediately after the socket is established
/// and before any DNS framing is written. For UDP, call once per datagram.
///
/// The <paramref name="originalClient"/> is the endpoint the load balancer
/// received the query from — never the proxy's own address. This is the value
/// that must reach the backend so it can apply per-client policies.
/// </summary>
public static class ProxyProtocolWriter
{
    // ── TCP / TLS stream ─────────────────────────────────────────────────

    /// <summary>
    /// Writes the PROXY Protocol v2 header to <paramref name="stream"/>.
    /// Must be called before any DNS 2-byte length prefix is written.
    /// </summary>
    public static async Task WriteToStreamAsync(
        System.IO.Stream stream,
        IPEndPoint originalClient,
        IPEndPoint upstreamEndpoint,
        ProtocolType transport,
        CancellationToken ct)
    {
        var header = ProxyProtocolHeader.Build(originalClient, upstreamEndpoint, transport);
        await stream.WriteAsync(header, ct).ConfigureAwait(false);
    }

    // ── UDP datagram ─────────────────────────────────────────────────────

    /// <summary>
    /// Prepends the PROXY Protocol v2 header to <paramref name="dnsWire"/> and
    /// returns the combined byte array ready to be sent as a single UDP datagram.
    ///
    /// The total datagram size (header + DNS payload) must not exceed the path MTU.
    /// The PROXY header for IPv4 is 28 bytes; for IPv6, 52 bytes.
    /// Standard DNS responses are ≤512 bytes (UDP), so headroom is not a concern
    /// for typical deployments; verify on jumbo-frame networks.
    /// </summary>
    public static byte[] PrependToDatagram(
        byte[] dnsWire,
        IPEndPoint originalClient,
        IPEndPoint upstreamEndpoint)
    {
        var header = ProxyProtocolHeader.Build(
            originalClient, upstreamEndpoint, ProtocolType.Udp);

        var combined = new byte[header.Length + dnsWire.Length];
        header.CopyTo(combined, 0);
        dnsWire.CopyTo(combined, header.Length);
        return combined;
    }
}