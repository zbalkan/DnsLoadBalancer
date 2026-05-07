using System.Net;
using System.Net.Sockets;

namespace DnsLoadBalancer.ProxyProtocol;

/// <summary>
/// Writes HAProxy PROXY Protocol v2 headers to outbound TCP/TLS streams
/// and prepends them to outbound UDP datagrams.
/// </summary>
/// <remarks>
/// <para>
/// The PROXY header must be the very first bytes sent on a new connection —
/// before any framing (e.g., the 2-byte DNS length prefix on TCP). For UDP,
/// it must be the first bytes of each datagram.
/// </para>
/// <para>
/// The <c>originalClient</c> parameter should be the endpoint the load balancer
/// received the query from — never the proxy's own address. This is the value
/// that must reach the backend so it can apply per-client logging,
/// rate-limiting, and access-control policies.
/// </para>
/// <para>
/// Use <see cref="ProxyProtocolParser"/> to decode inbound headers and
/// <see cref="ProxyProtocolHeader.Build"/> if you need raw byte access to
/// the header without stream I/O.
/// </para>
/// </remarks>
public static class ProxyProtocolWriter
{
    // ── TCP / TLS stream ─────────────────────────────────────────────────────

    /// <summary>
    /// Writes a PROXY Protocol v2 PROXY-command header to <paramref name="stream"/>.
    /// Must be called once per connection, before any DNS payload bytes.
    /// </summary>
    /// <param name="stream">The outbound connected stream.</param>
    /// <param name="originalClient">
    /// The real client endpoint to advertise to the upstream.
    /// </param>
    /// <param name="upstreamEndpoint">
    /// The upstream (backend) endpoint this connection targets.
    /// Must be the same address family as <paramref name="originalClient"/>.
    /// </param>
    /// <param name="transport">
    /// <see cref="ProtocolType.Tcp"/> for TCP (STREAM) connections;
    /// <see cref="ProtocolType.Udp"/> for UDP-over-TCP tunnels (DGRAM).
    /// </param>
    /// <param name="ct">Cancellation token.</param>
    public static async Task WriteToStreamAsync(
        Stream stream,
        IPEndPoint originalClient,
        IPEndPoint upstreamEndpoint,
        ProtocolType transport,
        CancellationToken ct)
    {
        var header = ProxyProtocolHeader.Build(originalClient, upstreamEndpoint, transport);
        await stream.WriteAsync(header, ct).ConfigureAwait(false);
    }

    // ── UDP datagram ─────────────────────────────────────────────────────────

    /// <summary>
    /// Prepends a PROXY Protocol v2 PROXY-command header to <paramref name="dnsWire"/>
    /// and returns the combined byte array ready to be sent as a single UDP datagram.
    /// </summary>
    /// <param name="dnsWire">The encoded DNS message to forward.</param>
    /// <param name="originalClient">
    /// The real client endpoint to advertise to the upstream.
    /// </param>
    /// <param name="upstreamEndpoint">
    /// The upstream (backend) endpoint this datagram targets.
    /// Must be the same address family as <paramref name="originalClient"/>.
    /// </param>
    /// <returns>
    /// A new byte array: PROXY header followed immediately by <paramref name="dnsWire"/>.
    /// The IPv4 header adds 28 bytes; the IPv6 header adds 52 bytes.
    /// Verify the total fits within your path MTU before sending.
    /// </returns>
    public static byte[] PrependToDatagram(
        byte[] dnsWire,
        IPEndPoint originalClient,
        IPEndPoint upstreamEndpoint)
    {
        var header   = ProxyProtocolHeader.Build(originalClient, upstreamEndpoint, ProtocolType.Udp);
        var combined = new byte[header.Length + dnsWire.Length];
        header.CopyTo(combined, 0);
        dnsWire.CopyTo(combined, header.Length);
        return combined;
    }
}
