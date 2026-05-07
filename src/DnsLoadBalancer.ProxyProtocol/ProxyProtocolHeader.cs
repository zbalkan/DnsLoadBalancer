using System.Net;
using System.Net.Sockets;

namespace DnsLoadBalancer.ProxyProtocol;

/// <summary>
/// Represents a parsed or buildable HAProxy PROXY Protocol v2 header.
/// </summary>
/// <remarks>
/// <para>
/// PROXY Protocol v2 wire format (all integers big-endian):
/// </para>
/// <code>
///  Offset  Length  Field
///  ------  ------  -----------------------------------------------------------
///    0      12     Fixed signature: 0D 0A 0D 0A 00 0D 0A 51 55 49 54 0A
///   12       1     Version (upper nibble=0x2) | Command (lower nibble)
///                    0x20 = LOCAL  (health-check; no address block)
///                    0x21 = PROXY  (carries real client address)
///   13       1     Address family (upper nibble) | Transport (lower nibble)
///                    AF:   0=UNSPEC  1=INET (IPv4)  2=INET6 (IPv6)
///                    TRAN: 0=UNSPEC  1=STREAM (TCP) 2=DGRAM (UDP)
///   14       2     Length of the address block that follows (uint16 BE)
///   16+    var     Address block
///                    IPv4:  src_addr(4) + dst_addr(4) + src_port(2) + dst_port(2) = 12 B
///                    IPv6:  src_addr(16) + dst_addr(16) + src_port(2) + dst_port(2) = 36 B
/// </code>
/// <para>
/// Use <see cref="ProxyProtocolParser"/> to decode inbound headers and
/// <see cref="Build"/> to encode outbound headers. Use <see cref="ProxyProtocolWriter"/>
/// for convenient stream/datagram helpers built on top of <see cref="Build"/>.
/// </para>
/// <para>
/// References:
/// <list type="bullet">
///   <item>https://www.haproxy.org/download/1.8/doc/proxy-protocol.txt §2.2</item>
///   <item>RFC 9000 (QUIC) — not applicable to this implementation</item>
/// </list>
/// </para>
/// </remarks>
public sealed class ProxyProtocolHeader
{
    // ── Wire constants ─────────────────────────────────────────────────────

    /// <summary>The mandatory 12-byte opening signature of every PROXY Protocol v2 frame.</summary>
    public static readonly ReadOnlyMemory<byte> Signature = new byte[]
    {
        0x0D, 0x0A, 0x0D, 0x0A, 0x00, 0x0D,
        0x0A, 0x51, 0x55, 0x49, 0x54, 0x0A
    };

    /// <summary>Number of bytes in <see cref="Signature"/>.</summary>
    public const int SignatureLength = 12;

    /// <summary>
    /// Total bytes in the fixed preamble: signature(12) + ver/cmd(1) + fam/proto(1) + addr-len(2).
    /// The address block begins at offset 16.
    /// </summary>
    public const int FixedHeaderLength = 16;

    /// <summary>Address block length for an IPv4 PROXY header (4+4+2+2 bytes).</summary>
    public const int AddressLengthIPv4 = 12;

    /// <summary>Address block length for an IPv6 PROXY header (16+16+2+2 bytes).</summary>
    public const int AddressLengthIPv6 = 36;

    // ── Parsed fields ──────────────────────────────────────────────────────

    /// <summary>
    /// Source IP address of the original client — never the intermediate proxy's address.
    /// This is the value that downstream servers should use for per-client policies.
    /// </summary>
    public IPAddress SourceAddress { get; init; } = IPAddress.Any;

    /// <summary>Destination IP address the client originally connected to.</summary>
    public IPAddress DestinationAddress { get; init; } = IPAddress.Any;

    /// <summary>Source port of the original client connection.</summary>
    public int SourcePort { get; init; }

    /// <summary>Destination port of the original client connection.</summary>
    public int DestinationPort { get; init; }

    /// <summary>
    /// <see cref="ProtocolType.Tcp"/> (STREAM) or <see cref="ProtocolType.Udp"/> (DGRAM)
    /// as reported in the original connection. Relevant when the proxy is translating
    /// between transport protocols.
    /// </summary>
    public ProtocolType Transport { get; init; }

    /// <summary>
    /// Total bytes consumed by this header in the stream or datagram, including
    /// the fixed preamble and the variable-length address block.
    /// Use this to advance the read cursor to the start of the application payload.
    /// </summary>
    public int TotalLength { get; init; }

    /// <summary>
    /// The original client's endpoint reconstructed from <see cref="SourceAddress"/>
    /// and <see cref="SourcePort"/>.
    /// </summary>
    public IPEndPoint SourceEndPoint => new(SourceAddress, SourcePort);

    // ── Wire encoding ──────────────────────────────────────────────────────

    /// <summary>
    /// Encodes a PROXY Protocol v2 PROXY-command header for the given endpoints.
    /// </summary>
    /// <param name="source">
    /// The original client endpoint to advertise — typically the address your listener
    /// received the connection from, or the address restored from a prior PROXY header.
    /// </param>
    /// <param name="destination">
    /// The upstream/backend endpoint this connection is being forwarded to.
    /// </param>
    /// <param name="transport">
    /// <see cref="ProtocolType.Tcp"/> encodes STREAM (0x01);
    /// <see cref="ProtocolType.Udp"/> encodes DGRAM (0x02).
    /// </param>
    /// <returns>
    /// A byte array containing the complete wire-format PROXY Protocol v2 header,
    /// ready to be written to a stream or prepended to a datagram before the
    /// application payload.
    /// </returns>
    /// <remarks>
    /// Both <paramref name="source"/> and <paramref name="destination"/> must use the
    /// same address family (both IPv4 or both IPv6). Mixed-family headers are not
    /// supported by this implementation; use AF_UNSPEC (not implemented here) if the
    /// address family is unknown.
    /// </remarks>
    public static byte[] Build(
        IPEndPoint source, IPEndPoint destination, ProtocolType transport)
    {
        var isV6 = source.AddressFamily == AddressFamily.InterNetworkV6;
        var addrLen = isV6 ? AddressLengthIPv6 : AddressLengthIPv4;
        var buf = new byte[FixedHeaderLength + addrLen];

        Signature.CopyTo(buf);              // bytes 0–11

        buf[12] = 0x21;                     // version 2, PROXY command

        var af   = isV6 ? (byte)0x20 : (byte)0x10;   // INET6 or INET
        var tran = transport == ProtocolType.Udp ? (byte)0x02 : (byte)0x01;
        buf[13] = (byte)(af | tran);

        buf[14] = (byte)(addrLen >> 8);     // address block length (big-endian)
        buf[15] = (byte)(addrLen & 0xFF);

        var offset = FixedHeaderLength;
        var srcBytes = source.Address.GetAddressBytes();
        var dstBytes = destination.Address.GetAddressBytes();

        srcBytes.CopyTo(buf, offset); offset += srcBytes.Length;
        dstBytes.CopyTo(buf, offset); offset += dstBytes.Length;

        buf[offset]     = (byte)(source.Port >> 8);
        buf[offset + 1] = (byte)(source.Port & 0xFF);
        buf[offset + 2] = (byte)(destination.Port >> 8);
        buf[offset + 3] = (byte)(destination.Port & 0xFF);

        return buf;
    }
}
