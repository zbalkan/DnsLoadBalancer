using System.Net;
using System.Net.Sockets;

namespace DnsLoadBalancer.ProxyProtocol;

/// <summary>
/// Represents a parsed HAProxy PROXY Protocol v2 header.
///
/// Wire format (binary, big-endian):
///   Bytes  0–11 : Fixed 12-byte signature
///   Byte  12    : Version (upper nibble) | Command (lower nibble)
///                   0x2_ = version 2;  _0 = LOCAL;  _1 = PROXY
///   Byte  13    : Address family (upper nibble) | Transport (lower nibble)
///                   AF:   0=UNSPEC  1=INET(IPv4)  2=INET6(IPv6)
///                   TRAN: 0=UNSPEC  1=STREAM(TCP) 2=DGRAM(UDP)
///   Bytes 14–15 : Length of the address block that follows (uint16 BE)
///   Bytes 16+   : Address block
///                   IPv4: src(4) + dst(4) + src_port(2) + dst_port(2) = 12 bytes
///                   IPv6: src(16) + dst(16) + src_port(2) + dst_port(2) = 36 bytes
///
/// References:
///   https://www.haproxy.org/download/1.8/doc/proxy-protocol.txt  §2.2
///   https://dnsdist.org/advanced/proxying.html
/// </summary>
public sealed class ProxyProtocolHeader
{
    // ── Signature ──────────────────────────────────────────────────────────
    public static readonly ReadOnlyMemory<byte> Signature = new byte[]
    {
        0x0D, 0x0A, 0x0D, 0x0A, 0x00, 0x0D,
        0x0A, 0x51, 0x55, 0x49, 0x54, 0x0A
    };

    public const int SignatureLength = 12;
    public const int FixedHeaderLength = 16;   // sig(12) + ver/cmd(1) + fam(1) + len(2)
    public const int AddressLengthIPv4 = 12;   // 4+4+2+2
    public const int AddressLengthIPv6 = 36;   // 16+16+2+2

    // ── Parsed fields ──────────────────────────────────────────────────────

    /// <summary>Source IP of the original client (never the proxy's own address).</summary>
    public IPAddress SourceAddress { get; init; } = IPAddress.Any;

    /// <summary>Destination IP the client originally connected to.</summary>
    public IPAddress DestinationAddress { get; init; } = IPAddress.Any;

    public int SourcePort { get; init; }
    public int DestinationPort { get; init; }

    /// <summary>
    /// STREAM (TCP) or DGRAM (UDP) — preserved from the original transport.
    /// Relevant when forwarding over a different transport than the original.
    /// </summary>
    public ProtocolType Transport { get; init; }

    /// <summary>
    /// Total wire bytes consumed by this header, including the address block.
    /// Use to advance the read cursor in the stream or buffer.
    /// </summary>
    public int TotalLength { get; init; }

    /// <summary>Reconstruct the original client endpoint from the parsed header.</summary>
    public IPEndPoint SourceEndPoint => new(SourceAddress, SourcePort);

    // ── Factory ────────────────────────────────────────────────────────────

    /// <summary>
    /// Build the wire bytes for an outbound PROXY Protocol v2 header.
    /// </summary>
    /// <param name="source">Original client endpoint.</param>
    /// <param name="destination">Destination endpoint (the upstream receiving the query).</param>
    /// <param name="transport">TCP (STREAM) or UDP (DGRAM).</param>
    public static byte[] Build(IPEndPoint source, IPEndPoint destination, ProtocolType transport)
    {
        var isV6 = source.AddressFamily == AddressFamily.InterNetworkV6;
        var addrLen = isV6 ? AddressLengthIPv6 : AddressLengthIPv4;
        var buf = new byte[FixedHeaderLength + addrLen];

        // Signature
        Signature.CopyTo(buf);

        // Version 2, PROXY command
        buf[12] = 0x21;

        // Address family | transport protocol
        var af = isV6 ? (byte)0x20 : (byte)0x10;  // INET6 or INET
        var tran = transport == ProtocolType.Udp ? (byte)0x02 : (byte)0x01; // DGRAM or STREAM
        buf[13] = (byte)(af | tran);

        // Address block length (big-endian uint16)
        buf[14] = (byte)(addrLen >> 8);
        buf[15] = (byte)(addrLen & 0xFF);

        // Address block
        var offset = 16;
        var srcBytes = source.Address.GetAddressBytes();
        var dstBytes = destination.Address.GetAddressBytes();

        srcBytes.CopyTo(buf, offset); offset += srcBytes.Length;
        dstBytes.CopyTo(buf, offset); offset += dstBytes.Length;

        buf[offset] = (byte)(source.Port >> 8);
        buf[offset + 1] = (byte)(source.Port & 0xFF);
        buf[offset + 2] = (byte)(destination.Port >> 8);
        buf[offset + 3] = (byte)(destination.Port & 0xFF);

        return buf;
    }
}