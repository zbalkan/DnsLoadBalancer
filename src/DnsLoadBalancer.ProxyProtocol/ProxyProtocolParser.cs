using System.Net;
using System.Net.Sockets;
using Microsoft.Extensions.Logging;

namespace DnsLoadBalancer.ProxyProtocol;

/// <summary>
/// Parses inbound HAProxy PROXY Protocol v2 headers from TCP/TLS streams
/// and from raw UDP datagrams.
/// </summary>
/// <remarks>
/// <para>
/// The parser supports all three <see cref="ProxyProtocolMode"/> values:
/// </para>
/// <list type="bullet">
///   <item>
///     <term><see cref="ProxyProtocolMode.None"/></term>
///     <description>Returns <see langword="null"/> without reading any bytes.</description>
///   </item>
///   <item>
///     <term><see cref="ProxyProtocolMode.Optional"/></term>
///     <description>
///       Reads the 16-byte fixed preamble, checks for the 12-byte signature,
///       and returns <see langword="null"/> (rather than throwing) when absent.
///       <b>Warning:</b> on streams those 16 bytes are consumed and cannot be
///       put back; callers must buffer them if the bytes may be real DNS data.
///     </description>
///   </item>
///   <item>
///     <term><see cref="ProxyProtocolMode.Required"/></term>
///     <description>
///       Throws <see cref="ProxyProtocolException"/> when the signature is absent
///       or the header is malformed. The caller should close the connection.
///     </description>
///   </item>
/// </list>
/// <para>
/// Use <see cref="ProxyProtocolWriter"/> to emit headers on the outbound side.
/// </para>
/// </remarks>
public static class ProxyProtocolParser
{
    // ── TCP / TLS stream parser ──────────────────────────────────────────────

    /// <summary>
    /// Reads and parses a PROXY Protocol v2 header from a TCP or TLS stream.
    /// </summary>
    /// <param name="stream">The connected stream to read from.</param>
    /// <param name="mode">Controls how a missing or malformed header is handled.</param>
    /// <param name="logger">Logger for Optional-mode fall-back diagnostics.</param>
    /// <param name="ct">Cancellation token.</param>
    /// <returns>
    /// The parsed <see cref="ProxyProtocolHeader"/>, or <see langword="null"/> when
    /// <paramref name="mode"/> is <see cref="ProxyProtocolMode.None"/> or
    /// <see cref="ProxyProtocolMode.Optional"/> and no signature was found.
    /// A LOCAL command also returns <see langword="null"/> (the connection is
    /// health-check traffic; no client address is advertised).
    /// </returns>
    /// <exception cref="ProxyProtocolException">
    /// Thrown when <paramref name="mode"/> is <see cref="ProxyProtocolMode.Required"/>
    /// and the stream does not begin with a valid PROXY Protocol v2 header.
    /// </exception>
    public static async Task<ProxyProtocolHeader?> ReadFromStreamAsync(
        Stream stream,
        ProxyProtocolMode mode,
        ILogger logger,
        CancellationToken ct)
    {
        if (mode == ProxyProtocolMode.None)
            return null;

        var preamble = new byte[ProxyProtocolHeader.FixedHeaderLength];
        var read = await ReadExactAsync(stream, preamble, 0,
            ProxyProtocolHeader.FixedHeaderLength, ct).ConfigureAwait(false);

        if (read < ProxyProtocolHeader.FixedHeaderLength)
        {
            if (mode == ProxyProtocolMode.Required)
                throw new ProxyProtocolException(
                    "Stream closed before a complete PROXY Protocol v2 preamble was received.");
            return null;
        }

        if (!StartsWithSignature(preamble))
        {
            if (mode == ProxyProtocolMode.Required)
                throw new ProxyProtocolException(
                    "Missing PROXY Protocol v2 signature — connection rejected.");

            logger.LogDebug(
                "PROXY Protocol Optional: no signature detected — treating as direct client.");
            return null;
        }

        var verCmd = preamble[12];
        if ((verCmd & 0xF0) != 0x20)
            throw new ProxyProtocolException(
                $"Unsupported PROXY Protocol version byte 0x{verCmd:X2}.");

        var isLocal     = (verCmd & 0x0F) == 0x00;
        var famProto    = preamble[13];
        var addrBlockLen = (preamble[14] << 8) | preamble[15];

        if (isLocal)
        {
            if (addrBlockLen > 0)
                await DiscardAsync(stream, addrBlockLen, ct).ConfigureAwait(false);
            return null;
        }

        var addrBlock = new byte[addrBlockLen];
        read = await ReadExactAsync(stream, addrBlock, 0, addrBlockLen, ct).ConfigureAwait(false);
        if (read < addrBlockLen)
            throw new ProxyProtocolException(
                "Stream closed mid-address-block in PROXY Protocol v2 header.");

        return ParseAddressBlock(famProto, addrBlock,
            ProxyProtocolHeader.FixedHeaderLength + addrBlockLen);
    }

    // ── UDP datagram parser ──────────────────────────────────────────────────

    /// <summary>
    /// Attempts to parse a PROXY Protocol v2 header from the front of a UDP datagram.
    /// </summary>
    /// <param name="datagram">The raw received datagram bytes.</param>
    /// <param name="mode">Controls how a missing or malformed header is handled.</param>
    /// <param name="logger">Logger for Optional-mode fall-back diagnostics.</param>
    /// <returns>
    /// A tuple of the parsed header (or <see langword="null"/> when absent/local)
    /// and the byte offset at which the DNS payload begins.
    /// When no header is present the offset is 0 and the entire datagram is DNS data.
    /// </returns>
    /// <exception cref="ProxyProtocolException">
    /// Thrown when <paramref name="mode"/> is <see cref="ProxyProtocolMode.Required"/>
    /// and the datagram does not begin with a valid PROXY Protocol v2 header.
    /// </exception>
    public static (ProxyProtocolHeader? Header, int DnsPayloadOffset) ParseFromDatagram(
        ReadOnlySpan<byte> datagram,
        ProxyProtocolMode mode,
        ILogger logger)
    {
        if (mode == ProxyProtocolMode.None || datagram.Length < ProxyProtocolHeader.FixedHeaderLength)
            return (null, 0);

        if (!StartsWithSignature(datagram))
        {
            if (mode == ProxyProtocolMode.Required)
                throw new ProxyProtocolException(
                    "Missing PROXY Protocol v2 signature on UDP datagram — discarded.");

            logger.LogDebug(
                "PROXY Protocol Optional on UDP: no signature — treating as direct client.");
            return (null, 0);
        }

        var verCmd = datagram[12];
        if ((verCmd & 0xF0) != 0x20)
            throw new ProxyProtocolException(
                $"Unsupported PROXY Protocol version byte 0x{verCmd:X2} on UDP datagram.");

        var isLocal  = (verCmd & 0x0F) == 0x00;
        var famProto = datagram[13];
        var addrLen  = (datagram[14] << 8) | datagram[15];
        var totalLen = ProxyProtocolHeader.FixedHeaderLength + addrLen;

        if (datagram.Length < totalLen)
            throw new ProxyProtocolException(
                "UDP datagram too short to contain the declared PROXY Protocol v2 address block.");

        if (isLocal)
            return (null, totalLen);

        var header = ParseAddressBlock(
            famProto,
            datagram.Slice(ProxyProtocolHeader.FixedHeaderLength, addrLen).ToArray(),
            totalLen);

        return (header, totalLen);
    }

    // ── Private helpers ──────────────────────────────────────────────────────

    private static bool StartsWithSignature(ReadOnlySpan<byte> data)
    {
        var sig = ProxyProtocolHeader.Signature.Span;
        return data.Length >= sig.Length && data[..sig.Length].SequenceEqual(sig);
    }

    private static ProxyProtocolHeader ParseAddressBlock(
        byte famProto, byte[] block, int totalLength)
    {
        var af   = (famProto >> 4) & 0x0F; // 1=IPv4, 2=IPv6
        var tran =  famProto       & 0x0F; // 1=STREAM, 2=DGRAM

        if (af == 1) // AF_INET
        {
            if (block.Length < ProxyProtocolHeader.AddressLengthIPv4)
                throw new ProxyProtocolException("IPv4 PROXY Protocol address block is too short.");

            return new ProxyProtocolHeader
            {
                SourceAddress      = new IPAddress(block[0..4]),
                DestinationAddress = new IPAddress(block[4..8]),
                SourcePort         = (block[8]  << 8) | block[9],
                DestinationPort    = (block[10] << 8) | block[11],
                Transport          = tran == 2 ? ProtocolType.Udp : ProtocolType.Tcp,
                TotalLength        = totalLength
            };
        }

        if (af == 2) // AF_INET6
        {
            if (block.Length < ProxyProtocolHeader.AddressLengthIPv6)
                throw new ProxyProtocolException("IPv6 PROXY Protocol address block is too short.");

            return new ProxyProtocolHeader
            {
                SourceAddress      = new IPAddress(block[0..16]),
                DestinationAddress = new IPAddress(block[16..32]),
                SourcePort         = (block[32] << 8) | block[33],
                DestinationPort    = (block[34] << 8) | block[35],
                Transport          = tran == 2 ? ProtocolType.Udp : ProtocolType.Tcp,
                TotalLength        = totalLength
            };
        }

        // AF_UNSPEC — no address data; caller uses the raw connection address
        return new ProxyProtocolHeader { TotalLength = totalLength };
    }

    /// <summary>
    /// Reads exactly <paramref name="count"/> bytes from <paramref name="stream"/>
    /// into <paramref name="buf"/> starting at <paramref name="offset"/>.
    /// Returns the number of bytes actually read (may be less than <paramref name="count"/>
    /// if the stream closed early).
    /// </summary>
    private static async Task<int> ReadExactAsync(
        Stream stream, byte[] buf, int offset, int count, CancellationToken ct)
    {
        var total = 0;
        while (total < count)
        {
            var n = await stream
                .ReadAsync(buf.AsMemory(offset + total, count - total), ct)
                .ConfigureAwait(false);
            if (n == 0) break;
            total += n;
        }
        return total;
    }

    /// <summary>
    /// Reads and discards exactly <paramref name="count"/> bytes from
    /// <paramref name="stream"/> (used to skip LOCAL-command address blocks).
    /// </summary>
    private static async Task DiscardAsync(Stream stream, int count, CancellationToken ct)
    {
        var sink = new byte[Math.Min(count, 4096)];
        var remaining = count;
        while (remaining > 0)
        {
            var n = await stream
                .ReadAsync(sink.AsMemory(0, Math.Min(remaining, sink.Length)), ct)
                .ConfigureAwait(false);
            if (n == 0) break;
            remaining -= n;
        }
    }
}
