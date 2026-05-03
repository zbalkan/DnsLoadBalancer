using System.Net;
using System.Net.Sockets;

namespace DnsLoadBalancer.ProxyProtocol;

/// <summary>
/// Parses inbound HAProxy PROXY Protocol v2 headers from TCP/TLS streams
/// and from individual UDP datagrams.
///
/// Three modes, configured per-listener (ProxyProtocolMode):
///   None     — never attempt to parse; use raw connection address throughout.
///   Optional — peek at the first 12 bytes; parse if the signature matches,
///              fall back to the connection address if it does not.
///              Use this when the proxy sits behind both PROXY-aware and
///              direct clients (e.g., health checks from a cloud LB).
///   Required — reject / discard any connection whose first bytes do not
///              match the signature. Fail hard; log a warning.
///              Use this for any listener exclusively reached via a trusted
///              forwarding tier.
/// </summary>
public static class ProxyProtocolParser
{
    // ── TCP / TLS stream parser ──────────────────────────────────────────

    /// <summary>
    /// Reads and parses a PROXY Protocol v2 header from a TCP or TLS stream.
    /// Returns the parsed header on success, or null when mode is Optional
    /// and no signature is found.
    /// Throws <see cref="ProxyProtocolException"/> when mode is Required and
    /// the signature is absent or the header is malformed.
    /// </summary>
    public static async Task<ProxyProtocolHeader?> ReadFromStreamAsync(
        System.IO.Stream stream,
        ProxyProtocolMode mode,
        ILogger logger,
        CancellationToken ct)
    {
        if (mode == ProxyProtocolMode.None)
        {
            return null;
        }

        // Read the fixed 16-byte preamble into a stack-allocated buffer.
        // We need at least this much to determine the address block length.
        var preamble = new byte[ProxyProtocolHeader.FixedHeaderLength];
        var read = await ReadExactAsync(stream, preamble, 0,
            ProxyProtocolHeader.FixedHeaderLength, ct);

        if (read < ProxyProtocolHeader.FixedHeaderLength)
        {
            if (mode == ProxyProtocolMode.Required)
            {
                throw new ProxyProtocolException(
                    "Stream closed before a complete PROXY protocol preamble was received.");
            }

            return null;
        }

        // Signature check
        if (!StartsWithSignature(preamble))
        {
            if (mode == ProxyProtocolMode.Required)
            {
                throw new ProxyProtocolException(
                    "Missing PROXY Protocol v2 signature — connection rejected.");
            }

            // Optional: the bytes we already consumed are real DNS data.
            // We cannot unread them from a stream, so we must signal the caller
            // to prepend them to its own buffer. This is handled by the callers
            // in TcpListenerService / TlsListenerService via PreambleBuffer below.
            logger.LogDebug(
                "PROXY Protocol Optional: no signature detected — treating as direct DNS.");
            return null;
        }

        // Version must be 0x2x; command must be PROXY (0x21) or LOCAL (0x20)
        var verCmd = preamble[12];
        if ((verCmd & 0xF0) != 0x20)
        {
            throw new ProxyProtocolException(
                $"Unsupported PROXY Protocol version 0x{verCmd:X2}.");
        }

        var isLocal = (verCmd & 0x0F) == 0x00;

        var famProto = preamble[13];
        var addrBlockLen = (preamble[14] << 8) | preamble[15];

        // LOCAL command carries no address block we care about — skip it.
        if (isLocal)
        {
            if (addrBlockLen > 0)
            {
                await DiscardAsync(stream, addrBlockLen, ct).ConfigureAwait(false);
            }

            return null; // treat as if no proxy header present
        }

        // Read address block
        var addrBlock = new byte[addrBlockLen];
        read = await ReadExactAsync(stream, addrBlock, 0, addrBlockLen, ct).ConfigureAwait(false);
        if (read < addrBlockLen)
        {
            throw new ProxyProtocolException(
                "Stream closed mid-address-block in PROXY Protocol header.");
        }

        return ParseAddressBlock(famProto, addrBlock,
            ProxyProtocolHeader.FixedHeaderLength + addrBlockLen);
    }

    // ── UDP datagram parser ──────────────────────────────────────────────

    /// <summary>
    /// Parses a PROXY Protocol v2 header from the front of a UDP datagram.
    /// Returns the parsed header and the offset at which the actual DNS payload begins.
    /// Returns null if mode is Optional and no signature is found (offset will be 0).
    /// </summary>
    public static (ProxyProtocolHeader? Header, int DnsPayloadOffset) ParseFromDatagram(
        ReadOnlySpan<byte> datagram,
        ProxyProtocolMode mode,
        ILogger logger)
    {
        if (mode == ProxyProtocolMode.None || datagram.Length < ProxyProtocolHeader.FixedHeaderLength)
        {
            return (null, 0);
        }

        if (!StartsWithSignature(datagram))
        {
            if (mode == ProxyProtocolMode.Required)
            {
                throw new ProxyProtocolException(
                    "Missing PROXY Protocol v2 signature on UDP datagram — discarded.");
            }

            logger.LogDebug(
                "PROXY Protocol Optional on UDP: no signature — treating as direct DNS.");
            return (null, 0);
        }

        var verCmd = datagram[12];
        if ((verCmd & 0xF0) != 0x20)
        {
            throw new ProxyProtocolException(
                $"Unsupported PROXY Protocol version 0x{verCmd:X2} on UDP datagram.");
        }

        var isLocal = (verCmd & 0x0F) == 0x00;
        var famProto = datagram[13];
        var addrLen = (datagram[14] << 8) | datagram[15];
        var totalLen = ProxyProtocolHeader.FixedHeaderLength + addrLen;

        if (datagram.Length < totalLen)
        {
            throw new ProxyProtocolException(
                "UDP datagram too short to contain declared PROXY Protocol address block.");
        }

        if (isLocal)
        {
            return (null, totalLen); // skip local header; DNS starts after
        }

        var header = ParseAddressBlock(
            famProto, datagram.Slice(ProxyProtocolHeader.FixedHeaderLength, addrLen).ToArray(), totalLen);

        return (header, totalLen);
    }

    // ── Internal helpers ─────────────────────────────────────────────────

    private static bool StartsWithSignature(ReadOnlySpan<byte> data)
    {
        var sig = ProxyProtocolHeader.Signature.Span;
        if (data.Length < sig.Length)
        {
            return false;
        }

        return data[..sig.Length].SequenceEqual(sig);
    }

    private static ProxyProtocolHeader ParseAddressBlock(
        byte famProto, byte[] block, int totalLength)
    {
        var af = (famProto >> 4) & 0x0F; // 1=IPv4, 2=IPv6
        var tran = famProto & 0x0F;         // 1=STREAM, 2=DGRAM

        if (af == 1) // IPv4
        {
            if (block.Length < ProxyProtocolHeader.AddressLengthIPv4)
            {
                throw new ProxyProtocolException("IPv4 address block too short.");
            }

            var srcIp = new IPAddress(block[0..4]);
            var dstIp = new IPAddress(block[4..8]);
            var srcPort = (block[8] << 8) | block[9];
            var dstPort = (block[10] << 8) | block[11];

            return new ProxyProtocolHeader
            {
                SourceAddress = srcIp,
                DestinationAddress = dstIp,
                SourcePort = srcPort,
                DestinationPort = dstPort,
                Transport = tran == 2 ? ProtocolType.Udp : ProtocolType.Tcp,
                TotalLength = totalLength
            };
        }

        if (af == 2) // IPv6
        {
            if (block.Length < ProxyProtocolHeader.AddressLengthIPv6)
            {
                throw new ProxyProtocolException("IPv6 address block too short.");
            }

            var srcIp = new IPAddress(block[0..16]);
            var dstIp = new IPAddress(block[16..32]);
            var srcPort = (block[32] << 8) | block[33];
            var dstPort = (block[34] << 8) | block[35];

            return new ProxyProtocolHeader
            {
                SourceAddress = srcIp,
                DestinationAddress = dstIp,
                SourcePort = srcPort,
                DestinationPort = dstPort,
                Transport = tran == 2 ? ProtocolType.Udp : ProtocolType.Tcp,
                TotalLength = totalLength
            };
        }

        // AF_UNSPEC — no address data; use connection address (caller handles)
        return new ProxyProtocolHeader { TotalLength = totalLength };
    }

    private static async Task<int> ReadExactAsync(
        System.IO.Stream stream, byte[] buf, int offset, int count, CancellationToken ct)
    {
        var total = 0;
        while (total < count)
        {
            var n = await stream.ReadAsync(buf, offset + total, count - total, ct).ConfigureAwait(false);
            if (n == 0)
            {
                break;
            }

            total += n;
        }
        return total;
    }

    private static async Task DiscardAsync(
        System.IO.Stream stream, int count, CancellationToken ct)
    {
        var sink = new byte[Math.Min(count, 4096)];
        var remaining = count;
        while (remaining > 0)
        {
            var n = await stream.ReadAsync(sink, 0, Math.Min(remaining, sink.Length), ct).ConfigureAwait(false);
            if (n == 0)
            {
                break;
            }

            remaining -= n;
        }
    }
}

// ── Supporting types ─────────────────────────────────────────────────────

public enum ProxyProtocolMode
{
    /// <summary>Do not attempt to parse PROXY Protocol headers.</summary>
    None,

    /// <summary>
    /// Parse if the signature is present; fall back to connection address otherwise.
    /// Use when the listener is reachable both through the forwarding tier and directly.
    /// </summary>
    Optional,

    /// <summary>
    /// Reject connections that do not present a valid PROXY Protocol header.
    /// Use when the listener is exclusively reached through a trusted forwarding tier.
    /// </summary>
    Required
}

public sealed class ProxyProtocolException : Exception
{
    public ProxyProtocolException(string message) : base(message)
    {
    }
}