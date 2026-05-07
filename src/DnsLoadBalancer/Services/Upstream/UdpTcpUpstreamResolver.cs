using System.Net;
using System.Net.Sockets;
using ARSoft.Tools.Net.Dns;
using DnsLoadBalancer.ProxyProtocol;
using DnsLoadBalancer.Services;

namespace DnsLoadBalancer.Services.Upstream;

/// <summary>
/// UDP and TCP upstream resolver.
///
/// PROTOCOL DISPATCH:
///   UDP (no PROXY Protocol) → raw UDP socket per query.
///   TCP (any)               → raw TcpClient per query, with optional PROXY v2 header.
///   UDP + PROXY Protocol    → raw socket per query; PROXY header prepended to datagram.
///
/// The original bug where _useProxyProtocol && !_useTcp fell through to the
/// ARSoft DnsClient (which ignores the header entirely) is fixed: the dispatch
/// now has three explicit branches with no silent fall-through.
///
/// EDNS0 FORWARDING:
///   ARSoft's DnsMessage preserves OptRecord across Parse/Encode transparently.
///   When the original query carries an OPT record (UdpPayload, DO bit), we
///   propagate it on the forward query so the upstream resolver knows the
///   client's capabilities. BuildForwardQuery copies the OPT record verbatim.
///
/// CONFIGUREAWAIT:
///   ConfigureAwait(false) on every await — this resolver is called from both
///   ASP.NET (DoH listener, has SynchronizationContext) and non-ASP.NET
///   (TCP/UDP listeners, no SynchronizationContext) code paths.
/// </summary>
public sealed class UdpTcpUpstreamResolver : IUpstreamResolver
{
    private readonly IPEndPoint _endpoint;
    private readonly bool _useTcp;
    private readonly bool _useProxyProtocol;
    private readonly bool _stripEdnsClientSubnet;
    private readonly int _timeoutMs;
    private readonly ILogger _logger;

    public UdpTcpUpstreamResolver(
        string address, int port, string protocol,
        bool useProxyProtocol, bool stripEdnsClientSubnet,
        int timeoutMs, ILogger logger)
    {
        _endpoint = new IPEndPoint(IPAddress.Parse(address), port);
        _useTcp = protocol.Equals("TCP", StringComparison.OrdinalIgnoreCase);
        _useProxyProtocol = useProxyProtocol;
        _stripEdnsClientSubnet = stripEdnsClientSubnet;
        _timeoutMs = timeoutMs;
        _logger = logger;

    }

    public async Task<DnsMessage?> ResolveAsync(
        DnsMessage query, IPEndPoint originalClient, CancellationToken ct)
    {
        var fwd = ForwardQueryBuilder.Build(query, _stripEdnsClientSubnet);

        try
        {
            // Explicit three-way dispatch — no fall-through between branches.
            if (_useTcp)
                return await ForwardTcpAsync(fwd, originalClient, ct).ConfigureAwait(false);

            // UDP paths: RFC 5625 §5 — if upstream returns TC=1, retry over TCP
            // so the proxy absorbs the retry rather than forcing it onto the client.
            DnsMessage? udpResponse;
            if (_useProxyProtocol)
                udpResponse = await ForwardUdpProxyAsync(fwd, originalClient, ct).ConfigureAwait(false);
            else
                udpResponse = await ForwardUdpNativeAsync(fwd, ct).ConfigureAwait(false);

            if (udpResponse?.IsTruncated == true)
            {
                _logger.LogDebug(
                    "Upstream {Ep} returned TC=1 over UDP — retrying over TCP (RFC 5625 §5)",
                    _endpoint);
                return await ForwardTcpAsync(fwd, originalClient, ct).ConfigureAwait(false);
            }

            return udpResponse;
        }
        catch (OperationCanceledException) { throw; }
        catch (Exception ex)
        {
            _logger.LogWarning(ex, "Upstream {Ep} failed", _endpoint);
            return null;
        }
    }

    // ── TCP (with optional PROXY Protocol v2 header) ──────────────────────

    private async Task<DnsMessage?> ForwardTcpAsync(
        DnsMessage fwd, IPEndPoint originalClient, CancellationToken ct)
    {
        using var tcp = new TcpClient { SendTimeout = _timeoutMs, ReceiveTimeout = _timeoutMs };
        await tcp.ConnectAsync(_endpoint.Address, _endpoint.Port, ct)
            .ConfigureAwait(false);

        await using var stream = tcp.GetStream();

        if (_useProxyProtocol)
        {
            await ProxyProtocolWriter.WriteToStreamAsync(
                    stream, originalClient, _endpoint, ProtocolType.Tcp, ct)
                .ConfigureAwait(false);

            _logger.LogDebug(
                "Outbound PROXY Protocol (TCP): {Client} → {Up}",
                originalClient, _endpoint);
        }

        var wire = DnsMessageEncoding.EncodeToArray(fwd);
        byte[] prefix = [(byte)(wire.Length >> 8), (byte)wire.Length];
        await stream.WriteAsync(prefix, ct).ConfigureAwait(false);
        await stream.WriteAsync(wire, ct).ConfigureAwait(false);
        await stream.FlushAsync(ct).ConfigureAwait(false);

        var respPrefix = new byte[2];
        await ReadExactAsync(stream, respPrefix, ct).ConfigureAwait(false);
        var len = (respPrefix[0] << 8) | respPrefix[1];
        if (len is <= 0 or > 65535)
        {
            return null;
        }

        var respData = new byte[len];
        await ReadExactAsync(stream, respData, ct).ConfigureAwait(false);

        return ValidateAndParse(respData, fwd.TransactionID, "TCP");
    }

    // ── UDP with PROXY Protocol v2 ────────────────────────────────────────

    private async Task<DnsMessage?> ForwardUdpProxyAsync(
        DnsMessage fwd, IPEndPoint originalClient, CancellationToken ct)
    {
        using var socket = new Socket(
            _endpoint.AddressFamily, SocketType.Dgram, ProtocolType.Udp)
        {
            ReceiveTimeout = _timeoutMs,
            SendTimeout = _timeoutMs
        };

        var datagram = ProxyProtocolWriter.PrependToDatagram(
            DnsMessageEncoding.EncodeToArray(fwd), originalClient, _endpoint);

        _logger.LogDebug(
            "Outbound PROXY Protocol (UDP): {Client} → {Up} [{Bytes}B]",
            originalClient, _endpoint, datagram.Length);

        await socket.SendToAsync(
                datagram.AsMemory(), SocketFlags.None, _endpoint, ct)
            .ConfigureAwait(false);

        var recvBuf = new byte[GetUdpReceiveBufferSize(fwd)];
        var result = await socket.ReceiveFromAsync(
                recvBuf.AsMemory(), SocketFlags.None,
                new IPEndPoint(IPAddress.Any, 0), ct)
            .ConfigureAwait(false);

        if (result.ReceivedBytes <= 0)
        {
            return null;
        }

        return ValidateAndParse(recvBuf[..result.ReceivedBytes], fwd.TransactionID, "UDP+PP");
    }

    // ── Plain UDP via raw socket ──────────────────────────────────────────

    private async Task<DnsMessage?> ForwardUdpNativeAsync(
        DnsMessage fwd, CancellationToken ct)
    {
        using var socket = new Socket(
            _endpoint.AddressFamily, SocketType.Dgram, ProtocolType.Udp)
        {
            ReceiveTimeout = _timeoutMs,
            SendTimeout = _timeoutMs
        };

        var wire = DnsMessageEncoding.EncodeToArray(fwd);
        await socket.SendToAsync(wire.AsMemory(), SocketFlags.None, _endpoint, ct)
            .ConfigureAwait(false);

        var recvBuf = new byte[GetUdpReceiveBufferSize(fwd)];
        var result = await socket.ReceiveFromAsync(
                recvBuf.AsMemory(), SocketFlags.None,
                new IPEndPoint(IPAddress.Any, 0), ct)
            .ConfigureAwait(false);

        if (result.ReceivedBytes <= 0)
        {
            return null;
        }

        return ValidateAndParse(recvBuf[..result.ReceivedBytes], fwd.TransactionID, "UDP");
    }

    // ── Helpers ───────────────────────────────────────────────────────────

    private DnsMessage? ValidateAndParse(
        byte[] data, ushort expectedTxId, string transport)
    {
        var msg = DnsMessage.Parse(data);
        if (msg is null)
        {
            return null;
        }

        if (msg.TransactionID != expectedTxId)
        {
            _logger.LogWarning(
                "{Transport} upstream {Ep} returned mismatched TxID — discarded",
                transport, _endpoint);
            return null;
        }
        return msg;
    }

    private static async Task ReadExactAsync(
        Stream stream, byte[] buf, CancellationToken ct)
    {
        var offset = 0;
        while (offset < buf.Length)
        {
            var n = await stream
                .ReadAsync(buf.AsMemory(offset, buf.Length - offset), ct)
                .ConfigureAwait(false);
            if (n == 0)
            {
                throw new EndOfStreamException(
                    "Upstream closed connection mid-response.");
            }

            offset += n;
        }
    }

    private static int GetUdpReceiveBufferSize(DnsMessage fwd)
    {
        var advertised = fwd.AdditionalRecords.OfType<OptRecord>()
            .FirstOrDefault()?.UdpPayloadSize ?? 512;
        var size = Math.Max((ushort)512, advertised);
        return Math.Min(size, (ushort)65535);
    }
}