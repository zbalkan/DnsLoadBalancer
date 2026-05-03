using System.Buffers;
using System.Net;
using System.Net.Sockets;
using DnsLoadBalancer.Configuration;
using DnsLoadBalancer.ProxyProtocol;
using Microsoft.Extensions.Options;

namespace DnsLoadBalancer.Services;

/// <summary>
/// UDP DNS listener (RFC 1035 §4.2.1).
///
/// FIRE-AND-FORGET:
///   The previous `_ = Task.Run(async () => ...)` pattern created an unobserved
///   task. Exceptions thrown before the first await were silently dropped.
///   Replacement: dispatch via a named private method and track with
///   Task.Factory.StartNew on the thread pool. Exceptions are observed via
///   the continuation and logged. CancellationToken flows through to all awaits.
///
/// BUFFER LIFECYCLE:
///   ArrayPool buffer is rented before dispatch and returned in the handler's
///   finally block. The buffer reference is captured by the lambda — the
///   caller must not return it before the handler completes. A fresh rent
///   occurs on each receive loop iteration so pipelining multiple datagrams
///   is safe.
///
/// CONFIGUREAWAIT(false): Applied to all awaits.
/// </summary>
public sealed class UdpListenerService : BackgroundService
{
    private readonly DnsSettings _settings;
    private readonly DnsProcessor _processor;
    private readonly ILogger<UdpListenerService> _logger;
    private readonly ListenerSettings _listener;

    public UdpListenerService(
        IOptions<DnsSettings> settings,
        DnsProcessor processor,
        ILogger<UdpListenerService> logger,
        ListenerSettings listener)
    {
        _settings = settings.Value;
        _processor = processor;
        _logger = logger;
        _listener = listener;
    }

    protected override async Task ExecuteAsync(CancellationToken stopping)
    {
        using var socket = new Socket(
            AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
        socket.Bind(new IPEndPoint(
            IPAddress.Parse(_listener.Address), _listener.Port));

        _logger.LogInformation(
            "UDP Listener on {Addr}:{Port} [PP={Mode}]",
            _listener.Address, _listener.Port, _listener.ProxyProtocol);

        while (!stopping.IsCancellationRequested)
        {
            // Rent before ReceiveFromAsync so the buffer is ready on return.
            var buffer = ArrayPool<byte>.Shared.Rent(4096);

            SocketReceiveFromResult result;
            try
            {
                result = await socket
                    .ReceiveFromAsync(buffer.AsMemory(), SocketFlags.None,
                        new IPEndPoint(IPAddress.Any, 0), stopping)
                    .ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                ArrayPool<byte>.Shared.Return(buffer);
                break;
            }
            catch (Exception ex)
            {
                ArrayPool<byte>.Shared.Return(buffer);
                _logger.LogError(ex, "UDP receive error on {Addr}:{Port}",
                    _listener.Address, _listener.Port);
                continue;
            }

            // Capture loop variables for the task closure.
            var capturedBuffer = buffer;
            var capturedResult = result;
            var capturedForwarder = (IPEndPoint)result.RemoteEndPoint;

            // Dispatch to thread pool. Task is not awaited here; exceptions
            // are observed by the ContinueWith below.
            var handlerTask = Task.Run(
                () => HandleDatagramAsync(
                    socket, capturedBuffer, capturedResult,
                    capturedForwarder, stopping),
                stopping);

            _ = handlerTask.ContinueWith(t => {
                if (t.IsFaulted)
                {
                    _logger.LogError(t.Exception!.GetBaseException(),
                        "Unhandled exception in UDP datagram handler");
                }
            }, TaskScheduler.Default);
        }
    }

    private async Task HandleDatagramAsync(
        Socket socket,
        byte[] buffer,
        SocketReceiveFromResult result,
        IPEndPoint forwarder,
        CancellationToken stopping)
    {
        try
        {
            var dnsOffset = 0;
            var effectiveClient = forwarder;

            // P1-2: Only parse PROXY headers from trusted senders.
            var ppMode = _listener.ProxyProtocol;
            if (ppMode != ProxyProtocolMode.None
                && _listener.TrustedProxies.Count > 0
                && !NetworkHelper.IsIpInCidrList(forwarder.Address, _listener.TrustedProxies))
            {
                _logger.LogWarning(
                    "UDP: PROXY header from untrusted sender {F} ignored — using connection address",
                    forwarder.Address);
                ppMode = ProxyProtocolMode.None;
            }

            if (ppMode != ProxyProtocolMode.None)
            {
                try
                {
                    var (header, offset) = ProxyProtocolParser.ParseFromDatagram(
                        buffer.AsSpan(0, result.ReceivedBytes),
                        ppMode,
                        _logger);

                    if (header is not null)
                    {
                        effectiveClient = header.SourceEndPoint;
                        dnsOffset = offset;
                        _logger.LogDebug(
                            "UDP PP: real client {C} (forwarder {F})",
                            effectiveClient, forwarder);
                    }
                }
                catch (ProxyProtocolException ex)
                {
                    _logger.LogWarning(
                        "UDP PP error from {F}: {E} — datagram discarded",
                        forwarder, ex.Message);
                    return;
                }
            }

            var dnsLen = result.ReceivedBytes - dnsOffset;
            if (dnsLen <= 0 || dnsLen > _settings.Global.MaxDnsMessageSizeBytes)
            {
                _logger.LogWarning(
                    "UDP {C}: invalid DNS payload length {L}", effectiveClient, dnsLen);
                return;
            }

            // Response is sent back to the forwarder's address (not the restored
            // client IP — the client is behind the forwarder).
            await _processor
                .ProcessQueryAsync(buffer, dnsOffset, dnsLen, effectiveClient,
                    async (data, dlen) => {
                        await socket
                            .SendToAsync(data.AsMemory(0, dlen),
                                SocketFlags.None, forwarder, stopping)
                            .ConfigureAwait(false);
                    })
                .ConfigureAwait(false);
        }
        catch (OperationCanceledException) { }
        finally
        {
            ArrayPool<byte>.Shared.Return(buffer);
        }
    }
}