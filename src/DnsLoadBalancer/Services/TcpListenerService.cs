using System.Buffers;
using System.Net;
using System.Net.Sockets;
using DnsLoadBalancer.Configuration;
using DnsLoadBalancer.ProxyProtocol;
using Microsoft.Extensions.Options;

namespace DnsLoadBalancer.Services;

/// <summary>
/// TCP DNS listener (RFC 1035 §4.2.2).
///
/// CONCURRENCY / FIRE-AND-FORGET:
///   The previous implementation used `_ = HandleClientAsync(...)`, which
///   creates an unobserved Task. If HandleClientAsync throws before its first
///   await, the exception is silently swallowed. If the process is shutting
///   down, in-flight handlers have no cancellation path.
///
///   Fix: track all in-flight handler tasks in a ConcurrentBag, then await
///   them on StopAsync. The SemaphoreSlim still provides the connection cap;
///   the task list provides orderly shutdown and exception visibility.
///
/// DISPOSAL:
///   SemaphoreSlim implements IDisposable. This service is IAsyncDisposable
///   and releases the semaphore on disposal.
///
/// CONFIGUREAWAIT(false):
///   This is a BackgroundService — there is no ASP.NET SynchronizationContext
///   on these threads. ConfigureAwait(false) is applied consistently to keep
///   the pattern uniform and to avoid issues if the host ever runs inside a
///   context-bearing container.
/// </summary>
public sealed class TcpListenerService : BackgroundService, IAsyncDisposable
{
    private readonly DnsProcessor _processor;
    private readonly ILogger<TcpListenerService> _logger;
    private readonly ListenerSettings _listener;
    private readonly int _maxMessageSize;
    private readonly SemaphoreSlim _connLimit;
    private readonly List<Task> _handlers = new();
    private readonly Lock _handlersLock = new();

    public TcpListenerService(
        IOptions<DnsSettings> settings,
        DnsProcessor processor,
        ILogger<TcpListenerService> logger,
        ListenerSettings listener)
    {
        _processor = processor;
        _logger = logger;
        _listener = listener;
        _maxMessageSize = settings.Value.Global.MaxDnsMessageSizeBytes;
        _connLimit = new SemaphoreSlim(listener.MaxConnections, listener.MaxConnections);
    }

    protected override async Task ExecuteAsync(CancellationToken stopping)
    {
        var tcpListener = new TcpListener(
            IPAddress.Parse(_listener.Address), _listener.Port);
        tcpListener.Start();

        _logger.LogInformation(
            "TCP Listener on {Addr}:{Port} [PP={Mode} MaxConn={Max}]",
            _listener.Address, _listener.Port,
            _listener.ProxyProtocol, _listener.MaxConnections);

        while (!stopping.IsCancellationRequested)
        {
            try
            {
                await _connLimit.WaitAsync(stopping).ConfigureAwait(false);

                TcpClient client;
                try
                {
                    client = await tcpListener
                        .AcceptTcpClientAsync(stopping)
                        .ConfigureAwait(false);
                }
                catch
                {
                    _connLimit.Release();
                    throw;
                }

                // Track the handler task for orderly shutdown.
                var handlerTask = HandleClientAsync(client, stopping);
                lock (_handlersLock)
                {
                    _handlers.Add(handlerTask);
                }

                // Clean up completed tasks periodically to avoid unbounded list growth.
                _ = handlerTask.ContinueWith(_ => {
                    lock (_handlersLock)
                    {
                        _handlers.RemoveAll(t => t.IsCompleted);
                    }
                }, TaskScheduler.Default);
            }
            catch (OperationCanceledException) { break; }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Error accepting TCP connection on {Addr}:{Port}",
                    _listener.Address, _listener.Port);
            }
        }

        // Wait for in-flight handlers to drain before the host proceeds with shutdown.
        Task[] pending;
        lock (_handlersLock)
        {
            pending = _handlers.ToArray();
        }

        if (pending.Length > 0)
        {
            _logger.LogInformation(
                "TCP listener draining {N} in-flight connections…", pending.Length);
            await Task.WhenAll(pending).ConfigureAwait(false);
        }
    }

    private async Task HandleClientAsync(TcpClient client, CancellationToken stopping)
    {
        try
        {
            using (client)
            await using (var stream = client.GetStream())
            {
                var effectiveClient = (IPEndPoint)client.Client.RemoteEndPoint!;

                // P1-2: Only parse PROXY headers from trusted senders.
                var ppMode = _listener.ProxyProtocol;
                var remoteIp = ((IPEndPoint)client.Client.RemoteEndPoint!).Address;
                if (ppMode != ProxyProtocolMode.None
                    && _listener.TrustedProxies.Count > 0
                    && !NetworkHelper.IsIpInCidrList(remoteIp, _listener.TrustedProxies))
                {
                    _logger.LogWarning(
                        "TCP: PROXY header from untrusted sender {Ip} ignored — using connection address",
                        remoteIp);
                    ppMode = ProxyProtocolMode.None;
                }

                if (ppMode != ProxyProtocolMode.None)
                {
                    try
                    {
                        var header = await ProxyProtocolParser
                            .ReadFromStreamAsync(stream, ppMode, _logger, stopping)
                            .ConfigureAwait(false);

                        if (header is not null)
                        {
                            effectiveClient = header.SourceEndPoint;
                            _logger.LogDebug(
                                "TCP PP: real client {C} (forwarder {F})",
                                effectiveClient, client.Client.RemoteEndPoint);
                        }
                    }
                    catch (ProxyProtocolException ex)
                    {
                        _logger.LogWarning(
                            "TCP PP error from {F}: {E} — connection closed",
                            client.Client.RemoteEndPoint, ex.Message);
                        return;
                    }
                }

                var lenBuf = new byte[2];

                while (!stopping.IsCancellationRequested)
                {
                    var read = await stream
                        .ReadAsync(lenBuf.AsMemory(0, 2), stopping)
                        .ConfigureAwait(false);
                    if (read == 0)
                    {
                        break;
                    }

                    var len = (lenBuf[0] << 8) | lenBuf[1];
                    if (len == 0 || len > _maxMessageSize)
                    {
                        _logger.LogWarning(
                            "TCP {C}: invalid length {L} — closing", effectiveClient, len);
                        break;
                    }

                    var buf = ArrayPool<byte>.Shared.Rent(len);
                    try
                    {
                        var total = 0;
                        while (total < len)
                        {
                            read = await stream
                                .ReadAsync(buf.AsMemory(total, len - total), stopping)
                                .ConfigureAwait(false);
                            if (read == 0)
                            {
                                goto clientDisconnected;
                            }

                            total += read;
                        }

                        await _processor
                            .ProcessQueryAsync(buf, 0, len, effectiveClient,
                                async (data, dlen) => {
                                    byte[] pf = [(byte)(dlen >> 8), (byte)dlen];
                                    await stream.WriteAsync(pf.AsMemory(0, 2), stopping)
                                        .ConfigureAwait(false);
                                    await stream.WriteAsync(data.AsMemory(0, dlen), stopping)
                                        .ConfigureAwait(false);
                                })
                            .ConfigureAwait(false);
                    }
                    finally { ArrayPool<byte>.Shared.Return(buf); }
                }
            clientDisconnected:;
            }
        }
        catch (OperationCanceledException) { /* orderly shutdown */ }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Error handling TCP client");
        }
        finally
        {
            _connLimit.Release();
        }
    }

    public async ValueTask DisposeAsync()
    {
        _connLimit.Dispose();
        await base.StopAsync(CancellationToken.None).ConfigureAwait(false);
    }
}