using System.Buffers;
using System.Net;
using System.Net.Quic;
using System.Net.Security;
using System.Runtime.Versioning;
using System.Security.Cryptography.X509Certificates;
using DnsLoadBalancer.Configuration;
using Microsoft.Extensions.Options;

namespace DnsLoadBalancer.Services;

[SupportedOSPlatform("linux")]
[SupportedOSPlatform("macOS")]
[SupportedOSPlatform("windows")]
public sealed class DoqListenerService : BackgroundService
{
    private readonly DnsProcessor _processor;
    private readonly ILogger<DoqListenerService> _logger;
    private readonly ListenerSettings _listener;
    private readonly X509Certificate2? _certificate;
    private readonly int _maxMessageSize;
    private readonly List<Task> _handlers = new();
    private readonly Lock _handlersLock = new();

    public DoqListenerService(
        IOptions<DnsSettings> settings,
        DnsProcessor processor,
        ILogger<DoqListenerService> logger,
        ListenerSettings listener)
    {
        _processor = processor;
        _logger = logger;
        _listener = listener;
        _maxMessageSize = settings.Value.Global.MaxDnsMessageSizeBytes;

        if (!string.IsNullOrEmpty(listener.CertificatePath))
        {
            _certificate = X509CertificateLoader.LoadPkcs12FromFile(
                listener.CertificatePath, listener.CertificatePassword);
        }
    }

    protected override async Task ExecuteAsync(CancellationToken stopping)
    {
        if (!QuicListener.IsSupported)
        {
            _logger.LogError("QUIC (DoQ) is not supported on this platform.");
            return;
        }

        if (_certificate is null)
        {
            _logger.LogError("DoQ Listener {Name}: no certificate — not starting", _listener.Name);
            return;
        }

        var options = new QuicListenerOptions
        {
            ListenEndPoint = new IPEndPoint(IPAddress.Parse(_listener.Address), _listener.Port),
            ApplicationProtocols = [new("doq")],
            ConnectionOptionsCallback = (_, _, _) => ValueTask.FromResult(
                new QuicServerConnectionOptions
                {
                    DefaultStreamErrorCode = 0,
                    DefaultCloseErrorCode = 0,
                    ServerAuthenticationOptions = new SslServerAuthenticationOptions
                    {
                        ServerCertificate = _certificate,
                        ApplicationProtocols = [new("doq")]
                    }
                })
        };

        await using var quicListener = await QuicListener
            .ListenAsync(options, stopping)
            .ConfigureAwait(false);

        _logger.LogInformation("DoQ Listener on {Addr}:{Port}",
            _listener.Address, _listener.Port);

        while (!stopping.IsCancellationRequested)
        {
            try
            {
                var connection = await quicListener
                    .AcceptConnectionAsync(stopping)
                    .ConfigureAwait(false);

                // Track — same pattern as TCP/TLS listeners.
                var connTask = HandleQuicConnectionAsync(connection, stopping);
                lock (_handlersLock)
                {
                    _handlers.Add(connTask);
                }

                _ = connTask.ContinueWith(_ => {
                    lock (_handlersLock)
    {
        _handlers.RemoveAll(t => t.IsCompleted);
    }
}, TaskScheduler.Default);
            }
            catch (OperationCanceledException) { break; }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Error accepting QUIC connection");
            }
        }

        Task[] pending;
        lock (_handlersLock)
        {
            pending = _handlers.ToArray();
        }

        if (pending.Length > 0)
        {
            _logger.LogInformation("DoQ listener draining {N} connections…", pending.Length);
            await Task.WhenAll(pending).ConfigureAwait(false);
        }
    }

    private async Task HandleQuicConnectionAsync(
        QuicConnection connection, CancellationToken stopping)
    {
        try
        {
            while (!stopping.IsCancellationRequested)
            {
                var stream = await connection
                    .AcceptInboundStreamAsync(stopping)
                    .ConfigureAwait(false);

                // Each stream is an independent query — track streams too.
                var streamTask = HandleQuicStreamAsync(
                    stream, (IPEndPoint)connection.RemoteEndPoint, stopping);
                lock (_handlersLock)
                {
                    _handlers.Add(streamTask);
                }

                _ = streamTask.ContinueWith(_ => {
                    lock (_handlersLock)
    {
        _handlers.RemoveAll(t => t.IsCompleted);
    }
}, TaskScheduler.Default);
            }
        }
        catch (OperationCanceledException) { }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Error handling QUIC connection");
        }
        finally
        {
            await connection.DisposeAsync().ConfigureAwait(false);
        }
    }

    private async Task HandleQuicStreamAsync(
        QuicStream stream, IPEndPoint remoteEndPoint, CancellationToken stopping)
    {
        await using (stream)
        {
            var lenBuf = new byte[2];
            try
            {
                var read = await stream
                    .ReadAsync(lenBuf.AsMemory(0, 2), stopping)
                    .ConfigureAwait(false);
                if (read == 0)
                {
                    return;
                }

                var len = (lenBuf[0] << 8) | lenBuf[1];
                if (len == 0 || len > _maxMessageSize)
                {
                    _logger.LogWarning(
                        "DoQ {Ep}: invalid length {L} — stream closed", remoteEndPoint, len);
                    return;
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
                            return;
                        }

                        total += read;
                    }

                    await _processor
                        .ProcessQueryAsync(buf, 0, len, remoteEndPoint,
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
            catch (OperationCanceledException) { }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Error handling DoQ stream from {Ep}", remoteEndPoint);
            }
        }
    }
}