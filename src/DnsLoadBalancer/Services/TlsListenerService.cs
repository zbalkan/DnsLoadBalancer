using System.Buffers;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;
using DnsLoadBalancer.Configuration;
using DnsLoadBalancer.ProxyProtocol;
using Microsoft.Extensions.Options;

namespace DnsLoadBalancer.Services;

/// <summary>
/// DoT listener (DNS-over-TLS, RFC 7858).
///
/// PROXY PROTOCOL ORDERING:
///   The PROXY Protocol v2 header is plaintext and precedes the TLS ClientHello.
///   It is read from the raw NetworkStream before AuthenticateAsServerAsync.
///   Reading it afterward would cause the TLS handshake to misparse the header
///   bytes as a ClientHello extension and fail with a protocol error.
///
/// HANDLER TRACKING:
///   Same pattern as TcpListenerService — tasks are tracked and awaited on
///   shutdown rather than fire-and-forget.
///
/// DISPOSAL:
///   SemaphoreSlim is disposed; X509Certificate2 is disposed on shutdown.
/// </summary>
public sealed class TlsListenerService : BackgroundService, IAsyncDisposable
{
    private readonly DnsProcessor _processor;
    private readonly ILogger<TlsListenerService> _logger;
    private readonly ListenerSettings _listener;
    private readonly X509Certificate2? _certificate;
    private readonly int _maxMessageSize;
    private readonly SemaphoreSlim _connLimit;
    private readonly List<Task> _handlers = new();
    private readonly Lock _handlersLock = new();

    public TlsListenerService(
        IOptions<DnsSettings> settings,
        DnsProcessor processor,
        ILogger<TlsListenerService> logger,
        ListenerSettings listener)
    {
        _processor = processor;
        _logger = logger;
        _listener = listener;
        _maxMessageSize = settings.Value.Global.MaxDnsMessageSizeBytes;
        _connLimit = new SemaphoreSlim(listener.MaxConnections, listener.MaxConnections);

        if (!string.IsNullOrEmpty(listener.CertificatePath))
        {
            _certificate = X509CertificateLoader.LoadPkcs12FromFile(
                listener.CertificatePath,
                listener.CertificatePassword ?? string.Empty,
                X509KeyStorageFlags.DefaultKeySet,
                Pkcs12LoaderLimits.Defaults);
        }
    }

    protected override async Task ExecuteAsync(CancellationToken stopping)
    {
        if (_certificate is null)
        {
            _logger.LogError("TLS Listener {Name}: no certificate — not starting",
                _listener.Name);
            return;
        }

        var tcpListener = new TcpListener(
            IPAddress.Parse(_listener.Address), _listener.Port);
        tcpListener.Start();

        _logger.LogInformation(
            "TLS (DoT) Listener on {Addr}:{Port} [PP={Mode}]",
            _listener.Address, _listener.Port, _listener.ProxyProtocol);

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

                var handlerTask = HandleTlsClientAsync(client, stopping);
                lock (_handlersLock)
                {
                    _handlers.Add(handlerTask);
                }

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
                _logger.LogError(ex, "Error accepting DoT connection");
            }
        }

        Task[] pending;
        lock (_handlersLock)
        {
            pending = _handlers.ToArray();
        }

        if (pending.Length > 0)
        {
            _logger.LogInformation("DoT listener draining {N} connections…", pending.Length);
            await Task.WhenAll(pending).ConfigureAwait(false);
        }
    }

    private async Task HandleTlsClientAsync(TcpClient client, CancellationToken stopping)
    {
        try
        {
            using (client)
            {
                var effectiveClient = (IPEndPoint)client.Client.RemoteEndPoint!;
                var rawStream = client.GetStream();

                // Read PROXY Protocol header from plaintext stream BEFORE TLS handshake.
                // P1-2: Only parse PROXY headers from trusted senders.
                var ppMode = _listener.ProxyProtocol;
                var remoteIp = ((IPEndPoint)client.Client.RemoteEndPoint!).Address;
                if (ppMode != ProxyProtocolMode.None
                    && _listener.TrustedProxies.Count > 0
                    && !NetworkHelper.IsIpInCidrList(remoteIp, _listener.TrustedProxies))
                {
                    _logger.LogWarning(
                        "DoT: PROXY header from untrusted sender {Ip} ignored — using connection address",
                        remoteIp);
                    ppMode = ProxyProtocolMode.None;
                }

                if (ppMode != ProxyProtocolMode.None)
                {
                    try
                    {
                        var header = await ProxyProtocolParser
                            .ReadFromStreamAsync(rawStream, ppMode, _logger, stopping)
                            .ConfigureAwait(false);

                        if (header is not null)
                        {
                            effectiveClient = header.SourceEndPoint;
                            _logger.LogDebug(
                                "DoT PP: real client {C} (forwarder {F})",
                                effectiveClient, client.Client.RemoteEndPoint);
                        }
                    }
                    catch (ProxyProtocolException ex)
                    {
                        _logger.LogWarning(
                            "DoT PP error from {F}: {E} — connection closed",
                            client.Client.RemoteEndPoint, ex.Message);
                        return;
                    }
                }

                // TLS handshake proceeds on the same stream after the PROXY header.
                await using var ssl = new SslStream(rawStream, leaveInnerStreamOpen: false);
                await ssl.AuthenticateAsServerAsync(new SslServerAuthenticationOptions
                {
                    ServerCertificate = _certificate,
                    ClientCertificateRequired = false,
                    EnabledSslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13,
                    CertificateRevocationCheckMode = X509RevocationMode.NoCheck
                }, stopping).ConfigureAwait(false);

                var lenBuf = new byte[2];

                while (!stopping.IsCancellationRequested)
                {
                    var read = await ssl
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
                            "DoT {C}: invalid length {L} — closing", effectiveClient, len);
                        break;
                    }

                    var buf = ArrayPool<byte>.Shared.Rent(len);
                    try
                    {
                        var total = 0;
                        while (total < len)
                        {
                            read = await ssl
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
                                    await ssl.WriteAsync(pf.AsMemory(0, 2), stopping)
                                        .ConfigureAwait(false);
                                    await ssl.WriteAsync(data.AsMemory(0, dlen), stopping)
                                        .ConfigureAwait(false);
                                })
                            .ConfigureAwait(false);
                    }
                    finally { ArrayPool<byte>.Shared.Return(buf); }
                }
            clientDisconnected:;
            }
        }
        catch (OperationCanceledException) { }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Error handling DoT client");
        }
        finally
        {
            _connLimit.Release();
        }
    }

    public async ValueTask DisposeAsync()
    {
        _connLimit.Dispose();
        _certificate?.Dispose();
        await base.StopAsync(CancellationToken.None).ConfigureAwait(false);
    }
}