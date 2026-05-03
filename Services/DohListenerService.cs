using System.Net;
using DnsLoadBalancer.Configuration;
using Microsoft.Extensions.Options;

namespace DnsLoadBalancer.Services;

public class DohListenerService : BackgroundService
{
    private readonly DnsProcessor _processor;
    private readonly ILogger<DohListenerService> _logger;
    private readonly ListenerSettings _listenerSettings;
    private readonly int _maxDnsMessageSize;
    private Microsoft.AspNetCore.Builder.WebApplication? _webHost;
    
    public DohListenerService(
        IOptions<DnsSettings> settings,
        DnsProcessor processor,
        ILogger<DohListenerService> logger,
        ListenerSettings listenerSettings)
    {
        _processor = processor;
        _logger = logger;
        _listenerSettings = listenerSettings;
        _maxDnsMessageSize = settings.Value.Global.MaxDnsMessageSizeBytes;
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        var builder = WebApplication.CreateBuilder();
        builder.WebHost.UseKestrel(opts => {
            opts.Listen(IPAddress.Parse(_listenerSettings.Address), _listenerSettings.Port, listenOpts => {
                if (!string.IsNullOrEmpty(_listenerSettings.CertificatePath))
                {
                    listenOpts.UseHttps(
                        _listenerSettings.CertificatePath,
                        _listenerSettings.CertificatePassword);
                }
            });
        });
        builder.Services.AddSingleton(_processor);
        builder.Services.AddSingleton(_logger);

        var app = builder.Build();
        app.Run(HandleDohRequestAsync);
        _webHost = app;

        _logger.LogInformation("DoH Listener started on {Address}:{Port}",
            _listenerSettings.Address, _listenerSettings.Port);

        await _webHost.StartAsync(stoppingToken).ConfigureAwait(false);
    }

    private async Task HandleDohRequestAsync(HttpContext context)
    {
        byte[]? buffer = null;

        if (context.Request.Method == "GET")
        {
            var dnsParam = context.Request.Query["dns"];
            if (string.IsNullOrEmpty(dnsParam))
            {
                context.Response.StatusCode = 400;
                return;
            }

            // Fix M2: the original code decoded the base64 string before checking its
            // length.  A large base64 value caused an unchecked allocation before any
            // query parsing.  Reject oversized values at the string level first.
            // Base64url encodes 3 bytes into 4 chars; _maxDnsMessageSize * 4/3 + 4 is
            // the maximum legitimate base64 length for that message size.
            var maxBase64Length = (_maxDnsMessageSize * 4 / 3) + 4;
            var raw = dnsParam.ToString();
            if (raw.Length > maxBase64Length)
            {
                _logger.LogWarning("DoH GET from {RemoteIp} rejected: dns= parameter length {Len} exceeds limit {Max}",
                    context.Connection.RemoteIpAddress, raw.Length, maxBase64Length);
                context.Response.StatusCode = 413;
                return;
            }

            try
            {
                buffer = Convert.FromBase64String(raw.Replace('-', '+').Replace('_', '/'));
            }
            catch (FormatException)
            {
                context.Response.StatusCode = 400;
                return;
            }
        }
        else if (context.Request.Method == "POST"
                 && context.Request.ContentType == "application/dns-message")
        {
            // Fix M2: cap POST body size before reading into memory.
            if (context.Request.ContentLength > _maxDnsMessageSize)
            {
                _logger.LogWarning("DoH POST from {RemoteIp} rejected: Content-Length {Len} exceeds limit {Max}",
                    context.Connection.RemoteIpAddress, context.Request.ContentLength, _maxDnsMessageSize);
                context.Response.StatusCode = 413;
                return;
            }

            using var ms = new MemoryStream();
            await context.Request.Body.CopyToAsync(ms).ConfigureAwait(false);

            if (ms.Length > _maxDnsMessageSize)
            {
                context.Response.StatusCode = 413;
                return;
            }

            buffer = ms.ToArray();
        }
        else
        {
            context.Response.StatusCode = 400;
            return;
        }

        await ProcessDnsBufferAsync(context, buffer).ConfigureAwait(false);
    }

    private async Task ProcessDnsBufferAsync(HttpContext context, byte[] buffer)
    {
        var remoteEp = context.Connection.RemoteIpAddress != null
            ? new IPEndPoint(context.Connection.RemoteIpAddress, context.Connection.RemotePort)
            : new IPEndPoint(IPAddress.Any, 0);

        await _processor.ProcessQueryAsync(
            buffer,
            0,
            buffer.Length,
            remoteEp,
            async (respData, respLen) => {
                context.Response.ContentType = "application/dns-message";
                context.Response.ContentLength = respLen;
                var b = new ReadOnlyMemory<byte>(respData, 0, respLen);
                await context.Response.Body.WriteAsync(b, CancellationToken.None).ConfigureAwait(false);
            });
    }

    public override async Task StopAsync(CancellationToken cancellationToken)
    {
        if (_webHost != null)
        {
            await _webHost.StopAsync(cancellationToken).ConfigureAwait(false);
        }

        await base.StopAsync(cancellationToken).ConfigureAwait(false);
    }
}