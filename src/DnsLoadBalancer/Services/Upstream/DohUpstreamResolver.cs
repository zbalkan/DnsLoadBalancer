using System.Net;
using System.Net.Http.Headers;
using ARSoft.Tools.Net.Dns;
using static DnsLoadBalancer.Services.DnsProcessor;

namespace DnsLoadBalancer.Services.Upstream;

/// <summary>
/// DoH upstream resolver (RFC 8484, HTTP POST, application/dns-message).
///
/// HTTP/2 multiplexing is provided by the named IHttpClientFactory client
/// configured in Program.cs with SocketsHttpHandler. One TLS connection is
/// shared across all concurrent DNS queries to the same endpoint.
///
/// EDNS0: The OPT record from the original query is propagated in the forward
/// query via ARSoft's OptRecord so the upstream knows the client's UDP payload
/// size and DO bit preference. For DoH this affects the response payload format
/// returned by the upstream (some resolvers omit DNSSEC records unless DO=1).
///
/// X-FORWARDED-FOR: When forwardClientIp is true, the real client IP is sent
/// in the X-Forwarded-For header. This is the HTTP-layer equivalent of PROXY
/// Protocol for DoH upstreams. Enterprise DoH endpoints (Cloudflare Gateway,
/// Quad9 Enterprise, internal dnsdist-fronted resolvers) accept this header
/// for per-client logging and rate limiting.
///
/// CONFIGUREAWAIT(false): Applied to every await. This resolver is called from
/// both ASP.NET-hosted (DoH listener) and plain BackgroundService contexts.
/// </summary>
public sealed class DohUpstreamResolver : IUpstreamResolver
{
    private readonly IHttpClientFactory _factory;
    private readonly string _url;
    private readonly bool _forwardClientIp;
    private readonly ILogger _logger;

    public DohUpstreamResolver(
        IHttpClientFactory factory,
        string url,
        bool forwardClientIp,
        ILogger logger)
    {
        _factory = factory;
        _url = url;
        _forwardClientIp = forwardClientIp;
        _logger = logger;
    }

    public async Task<DnsMessage?> ResolveAsync(
        DnsMessage query, IPEndPoint originalClient, CancellationToken ct)
    {
        var fwd = BuildForwardQuery(query, originalClient);
        var wire = DnsMessageEncoding.EncodeToArray(fwd);

        var client = _factory.CreateClient("doh");
        using var request = new HttpRequestMessage(HttpMethod.Post, _url)
        {
            Content = new ByteArrayContent(wire)
        };
        request.Content.Headers.ContentType =
            new MediaTypeHeaderValue("application/dns-message");

        if (_forwardClientIp)
        {
            request.Headers.TryAddWithoutValidation(
                "X-Forwarded-For", originalClient.Address.ToString());
        }

        try
        {
            using var response = await client
                .SendAsync(request, HttpCompletionOption.ResponseContentRead, ct)
                .ConfigureAwait(false);

            response.EnsureSuccessStatusCode();

            var data = await response.Content
                .ReadAsByteArrayAsync(ct)
                .ConfigureAwait(false);

            var answer = DnsMessage.Parse(data);
            if (answer is null)
            {
                return null;
            }

            if (answer.TransactionID != fwd.TransactionID)
            {
                _logger.LogWarning(
                    "DoH upstream {Url} returned mismatched TxID — discarded", _url);
                return null;
            }

            return answer;
        }
        catch (OperationCanceledException) { throw; }
        catch (Exception ex)
        {
            _logger.LogWarning(ex, "DoH upstream {Url} failed", _url);
            return null;
        }
    }

    private static DnsMessage BuildForwardQuery(DnsMessage original, IPEndPoint client)
    {
        var fwd = new DnsMessage
        {
            TransactionID = (ushort)Random.Shared.Next(1, 65536),
            IsQuery = true,
            IsRecursionDesired = original.IsRecursionDesired,
            OperationCode = original.OperationCode
        };
        fwd.Questions.AddRange(original.Questions);

        // Propagate EDNS0 OPT record so the upstream resolver respects
        // the client's UdpPayload size and DNSSEC OK (DO) preference.
        var opt = original.AdditionalRecords.OfType<OptRecord>().FirstOrDefault();
        if (opt is not null)
        {
            fwd.AdditionalRecords.Add(new OptRecord
            {
                UdpPayloadSize = opt.UdpPayloadSize,
                IsDnsSecOk = opt.IsDnsSecOk,
                Version = opt.Version
            });
        }

        return fwd;
    }
}