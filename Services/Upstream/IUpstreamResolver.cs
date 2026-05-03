using System.Net;
using ARSoft.Tools.Net.Dns;

namespace DnsLoadBalancer.Services.Upstream;

/// <summary>
/// Resolves a DNS query against one upstream server.
/// Each implementation encapsulates one transport protocol.
/// The <paramref name="originalClient"/> parameter carries the true client
/// endpoint so that PROXY Protocol upstreams receive the correct source identity.
/// </summary>
public interface IUpstreamResolver
{
    Task<DnsMessage?> ResolveAsync(
        DnsMessage query,
        IPEndPoint originalClient,
        CancellationToken ct = default);
}