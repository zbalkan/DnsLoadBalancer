using System.Net;
using ARSoft.Tools.Net.Dns;

namespace DnsLoadBalancer.Services;

public interface ILoadBalancer
{
    /// <param name="query">The inbound DNS query.</param>
    /// <param name="clientEndPoint">
    /// The REAL client endpoint — already restored from any inbound PROXY Protocol
    /// header by the listener. This value is what all policy, rate-limiting, and
    /// logging decisions operate on throughout the forwarding pipeline.
    /// </param>
    Task<DnsMessage?> ForwardQueryAsync(DnsMessage query, IPEndPoint clientEndPoint);

    void UpdateUpstreamStatus(string name, bool isHealthy);
}