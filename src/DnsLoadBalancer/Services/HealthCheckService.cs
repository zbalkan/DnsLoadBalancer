using System.Net;
using ARSoft.Tools.Net;
using ARSoft.Tools.Net.Dns;
using DnsLoadBalancer.Configuration;
using Microsoft.Extensions.Options;

namespace DnsLoadBalancer.Services;

/// <summary>
/// Background service that periodically probes each upstream and updates
/// its health status through the ILoadBalancer abstraction.
///
/// ARSoft USAGE:
///   DnsClient.ResolveAsync is used for DNS-type health checks. ARSoft v4
///   accepts DomainName.Parse() for the query name. The client is constructed
///   once per probe call (not pooled) because health checks are infrequent
///   and the probe must reflect the current reachability of the endpoint,
///   not a cached connection state.
///
/// CONFIGUREAWAIT(false): Applied to every await.
/// </summary>
public sealed class HealthCheckService : BackgroundService
{
    private readonly DnsSettings _settings;
    private readonly ILogger<HealthCheckService> _logger;
    private readonly ILoadBalancer _loadBalancer;

    public HealthCheckService(
        IOptions<DnsSettings> settings,
        ILogger<HealthCheckService> logger,
        ILoadBalancer loadBalancer)
    {
        _settings = settings.Value;
        _logger = logger;
        _loadBalancer = loadBalancer;
    }

    protected override async Task ExecuteAsync(CancellationToken stopping)
    {
        _logger.LogInformation("Health check service started.");

        while (!stopping.IsCancellationRequested)
        {
            foreach (var pool in _settings.Pools)
            {
                foreach (var upstream in pool.Upstreams)
                {
                    if (upstream.HealthCheck is null)
                    {
                        continue;
                    }

                    var healthy = await CheckHealthAsync(upstream, stopping)
                        .ConfigureAwait(false);

                    if (healthy != upstream.IsHealthy)
                    {
                        _logger.LogWarning(
                            "Upstream {Up} health → {Status}",
                            upstream.Name, healthy ? "Healthy" : "Unhealthy");

                        _loadBalancer.UpdateUpstreamStatus(upstream.Name, healthy);
                    }
                }
            }

            await Task.Delay(
                    TimeSpan.FromSeconds(_settings.Global.HealthCheckIntervalSeconds),
                    stopping)
                .ConfigureAwait(false);
        }
    }

    private async Task<bool> CheckHealthAsync(
        UpstreamSettings upstream, CancellationToken stopping)
    {
        try
        {
            if (upstream.HealthCheck!.Type.Equals(
                    "DNS", StringComparison.OrdinalIgnoreCase))
            {
                // ARSoft DnsClient for the probe; separate instance per call
                // so health checks don't share state with production traffic.
                if (!TryGetUpstreamIpAddress(upstream.Address, out var upstreamIp))
                {
                    return false;
                }

                var client = new DnsClient(upstreamIp!, 2000);
                var name = DomainName.Parse(upstream.HealthCheck.Domain);

                var response = await client
                    .ResolveAsync(name, RecordType.A, RecordClass.INet, token: stopping)
                    .ConfigureAwait(false);

                return response is not null
                    && response.ReturnCode == ReturnCode.NoError;
            }
            return true;
        }
        catch (OperationCanceledException) { throw; }
        catch { return false; }
    }

    private static bool TryGetUpstreamIpAddress(string address, out IPAddress? ipAddress)
    {
        if (IPAddress.TryParse(address, out ipAddress))
        {
            return true;
        }

        if (Uri.TryCreate(address, UriKind.Absolute, out var uri)
            && !string.IsNullOrWhiteSpace(uri.Host)
            && IPAddress.TryParse(uri.Host, out ipAddress))
        {
            return true;
        }

        ipAddress = IPAddress.None;
        return false;
    }
}