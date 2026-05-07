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
/// RISE / FALL THRESHOLDS:
///   A healthy upstream is marked down only after FallThreshold consecutive
///   failures. A down upstream is re-enabled only after RiseThreshold
///   consecutive successes. This prevents flapping caused by single transient
///   probe failures or recoveries.
///
/// CONFIGUREAWAIT(false): Applied to every await.
/// </summary>
public sealed class HealthCheckService : BackgroundService
{
    private readonly DnsSettings _settings;
    private readonly ILogger<HealthCheckService> _logger;
    private readonly ILoadBalancer _loadBalancer;

    // Per-upstream consecutive counters; reset whenever the direction changes.
    private readonly Dictionary<string, int> _consecutiveSuccesses = new();
    private readonly Dictionary<string, int> _consecutiveFailures = new();

    public HealthCheckService(
        IOptions<DnsSettings> settings,
        ILogger<HealthCheckService> logger,
        ILoadBalancer loadBalancer)
    {
        _settings = settings.Value;
        _logger = logger;
        _loadBalancer = loadBalancer;

        foreach (var pool in _settings.Pools)
            foreach (var upstream in pool.Upstreams)
            {
                _consecutiveSuccesses[upstream.Name] = 0;
                _consecutiveFailures[upstream.Name] = 0;
            }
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
                        continue;

                    var healthy = await CheckHealthAsync(upstream, stopping)
                        .ConfigureAwait(false);

                    UpdateThresholds(upstream, healthy);
                }
            }

            await Task.Delay(
                    TimeSpan.FromSeconds(_settings.Global.HealthCheckIntervalSeconds),
                    stopping)
                .ConfigureAwait(false);
        }
    }

    private void UpdateThresholds(UpstreamSettings upstream, bool probeSucceeded)
    {
        var rise = upstream.HealthCheck!.RiseThreshold;
        var fall = upstream.HealthCheck.FallThreshold;

        if (probeSucceeded)
        {
            _consecutiveFailures[upstream.Name] = 0;
            var successes = ++_consecutiveSuccesses[upstream.Name];

            if (!upstream.IsHealthy && successes >= rise)
            {
                _logger.LogWarning(
                    "Upstream {Up} health → Healthy (after {N} consecutive successes)",
                    upstream.Name, successes);
                _loadBalancer.UpdateUpstreamStatus(upstream.Name, true);
                _consecutiveSuccesses[upstream.Name] = 0;
            }
        }
        else
        {
            _consecutiveSuccesses[upstream.Name] = 0;
            var failures = ++_consecutiveFailures[upstream.Name];

            if (upstream.IsHealthy && failures >= fall)
            {
                _logger.LogWarning(
                    "Upstream {Up} health → Unhealthy (after {N} consecutive failures)",
                    upstream.Name, failures);
                _loadBalancer.UpdateUpstreamStatus(upstream.Name, false);
                _consecutiveFailures[upstream.Name] = 0;
            }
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
                if (!TryGetUpstreamIpAddress(upstream.Address, out var upstreamIp))
                    return false;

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
            return true;

        if (Uri.TryCreate(address, UriKind.Absolute, out var uri)
            && !string.IsNullOrWhiteSpace(uri.Host)
            && IPAddress.TryParse(uri.Host, out ipAddress))
            return true;

        ipAddress = IPAddress.None;
        return false;
    }
}
