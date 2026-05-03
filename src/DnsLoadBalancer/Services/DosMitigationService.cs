using System.Collections.Concurrent;
using System.Net;
using System.Threading.RateLimiting;
using DnsLoadBalancer.Configuration;
using Microsoft.Extensions.Options;

namespace DnsLoadBalancer.Services;

/// <summary>
/// Two independent rate-limiting layers, both using System.Threading.RateLimiting.
///
/// DISPOSAL: Both FixedWindowRateLimiter and TokenBucketRateLimiter implement
/// IAsyncDisposable. This service implements IAsyncDisposable and is registered
/// as a singleton — the DI container disposes it on host shutdown.
///
/// CONCURRENCY: ConcurrentDictionary.GetOrAdd is called from concurrent threads.
/// The factory delegate may execute more than once for the same key under race;
/// the losing instance is immediately disposed. This is safe because the rate
/// limiter is symmetric (all instances for the same key have identical config)
/// and losing construction is O(1).
/// </summary>
public sealed class DosMitigationService : IAsyncDisposable
{
    private readonly DnsSettings _settings;
    private readonly ILogger<DosMitigationService> _logger;

    private readonly ConcurrentDictionary<IPAddress, FixedWindowRateLimiter> _ipLimiters = new();
    private readonly ConcurrentDictionary<IPAddress, long> _blockedUntilTicks = new();
    private readonly ConcurrentDictionary<string, TokenBucketRateLimiter> _ruleLimiters = new();

    // Sweep expired block entries to prevent unbounded dictionary growth.
    private readonly Timer _sweepTimer;

    private volatile bool _disposed;

    public DosMitigationService(
        IOptions<DnsSettings> settings,
        ILogger<DosMitigationService> logger)
    {
        _settings = settings.Value;
        _logger = logger;
        _sweepTimer = new Timer(
            _ => SweepExpiredBlocks(),
            state: null,
            dueTime: TimeSpan.FromMinutes(1),
            period: TimeSpan.FromMinutes(1));
    }

    /// <summary>
    /// Returns true if the query is permitted; false if it must be blocked.
    /// Evaluates the per-IP dynamic block first (cheapest path), then the
    /// optional per-rule QPS limit.
    /// </summary>
    public bool IsAllowed(IPAddress clientIp, string? ruleName = null)
    {
        if (_settings.Global.DynamicBlocking?.Enabled == true &&
            !CheckDynamicBlock(clientIp))
        {
            return false;
        }

        if (ruleName is null)
        {
            return true;
        }

        var rule = _settings.Rules.Find(r => r.Name == ruleName);
        if (rule?.QpsLimit is null)
        {
            return true;
        }

        var limiter = _ruleLimiters.GetOrAdd(ruleName, _ =>
            new TokenBucketRateLimiter(new TokenBucketRateLimiterOptions
            {
                TokenLimit = rule.QpsLimit.Value,
                ReplenishmentPeriod = TimeSpan.FromSeconds(1),
                TokensPerPeriod = rule.QpsLimit.Value,
                AutoReplenishment = true,
                QueueLimit = 0,
                QueueProcessingOrder = QueueProcessingOrder.OldestFirst
            }));

        using var lease = limiter.AttemptAcquire(1);
        if (lease.IsAcquired)
        {
            return true;
        }

        _logger.LogWarning("QPS limit reached for rule {Rule}", ruleName);
        return false;
    }

    /// <summary>True if the IP is in the active penalty box.</summary>
    public bool IsInPenaltyBox(IPAddress ip)
        => _blockedUntilTicks.TryGetValue(ip, out var ticks)
           && ticks > DateTime.UtcNow.Ticks;

    private bool CheckDynamicBlock(IPAddress clientIp)
    {
        var now = DateTime.UtcNow;

        if (_blockedUntilTicks.TryGetValue(clientIp, out var until)
            && until > now.Ticks)
        {
            return false;
        }

        var limiter = _ipLimiters.GetOrAdd(clientIp, _ =>
            new FixedWindowRateLimiter(new FixedWindowRateLimiterOptions
            {
                PermitLimit = _settings.Global.DynamicBlocking!.QueryThreshold,
                Window = TimeSpan.FromSeconds(1),
                QueueLimit = 0,
                QueueProcessingOrder = QueueProcessingOrder.OldestFirst,
                AutoReplenishment = true
            }));

        using var lease = limiter.AttemptAcquire(1);
        if (lease.IsAcquired)
        {
            return true;
        }

        var expiry = now
            .AddMinutes(_settings.Global.DynamicBlocking!.BlockDurationMinutes)
            .Ticks;
        _blockedUntilTicks[clientIp] = expiry;
        _logger.LogCritical(
            "Dynamic block triggered for {Ip} until {Until}",
            clientIp, new DateTime(expiry, DateTimeKind.Utc));
        return false;
    }

    private void SweepExpiredBlocks()
    {
        var nowTicks = DateTime.UtcNow.Ticks;
        foreach (var (ip, ticks) in _blockedUntilTicks)
        {
            if (ticks <= nowTicks)
            {
                _blockedUntilTicks.TryRemove(ip, out _);
            }
        }
    }

    public async ValueTask DisposeAsync()
    {
        if (_disposed)
        {
            return;
        }

        _disposed = true;

        await _sweepTimer.DisposeAsync().ConfigureAwait(false);

        foreach (var limiter in _ipLimiters.Values)
        {
            await limiter.DisposeAsync().ConfigureAwait(false);
        }

        foreach (var limiter in _ruleLimiters.Values)
        {
            await limiter.DisposeAsync().ConfigureAwait(false);
        }
    }
}