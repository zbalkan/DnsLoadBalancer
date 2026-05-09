using Microsoft.Extensions.Hosting.Systemd;

namespace DnsLoadBalancer.Services;

/// <summary>
/// Sends periodic WATCHDOG=1 sd_notify heartbeats so systemd can detect a frozen process.
///
/// systemd integration:
///   Only active when WATCHDOG_USEC is set in the environment (systemd sets it when
///   WatchdogSec= is configured in the unit file). When not running under systemd, or when
///   WatchdogSec= is absent, this service exits immediately and imposes no overhead.
///
///   Heartbeat interval = WATCHDOG_USEC / 2, as recommended by sd_notify(3): "it is
///   recommended to send the watchdog notification at half the configured time."
///
/// Example unit snippet:
///   [Service]
///   WatchdogSec=30
///   Restart=on-failure
/// </summary>
internal sealed class SystemdWatchdogService : BackgroundService
{
    private readonly ISystemdNotifier _notifier;
    private readonly ILogger<SystemdWatchdogService> _logger;

    public SystemdWatchdogService(
        ISystemdNotifier notifier,
        ILogger<SystemdWatchdogService> logger)
    {
        _notifier = notifier;
        _logger = logger;
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        if (!_notifier.IsEnabled)
            return;

        var interval = GetWatchdogInterval();
        if (interval == TimeSpan.Zero)
            return;

        _logger.LogDebug(
            "Systemd watchdog heartbeat active (interval {Interval})", interval);

        while (!stoppingToken.IsCancellationRequested)
        {
            _notifier.Notify(ServiceState.Watchdog);
            await Task.Delay(interval, stoppingToken).ConfigureAwait(false);
        }
    }

    // Read WATCHDOG_USEC set by systemd and return half that value.
    // Returns TimeSpan.Zero when the variable is absent or zero (watchdog not configured).
    private static TimeSpan GetWatchdogInterval()
    {
        var raw = Environment.GetEnvironmentVariable("WATCHDOG_USEC");
        if (raw is null || !ulong.TryParse(raw, out var usec) || usec == 0)
            return TimeSpan.Zero;

        return TimeSpan.FromMicroseconds(usec / 2.0);
    }
}
