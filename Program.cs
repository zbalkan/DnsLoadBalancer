using System.Net;
using System.Net.Security;
using System.Security.Authentication;
using DnsLoadBalancer.Configuration;
using DnsLoadBalancer.Services;
using Microsoft.Extensions.Options;
using Serilog;
using Serilog.Events;
using YamlDotNet.Serialization;
using YamlDotNet.Serialization.NamingConventions;

namespace DnsLoadBalancer;

public sealed class Program
{
    public static async Task<int> Main(string[] args)
    {
        Log.Logger = new LoggerConfiguration()
            .MinimumLevel.Information()
            .MinimumLevel.Override("Microsoft", LogEventLevel.Warning)
            .Enrich.FromLogContext()
            .Enrich.WithThreadId()
            .Enrich.WithProcessId()
            .WriteTo.Console(
                outputTemplate:
                "[{Timestamp:HH:mm:ss} {Level:u3}] {Message:lj}{NewLine}{Exception}")
            .WriteTo.File(
                "logs/dns-lb-.log",
                rollingInterval: RollingInterval.Day,
                retainedFileCountLimit: 30)
            .CreateLogger();

        try
        {
            Log.Information("Starting DnsLoadBalancer…");

            var host = Host.CreateDefaultBuilder(args)
                .UseSerilog()
                .ConfigureServices((_, services) => {
                    // ── Config ────────────────────────────────────────────
                    if (!File.Exists("appsettings.yaml"))
                    {
                        Log.Fatal("appsettings.yaml not found.");
                        throw new FileNotFoundException("appsettings.yaml");
                    }

                    var yaml = File.ReadAllText("appsettings.yaml");
                    var deserializer = new DeserializerBuilder()
                        .WithNamingConvention(CamelCaseNamingConvention.Instance)
                        .IgnoreUnmatchedProperties()
                        .Build();
                    var settings = deserializer.Deserialize<DnsSettings>(yaml);
                    services.AddSingleton(Options.Create(settings));

                    // ── DoH HttpClient (HTTP/2 multiplexed) ───────────────
                    services.AddHttpClient("doh", c => {
                        c.DefaultRequestVersion = HttpVersion.Version20;
                        c.DefaultVersionPolicy = HttpVersionPolicy.RequestVersionOrHigher;
                        c.DefaultRequestHeaders.Add("Accept", "application/dns-message");
                        c.Timeout = TimeSpan.FromMilliseconds(
                            settings.Global.DefaultTimeoutMilliseconds);
                    })
                    .ConfigurePrimaryHttpMessageHandler(() => new SocketsHttpHandler
                    {
                        // One shared TLS connection per upstream DoH endpoint.
                        EnableMultipleHttp2Connections = false,
                        PooledConnectionIdleTimeout = TimeSpan.FromSeconds(90),
                        PooledConnectionLifetime = TimeSpan.FromMinutes(5),
                        SslOptions = new SslClientAuthenticationOptions
                        {
                            EnabledSslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13
                        }
                    });

                    // ── Core services ─────────────────────────────────────
                    // DosMitigationService is IAsyncDisposable; DI disposes it on shutdown.
                    services.AddSingleton<DosMitigationService>();
                    services.AddSingleton<ILoadBalancer, LoadBalancer>();
                    services.AddSingleton<DnsProcessor>();
                    services.AddHostedService<HealthCheckService>();

                    // ── Listeners ─────────────────────────────────────────
                    foreach (var listener in settings.Listeners)
                    {
                        var cap = listener; // capture — do not close over loop variable

                        switch (cap.Type.ToUpperInvariant())
                        {
                            case "UDP":
                                services.AddSingleton<IHostedService>(sp =>
                                    new UdpListenerService(
                                        sp.GetRequiredService<IOptions<DnsSettings>>(),
                                        sp.GetRequiredService<DnsProcessor>(),
                                        sp.GetRequiredService<ILogger<UdpListenerService>>(),
                                        cap));
                                break;

                            case "TCP":
                                services.AddSingleton<IHostedService>(sp =>
                                    new TcpListenerService(
                                        sp.GetRequiredService<IOptions<DnsSettings>>(),
                                        sp.GetRequiredService<DnsProcessor>(),
                                        sp.GetRequiredService<ILogger<TcpListenerService>>(),
                                        cap));
                                break;

                            case "TLS":
                                services.AddSingleton<IHostedService>(sp =>
                                    new TlsListenerService(
                                        sp.GetRequiredService<IOptions<DnsSettings>>(),
                                        sp.GetRequiredService<DnsProcessor>(),
                                        sp.GetRequiredService<ILogger<TlsListenerService>>(),
                                        cap));
                                break;

                            case "HTTPS":
                                services.AddSingleton<IHostedService>(sp =>
                                    new DohListenerService(
                                        sp.GetRequiredService<IOptions<DnsSettings>>(),
                                        sp.GetRequiredService<DnsProcessor>(),
                                        sp.GetRequiredService<ILogger<DohListenerService>>(),
                                        cap));
                                break;

                            case "QUIC":
#pragma warning disable CA1416
                                services.AddSingleton<IHostedService>(sp =>
                                    new DoqListenerService(
                                        sp.GetRequiredService<IOptions<DnsSettings>>(),
                                        sp.GetRequiredService<DnsProcessor>(),
                                        sp.GetRequiredService<ILogger<DoqListenerService>>(),
                                        cap));
#pragma warning restore CA1416
                                break;

                            default:
                                Log.Warning("Unknown listener type {Type} — skipped", cap.Type);
                                break;
                        }
                    }
                })
                .Build();

            await host.RunAsync().ConfigureAwait(false);
            return 0;
        }
        catch (Exception ex)
        {
            Log.Fatal(ex, "Host terminated unexpectedly");
            return 1;
        }
        finally
        {
            await Log.CloseAndFlushAsync().ConfigureAwait(false);
        }
    }
}