using System.Net;
using System.Net.Http;
using System.Reflection;
using System.Security.Authentication;
using DnsLoadBalancer.Configuration;
using DnsLoadBalancer.Services;
using DnsLoadBalancer.Services.Upstream;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Xunit;

namespace DnsLoadBalancer.Tests;

public class ProgramTests
{
    [Fact]
    public async Task ServiceRegistration_RegistersCoreServicesAndHttpClient()
    {
        var settings = new DnsSettings
        {
            Global = new GlobalSettings
            {
                DefaultTimeoutMilliseconds = 1500
            },
            Pools =
            [
                new PoolSettings
                {
                    Name = "default",
                    Upstreams =
                    [
                        new UpstreamSettings
                        {
                            Name = "udp",
                            Address = "127.0.0.1",
                            Protocol = "UDP",
                            Port = 53
                        }
                    ]
                }
            ]
        };

        var services = new ServiceCollection();
        services.AddSingleton(Options.Create(settings));
        services.AddHttpClient("doh", c => {
                c.DefaultRequestVersion = HttpVersion.Version20;
                c.DefaultVersionPolicy = HttpVersionPolicy.RequestVersionOrHigher;
                c.DefaultRequestHeaders.Add("Accept", "application/dns-message");
                c.Timeout = TimeSpan.FromMilliseconds(settings.Global.DefaultTimeoutMilliseconds);
            })
            .ConfigurePrimaryHttpMessageHandler(() => new SocketsHttpHandler
            {
                EnableMultipleHttp2Connections = false,
                PooledConnectionIdleTimeout = TimeSpan.FromSeconds(90),
                PooledConnectionLifetime = TimeSpan.FromMinutes(5),
                SslOptions = new System.Net.Security.SslClientAuthenticationOptions
                {
                    EnabledSslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13
                }
            });
        services.AddSingleton<DosMitigationService>();
        services.AddSingleton<ILoadBalancer, LoadBalancer>();
        services.AddSingleton<DnsProcessor>();

        var provider = services.BuildServiceProvider();

        await using (provider)
        {
            Assert.NotNull(provider.GetRequiredService<ILoadBalancer>());
            Assert.NotNull(provider.GetRequiredService<DnsProcessor>());
            Assert.NotNull(provider.GetRequiredService<DosMitigationService>());
            Assert.NotNull(provider.GetRequiredService<IHttpClientFactory>());
        }
    }

    [Fact]
    public async Task LoadBalancer_BuildsResolversForUdpTcpAndDoh()
    {
        var settings = new DnsSettings
        {
            Pools =
            [
                new PoolSettings
                {
                    Name = "default",
                    Upstreams =
                    [
                        new UpstreamSettings
                        {
                            Name = "udp",
                            Address = "127.0.0.1",
                            Port = 53,
                            Protocol = "UDP"
                        },
                        new UpstreamSettings
                        {
                            Name = "tcp",
                            Address = "127.0.0.1",
                            Port = 53,
                            Protocol = "TCP"
                        },
                        new UpstreamSettings
                        {
                            Name = "doh",
                            Address = "https://dns.example.test/dns-query",
                            Protocol = "HTTPS"
                        }
                    ]
                }
            ]
        };

        var services = new ServiceCollection();
        services.AddSingleton(Options.Create(settings));
        services.AddLogging();
        services.AddHttpClient("doh");
        services.AddSingleton<DosMitigationService>();
        services.AddSingleton<ILoadBalancer, LoadBalancer>();
        services.AddSingleton<DnsProcessor>();

        var provider = services.BuildServiceProvider();
        await using (provider)
        {
            var loadBalancer = provider.GetRequiredService<ILoadBalancer>();
            var resolvers = GetResolverMap(loadBalancer);

            Assert.Equal(3, resolvers.Count);
            Assert.IsType<UdpTcpUpstreamResolver>(resolvers["udp"]);
            Assert.IsType<UdpTcpUpstreamResolver>(resolvers["tcp"]);
            Assert.IsType<DohUpstreamResolver>(resolvers["doh"]);
        }
    }

    [Fact]
    public async Task LoadBalancer_BuildsResiliencePipelinePerUpstream()
    {
        var settings = new DnsSettings
        {
            Pools =
            [
                new PoolSettings
                {
                    Name = "default",
                    Upstreams =
                    [
                        new UpstreamSettings
                        {
                            Name = "udp",
                            Address = "127.0.0.1",
                            Port = 53,
                            Protocol = "UDP"
                        },
                        new UpstreamSettings
                        {
                            Name = "doh",
                            Address = "https://dns.example.test/dns-query",
                            Protocol = "HTTPS"
                        }
                    ]
                }
            ]
        };

        var services = new ServiceCollection();
        services.AddSingleton(Options.Create(settings));
        services.AddLogging();
        services.AddHttpClient("doh");
        services.AddSingleton<DosMitigationService>();
        services.AddSingleton<ILoadBalancer, LoadBalancer>();

        var provider = services.BuildServiceProvider();
        await using (provider)
        {
            var loadBalancer = provider.GetRequiredService<ILoadBalancer>();
            var pipelines = GetPipelineMap(loadBalancer);

            Assert.Equal(2, pipelines.Count);
            Assert.Contains("udp", pipelines.Keys);
            Assert.Contains("doh", pipelines.Keys);
        }
    }

    private static Dictionary<string, IUpstreamResolver> GetResolverMap(ILoadBalancer loadBalancer)
    {
        var field = loadBalancer.GetType()
            .GetField("_resolvers", BindingFlags.NonPublic | BindingFlags.Instance);

        Assert.NotNull(field);

        return (Dictionary<string, IUpstreamResolver>)field!.GetValue(loadBalancer)!;
    }

    private static Dictionary<string, object> GetPipelineMap(ILoadBalancer loadBalancer)
    {
        var field = loadBalancer.GetType()
            .GetField("_pipelines", BindingFlags.NonPublic | BindingFlags.Instance);

        Assert.NotNull(field);

        var value = field!.GetValue(loadBalancer);
        Assert.NotNull(value);

        var dictionary = (System.Collections.IDictionary)value!;
        var result = new Dictionary<string, object>(StringComparer.Ordinal);

        foreach (System.Collections.DictionaryEntry entry in dictionary)
        {
            result[(string)entry.Key] = entry.Value!;
        }

        return result;
    }
}
