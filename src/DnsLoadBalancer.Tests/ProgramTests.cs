using System.Net;
using System.Reflection;
using System.Security.Authentication;
using ARSoft.Tools.Net;
using ARSoft.Tools.Net.Dns;
using DnsLoadBalancer.Configuration;
using DnsLoadBalancer.ProxyProtocol;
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

public class ForwardQueryBuilderTests
{
    [Fact]
    public void Build_ClonesQuestionAndEdnsOptions_WhenPresent()
    {
        var message = new DnsMessage
        {
            TransactionID = 100,
            IsQuery = true,
            IsRecursionDesired = true
        };
        message.Questions.Add(new DnsQuestion(DomainName.Parse("example.com"), RecordType.A, RecordClass.INet));

        var opt = new OptRecord
        {
            UdpPayloadSize = 1232,
            IsDnsSecOk = true,
            Version = 1
        };
        opt.Options.Add(new NsIdOption(new byte[] { 0x01, 0x02 }));
        opt.Options.Add(new PaddingOption(new byte[16]));
        message.AdditionalRecords.Add(opt);

        var forwarded = ForwardQueryBuilder.Build(message);

        Assert.NotEqual(message.TransactionID, forwarded.TransactionID);
        Assert.Equal(message.IsRecursionDesired, forwarded.IsRecursionDesired);
        Assert.Equal(message.OperationCode, forwarded.OperationCode);
        Assert.Single(forwarded.Questions);
        Assert.Equal(message.Questions[0].Name, forwarded.Questions[0].Name);
        Assert.Single(forwarded.AdditionalRecords);

        var forwardedOpt = Assert.IsType<OptRecord>(forwarded.AdditionalRecords[0]);
        Assert.Equal(opt.UdpPayloadSize, forwardedOpt.UdpPayloadSize);
        Assert.Equal(opt.IsDnsSecOk, forwardedOpt.IsDnsSecOk);
        Assert.Equal(opt.Version, forwardedOpt.Version);
        Assert.Equal(opt.Options.Count, forwardedOpt.Options.Count);
    }

    [Fact]
    public void Build_StripsEdnsClientSubnet_WhenRequested()
    {
        var message = new DnsMessage();
        message.Questions.Add(new DnsQuestion(DomainName.Parse("example.com"), RecordType.A, RecordClass.INet));

        var opt = new OptRecord();
        opt.Options.Add(new ClientSubnetOption(24, IPAddress.Parse("203.0.113.10")));
        opt.Options.Add(new NsIdOption(new byte[] { 0xAA }));
        message.AdditionalRecords.Add(opt);

        var forwarded = ForwardQueryBuilder.Build(message, stripEdnsClientSubnet: true);
        var forwardedOpt = Assert.IsType<OptRecord>(forwarded.AdditionalRecords[0]);

        Assert.DoesNotContain(forwardedOpt.Options, option => option is ClientSubnetOption);
        Assert.Contains(forwardedOpt.Options, option => option is NsIdOption);
    }
}

public class NetworkHelperTests
{
    [Fact]
    public void IsIpInCidr_MatchesExactIp_WhenNoPrefix()
    {
        var ip = IPAddress.Parse("192.0.2.10");

        Assert.True(NetworkHelper.IsIpInCidr(ip, "192.0.2.10"));
        Assert.False(NetworkHelper.IsIpInCidr(ip, "192.0.2.11"));
    }

    [Fact]
    public void IsIpInCidr_HandlesIpv4PrefixMatch()
    {
        var ip = IPAddress.Parse("192.168.10.25");

        Assert.True(NetworkHelper.IsIpInCidr(ip, "192.168.0.0/16"));
        Assert.False(NetworkHelper.IsIpInCidr(ip, "192.169.0.0/16"));
    }

    [Fact]
    public void IsIpInCidr_HandlesIpv6PrefixMatch()
    {
        var ip = IPAddress.Parse("2001:db8::1");

        Assert.True(NetworkHelper.IsIpInCidr(ip, "2001:db8::/32"));
        Assert.False(NetworkHelper.IsIpInCidr(ip, "2001:db9::/32"));
    }

    [Fact]
    public void EffectiveProxyMode_DowngradesWhenUntrusted()
    {
        var logger = NullLogger.Instance;
        var sender = IPAddress.Parse("203.0.113.5");
        var trusted = new List<string> { "192.168.0.0/16" };

        var mode = NetworkHelper.EffectiveProxyMode(
            ProxyProtocolMode.Required,
            sender,
            trusted,
            logger,
            "tcp");

        Assert.Equal(ProxyProtocolMode.None, mode);
    }

    [Fact]
    public void EffectiveProxyMode_RespectsTrustedList()
    {
        var logger = NullLogger.Instance;
        var sender = IPAddress.Parse("192.168.1.20");
        var trusted = new List<string> { "192.168.0.0/16" };

        var mode = NetworkHelper.EffectiveProxyMode(
            ProxyProtocolMode.Optional,
            sender,
            trusted,
            logger,
            "udp");

        Assert.Equal(ProxyProtocolMode.Optional, mode);
    }
}

public class SieveCacheTests
{
    [Fact]
    public void Set_EvictsUnvisitedEntry_WhenCapacityReached()
    {
        var cache = new SieveCache<int>(2);

        cache.Set("a", 1);
        cache.Set("b", 2);
        cache.Set("c", 3);

        Assert.Equal(2, cache.Count);
        Assert.False(cache.TryGet("a", out _));
        Assert.True(cache.TryGet("b", out _));
        Assert.True(cache.TryGet("c", out _));
    }

    [Fact]
    public void Set_GivesVisitedEntrySecondChance()
    {
        var cache = new SieveCache<int>(2);

        cache.Set("a", 1);
        cache.Set("b", 2);
        Assert.True(cache.TryGet("a", out _));
        cache.Set("c", 3);

        Assert.Equal(2, cache.Count);
        Assert.True(cache.TryGet("a", out _));
        Assert.False(cache.TryGet("b", out _));
        Assert.True(cache.TryGet("c", out _));
    }

    [Fact]
    public void TryRemove_UpdatesCountAndLookup()
    {
        var cache = new SieveCache<int>(2);

        cache.Set("a", 1);
        cache.Set("b", 2);

        Assert.True(cache.TryRemove("a"));
        Assert.Equal(1, cache.Count);
        Assert.False(cache.TryGet("a", out _));
        Assert.True(cache.TryGet("b", out _));
    }
}

public class DnsResponseCacheTests
{
    [Fact]
    public void Lookup_ReturnsNull_WhenDisabled()
    {
        var cache = new DnsResponseCache(enabled: false, maxSize: 10);

        var result = cache.Lookup("example.com", RecordType.A, 123);

        Assert.Null(result);
    }

    [Fact]
    public void Store_DoesNotCacheWhenNoAnswers()
    {
        var cache = new DnsResponseCache(enabled: true, maxSize: 10);
        var message = new DnsMessage
        {
            TransactionID = 1,
            IsQuery = false,
            ReturnCode = ReturnCode.NoError
        };
        message.Questions.Add(new DnsQuestion(DomainName.Parse("example.com"), RecordType.A, RecordClass.INet));

        cache.Store("example.com", RecordType.A, message);

        var result = cache.Lookup("example.com", RecordType.A, 99);
        Assert.Null(result);
    }

    [Fact]
    public void Lookup_ReturnsClonedMessageWithUpdatedTransactionId()
    {
        var cache = new DnsResponseCache(enabled: true, maxSize: 10);
        var message = new DnsMessage
        {
            TransactionID = 1,
            IsQuery = false,
            ReturnCode = ReturnCode.NoError
        };
        message.Questions.Add(new DnsQuestion(DomainName.Parse("example.com"), RecordType.A, RecordClass.INet));
        message.AnswerRecords.Add(new ARecord(DomainName.Parse("example.com"), 60, IPAddress.Loopback));

        cache.Store("example.com", RecordType.A, message);

        var result = cache.Lookup("example.com", RecordType.A, 555);

        Assert.NotNull(result);
        Assert.Equal((ushort)555, result!.TransactionID);
        Assert.NotSame(message, result);
    }
}
