using System.Net;
using System.Reflection;
using ARSoft.Tools.Net.Dns;
using BenchmarkDotNet.Attributes;

namespace DnsLoadBalancer.Benchmarks;

/// <summary>
/// Measures the cost of DNS wire-format parsing and encoding — the first and last
/// step of every query handled by both DnsLoadBalancer and dnsdist.
///
/// dnsdist context
/// ---------------
/// dnsdist is written in C++ and uses its own zero-copy packet buffer (DNSPacketWriter /
/// PacketBuffer).  Its parse path is ~50–150 ns for a minimal A-record query on modern
/// hardware.  Encoding is similarly cheap because dnsdist mutates the packet in place
/// rather than constructing a new object.
///
/// DnsLoadBalancer uses ARSoft.Tools.Net which builds a full object graph on parse and
/// serialises it back to bytes on encode.  These benchmarks establish the baseline cost
/// so that it can be compared with the dnsdist figures produced by dnsperf / flamethrower
/// (see BENCHMARKS.md).
/// </summary>
[MemoryDiagnoser]
[SimpleJob]
public class DnsMessageBenchmarks
{
    // Minimal A-record query: example.com IN A
    // Bytes: txid=0x0001, flags=0x0100 (RD), qdcount=1, then QNAME+QTYPE+QCLASS
    private static readonly byte[] QueryWire =
    [
        0x00, 0x01,                                         // Transaction ID
        0x01, 0x00,                                         // Flags: RD=1
        0x00, 0x01,                                         // QDCOUNT = 1
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00,                // AN/NS/AR = 0
        0x07, 0x65, 0x78, 0x61, 0x6d, 0x70, 0x6c, 0x65,   // \x07example
        0x03, 0x63, 0x6f, 0x6d,                            // \x03com
        0x00,                                               // root label
        0x00, 0x01,                                         // QTYPE  = A
        0x00, 0x01,                                         // QCLASS = IN
    ];

    // Reflect the private ARSoft Encode() method once at startup — the same approach
    // used by DnsProcessor.DnsMessageEncoding.
    private static readonly MethodInfo EncodeMethod = typeof(DnsMessage)
        .GetMethods(BindingFlags.Instance | BindingFlags.NonPublic)
        .Single(m => m.Name == "Encode"
            && m.GetParameters().Length == 0
            && m.ReturnType == typeof(DnsRawPackage));

    private DnsMessage _query = null!;
    private DnsMessage _response = null!;

    [GlobalSetup]
    public void Setup()
    {
        _query = DnsMessage.Parse(QueryWire)!;

        _response = new DnsMessage
        {
            TransactionID = _query.TransactionID,
            IsQuery = false,
            ReturnCode = ReturnCode.NoError,
            OperationCode = _query.OperationCode,
        };
        _response.Questions.Add(_query.Questions[0]);
        _response.AnswerRecords.Add(
            new ARecord(_query.Questions[0].Name, 300, IPAddress.Parse("93.184.216.34")));
    }

    [Benchmark(Description = "Parse minimal A-query wire bytes")]
    public DnsMessage? Parse() => DnsMessage.Parse(QueryWire);

    [Benchmark(Description = "Encode A-response to wire bytes")]
    public byte[] Encode()
    {
        var raw = (DnsRawPackage)EncodeMethod.Invoke(_response, null)!;
        var seg = raw.ToArraySegment(includeLengthHeader: false);
        var data = new byte[seg.Count];
        Buffer.BlockCopy(seg.Array!, seg.Offset, data, 0, seg.Count);
        return data;
    }

    [Benchmark(Description = "Parse then encode (round-trip)")]
    public byte[] RoundTrip()
    {
        var msg = DnsMessage.Parse(QueryWire)!;
        var raw = (DnsRawPackage)EncodeMethod.Invoke(msg, null)!;
        var seg = raw.ToArraySegment(includeLengthHeader: false);
        var data = new byte[seg.Count];
        Buffer.BlockCopy(seg.Array!, seg.Offset, data, 0, seg.Count);
        return data;
    }
}
