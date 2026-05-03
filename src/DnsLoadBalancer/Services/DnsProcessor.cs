using System.Diagnostics;
using System.Reflection;
using System.Net;
using ARSoft.Tools.Net.Dns;

namespace DnsLoadBalancer.Services;

/// <summary>
/// Parses inbound DNS wire bytes, dispatches to the load balancer, encodes and
/// returns the response.
///
/// BUFFER OFFSET:
///   UDP datagrams may carry a PROXY Protocol header before the DNS payload.
///   The listener peels the header and passes the DNS start offset; this method
///   slices the buffer accordingly without copying.
///
/// EDNS0:
///   ARSoft's DnsMessage.Parse reconstructs the full message including the OPT
///   record in AdditionalRecords. The load balancer and upstream resolvers
///   propagate the OPT record on forward queries and echo it on synthetic
///   responses (REFUSED, NXDOMAIN) so EDNS-aware clients receive consistent
///   UDP payload size signalling.
///
/// CONFIGUREAWAIT(false): Applied to every await.
/// </summary>
public sealed class DnsProcessor
{
    private readonly ILoadBalancer _loadBalancer;
    private readonly ILogger<DnsProcessor> _logger;

    public DnsProcessor(ILoadBalancer loadBalancer, ILogger<DnsProcessor> logger)
    {
        _loadBalancer = loadBalancer;
        _logger = logger;
    }

    public async Task ProcessQueryAsync(
        byte[] buffer,
        int offset,
        int length,
        IPEndPoint remoteEndPoint,
        Func<byte[], int, Task> sendResponseAsync)
    {
        var sw = Stopwatch.StartNew();
        DnsMessage? query = null;

        try
        {
            // ARSoft DnsMessage.Parse accepts a byte array.
            // Slice to avoid a copy on the fast path when offset == 0.
            var wire = offset == 0
                ? buffer[..length]
                : buffer[offset..(offset + length)];

            query = DnsMessage.Parse(wire);
            if (query is null)
            {
                _logger.LogWarning("Unparseable DNS message from {Ep}", remoteEndPoint);
                return;
            }

            var question = query.Questions.Count > 0 ? query.Questions[0] : null;
            _logger.LogInformation(
                "Query: {Ep} → {Domain} ({Type})",
                remoteEndPoint, question?.Name, question?.RecordType);

            var response = await _loadBalancer
                .ForwardQueryAsync(query, remoteEndPoint)
                .ConfigureAwait(false);

            if (response is not null)
            {
                var responseData = DnsMessageEncoding.EncodeToArray(response);
                await sendResponseAsync(responseData, responseData.Length)
                    .ConfigureAwait(false);

                sw.Stop();
                _logger.LogInformation(
                    "Response: {Ep} ← {Domain} | {Status} | {Ms}ms",
                    remoteEndPoint, question?.Name, response.ReturnCode,
                    sw.ElapsedMilliseconds);
            }
        }
        catch (OperationCanceledException) { /* orderly shutdown */ }
        catch (Exception ex)
        {
            sw.Stop();
            _logger.LogError(ex,
                "Failed processing query from {Ep} | {Domain} | {Ms}ms",
                remoteEndPoint,
                query?.Questions.Count > 0 ? query.Questions[0].Name.ToString() : "?",
                sw.ElapsedMilliseconds);
        }
    }

    internal static class DnsMessageEncoding
    {
        private static readonly MethodInfo EncodeMethod = typeof(DnsMessage)
            .GetMethods(BindingFlags.Instance | BindingFlags.NonPublic)
            .Single(m => m.Name == "Encode"
                && m.GetParameters().Length == 0
                && m.ReturnType == typeof(DnsRawPackage));

        public static byte[] EncodeToArray(DnsMessage message)
        {
            var raw = (DnsRawPackage)EncodeMethod.Invoke(message, null)!;
            var segment = raw.ToArraySegment(includeLengthHeader: false);
            if (segment.Array is null || segment.Count == 0)
            {
                return Array.Empty<byte>();
            }

            var data = new byte[segment.Count];
            Buffer.BlockCopy(segment.Array, segment.Offset, data, 0, segment.Count);
            return data;
        }
    }
}
