using System.Diagnostics;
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
/// EDNS0 / UDP SIZE CAP (RFC 5625 §4.3):
///   When isUdp=true the response is capped to the client's advertised EDNS0
///   UdpPayloadSize (or 512 bytes for non-EDNS0 clients per RFC 1035 §3.2.1).
///   If the encoded response exceeds that limit, answer and authority records are
///   cleared, TC=1 is set, and the minimal response is sent so the client knows
///   to retry over TCP.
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
        Func<byte[], int, Task> sendResponseAsync,
        bool isUdp = false)
    {
        var sw = Stopwatch.StartNew();
        DnsMessage? query = null;

        try
        {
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
                var responseData = GetResponseBytes(query, response, isUdp);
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

    // RFC 5625 §4.3 / RFC 1035 §3.2.1: cap UDP responses to the client's
    // advertised EDNS0 payload size (512 bytes if no OPT record present).
    // On the normal (non-truncating) path encoding happens exactly once.
    // The second EncodeToArray is only reached when truncation is actually needed.
    private byte[] GetResponseBytes(DnsMessage query, DnsMessage response, bool isUdp)
    {
        var encoded = DnsMessageEncoding.EncodeToArray(response);
        if (!isUdp) return encoded;

        var limit = query.AdditionalRecords.OfType<OptRecord>()
            .FirstOrDefault()?.UdpPayloadSize ?? 512;

        if (encoded.Length <= limit) return encoded;

        _logger.LogDebug(
            "Response {Bytes}B exceeds UDP limit {Limit}B — truncating (TC=1)",
            encoded.Length, limit);

        response.IsTruncated = true;
        response.AnswerRecords.Clear();
        response.AuthorityRecords.Clear();
        // Strip non-OPT additional records; preserve the OPT record so the client
        // sees consistent EDNS0 signalling in the truncated reply.
        response.AdditionalRecords.RemoveAll(r => r is not OptRecord);
        return DnsMessageEncoding.EncodeToArray(response);
    }

}
