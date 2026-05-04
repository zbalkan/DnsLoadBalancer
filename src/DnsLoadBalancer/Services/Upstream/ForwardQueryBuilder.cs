using ARSoft.Tools.Net.Dns;

namespace DnsLoadBalancer.Services.Upstream;

/// <summary>
/// Builds a sanitised outbound query from an inbound client query.
/// Fresh transaction ID prevents ID correlation; EDNS0 OPT record is forwarded
/// so upstreams honour the client's UDP payload size and DNSSEC OK (DO) bit.
/// </summary>
internal static class ForwardQueryBuilder
{
    internal static DnsMessage Build(DnsMessage original)
    {
        var fwd = new DnsMessage
        {
            TransactionID       = (ushort)Random.Shared.Next(1, 65536),
            IsQuery             = true,
            IsRecursionDesired  = original.IsRecursionDesired,
            OperationCode       = original.OperationCode
        };
        fwd.Questions.AddRange(original.Questions);

        var opt = original.AdditionalRecords.OfType<OptRecord>().FirstOrDefault();
        if (opt is not null)
        {
            // Reconstruct the OPT record preserving ALL EDNS0 options (ECS, Cookies,
            // NSID, CHAIN, etc.) — RFC 5625 §7 forbids silently dropping unknown options.
            var forwardOpt = new OptRecord
            {
                UdpPayloadSize = opt.UdpPayloadSize,
                IsDnsSecOk     = opt.IsDnsSecOk,
                Version        = opt.Version
            };
            foreach (var ednsOption in opt.Options)
                forwardOpt.Options.Add(ednsOption);
            fwd.AdditionalRecords.Add(forwardOpt);
        }

        return fwd;
    }
}
