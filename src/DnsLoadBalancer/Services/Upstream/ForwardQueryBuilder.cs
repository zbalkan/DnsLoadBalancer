using ARSoft.Tools.Net.Dns;

namespace DnsLoadBalancer.Services.Upstream;

/// <summary>
/// Builds a sanitised outbound query from an inbound client query.
/// Fresh transaction ID prevents ID correlation; EDNS0 OPT record is forwarded
/// so upstreams honour the client's UDP payload size and DNSSEC OK (DO) bit.
/// </summary>
internal static class ForwardQueryBuilder
{
    // EDNS Client Subnet option code (RFC 7871).
    private const int EdnsClientSubnetCode = 8;

    internal static DnsMessage Build(DnsMessage original, bool stripEdnsClientSubnet = false)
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
            // Reconstruct the OPT record preserving ALL EDNS0 options (RFC 5625 §7).
            // When stripEdnsClientSubnet is true, option 8 (ECS) is dropped for privacy.
            var forwardOpt = new OptRecord
            {
                UdpPayloadSize = opt.UdpPayloadSize,
                IsDnsSecOk     = opt.IsDnsSecOk,
                Version        = opt.Version
            };
            foreach (var ednsOption in opt.Options)
            {
                if (stripEdnsClientSubnet && (int)ednsOption.Code == EdnsClientSubnetCode)
                    continue;
                forwardOpt.Options.Add(ednsOption);
            }
            fwd.AdditionalRecords.Add(forwardOpt);
        }

        return fwd;
    }
}
