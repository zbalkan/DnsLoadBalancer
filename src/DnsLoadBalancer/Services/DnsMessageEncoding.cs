using System.Reflection;
using ARSoft.Tools.Net.Dns;

namespace DnsLoadBalancer.Services;

/// <summary>
/// Encodes an ARSoft <see cref="DnsMessage"/> to raw wire bytes.
/// ARSoft's Encode() is internal; we reach it once via reflection and cache the handle.
/// </summary>
internal static class DnsMessageEncoding
{
    private static readonly MethodInfo EncodeMethod = typeof(DnsMessage)
        .GetMethods(BindingFlags.Instance | BindingFlags.NonPublic)
        .Single(m => m.Name == "Encode"
            && m.GetParameters().Length == 0
            && m.ReturnType == typeof(DnsRawPackage));

    internal static byte[] EncodeToArray(DnsMessage message)
    {
        var raw = (DnsRawPackage)EncodeMethod.Invoke(message, null)!;
        var segment = raw.ToArraySegment(includeLengthHeader: false);
        if (segment.Array is null || segment.Count == 0)
            return Array.Empty<byte>();

        var data = new byte[segment.Count];
        Buffer.BlockCopy(segment.Array, segment.Offset, data, 0, segment.Count);
        return data;
    }
}
