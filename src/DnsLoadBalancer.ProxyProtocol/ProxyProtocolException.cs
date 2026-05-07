namespace DnsLoadBalancer.ProxyProtocol;

/// <summary>
/// Thrown by <see cref="ProxyProtocolParser"/> when an inbound PROXY Protocol v2
/// header is malformed, truncated, or required but absent.
/// </summary>
/// <remarks>
/// Callers should catch this exception, log it as a warning, and close the TCP
/// connection or discard the UDP datagram. The exception must not be surfaced to the
/// downstream client as an application-level error response because the PROXY header
/// is a transport-layer concern invisible to the client.
/// </remarks>
public sealed class ProxyProtocolException : Exception
{
    /// <summary>
    /// Initialises a new <see cref="ProxyProtocolException"/> with a descriptive message.
    /// </summary>
    public ProxyProtocolException(string message) : base(message) { }

    /// <summary>
    /// Initialises a new <see cref="ProxyProtocolException"/> wrapping an inner exception.
    /// </summary>
    public ProxyProtocolException(string message, Exception innerException)
        : base(message, innerException) { }
}
