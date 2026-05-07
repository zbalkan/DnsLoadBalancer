namespace DnsLoadBalancer.ProxyProtocol;

/// <summary>
/// Controls how a listener handles inbound HAProxy PROXY Protocol v2 headers.
/// </summary>
/// <remarks>
/// <para>
/// PROXY Protocol v2 is a binary framing protocol that a load balancer or proxy
/// prepends to each TCP connection or UDP datagram before the application payload.
/// It carries the original client endpoint (IP address + port) so that the receiving
/// server can apply per-client logging, rate-limiting, and access-control decisions
/// even when the connection was relayed through one or more forwarding tiers.
/// </para>
/// <para>
/// Selecting a mode:
/// </para>
/// <list type="bullet">
///   <item>
///     <term><see cref="None"/></term>
///     <description>
///       The listener is reached directly by clients. No forwarding tier is present.
///       Raw TCP/UDP connection addresses are used throughout.
///     </description>
///   </item>
///   <item>
///     <term><see cref="Optional"/></term>
///     <description>
///       Both proxied clients (which carry the header) and direct clients (which
///       do not — e.g. health-check probes from the load balancer itself) reach
///       this listener. The parser peeks at the opening bytes: if the 12-byte
///       signature is present the header is parsed; otherwise the raw connection
///       address is used.
///       <para>
///         <b>Stream limitation:</b> in Optional mode, <see cref="ProxyProtocolParser.ReadFromStreamAsync"/>
///         must read the fixed 16-byte preamble before it can determine whether the
///         signature is present. If the signature is absent those bytes are consumed
///         from the stream and cannot be put back. Callers that need true optional
///         peek behaviour should wrap the stream in a buffering layer before calling
///         the parser.
///       </para>
///     </description>
///   </item>
///   <item>
///     <term><see cref="Required"/></term>
///     <description>
///       The listener is exclusively reached through a trusted forwarding tier.
///       Any connection or datagram that does not begin with a valid PROXY Protocol
///       v2 header is rejected immediately with a <see cref="ProxyProtocolException"/>.
///     </description>
///   </item>
/// </list>
/// <para>
///   <b>Security:</b> pair <see cref="Optional"/> or <see cref="Required"/> with a
///   <c>TrustedProxies</c> CIDR allow-list to prevent untrusted clients from injecting
///   spoofed PROXY headers and impersonating arbitrary source addresses.
/// </para>
/// </remarks>
public enum ProxyProtocolMode
{
    /// <summary>
    /// Never attempt to parse PROXY Protocol headers.
    /// The raw TCP/UDP connection address is used throughout.
    /// </summary>
    None,

    /// <summary>
    /// Parse the PROXY Protocol v2 header when the 12-byte signature is present;
    /// fall back to the raw connection address when it is absent.
    /// Use when both direct clients and proxied clients reach this listener.
    /// See remarks on <see cref="ProxyProtocolMode"/> for the stream-consumption
    /// limitation that applies in this mode.
    /// </summary>
    Optional,

    /// <summary>
    /// Reject any connection or datagram that does not begin with a valid
    /// PROXY Protocol v2 header. A <see cref="ProxyProtocolException"/> is thrown
    /// and the connection should be closed by the caller.
    /// Use when the listener is exclusively reached through a trusted forwarding tier.
    /// </summary>
    Required
}
