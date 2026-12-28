using System;
namespace SynapseSocket.Core.Configuration;

/// <summary>
/// Configuration for payload segmentation on both the reliable and unreliable channels.
/// </summary>
public sealed class SegmentConfig
{
    /// <summary>
    /// Enables reliable segmentation: payloads that exceed the MTU are automatically split into
    /// reliable segments and reassembled on the receiver. Set to false to disable; oversized
    /// reliable sends will throw.
    /// </summary>
    public bool ReliableEnabled = true;

    /// <summary>
    /// Controls how unreliable payloads that exceed the MTU are handled.
    /// Defaults to <see cref="UnreliableSegmentMode.SegmentUnreliable"/>.
    /// </summary>
    public UnreliableSegmentMode UnreliableMode = UnreliableSegmentMode.SegmentUnreliable;

    /// <summary>
    /// Maximum number of segments per message on send and receive. A rejected reliable split throws and sends a reliable fault marker when it fits.
    /// Set to <see cref="DisabledMaximumSegments"/> (0) to disable the check (allows up to the protocol maximum of 255 segments).
    /// Payloads that declare more segments than this limit are treated as a protocol violation.
    /// </summary>
    public uint MaximumSegments = 0;

    /// <summary>
    /// Maximum number of simultaneous in-progress segment assemblies per connection.
    /// A segment that would open one more evicts the oldest incomplete unreliable assembly, or is dropped when every open assembly is reliable; the sender resends a dropped reliable segment. Set to <see cref="DisabledMaximumConcurrentAssembliesPerConnection"/> (0) to disable the limit.
    /// Default is 16.
    /// </summary>
    public uint MaximumConcurrentAssembliesPerConnection = 16;

    /// <summary>
    /// How long (in milliseconds) an incomplete segment assembly is kept before being evicted.
    /// Set to <see cref="DisabledAssemblyTimeoutMilliseconds"/> (0) to disable eviction.
    /// </summary>
    public uint AssemblyTimeoutMilliseconds = 5000;

    /// <summary>
    /// Sentinel value: pass as <see cref="AssemblyTimeoutMilliseconds"/> to disable assembly timeout eviction.
    /// </summary>
    public const uint DisabledAssemblyTimeoutMilliseconds = 0;
    /// <summary>
    /// The former name of <see cref="DisabledAssemblyTimeoutMilliseconds"/>.
    /// </summary>
    [Obsolete("DisabledAssemblyTimeout was renamed to DisabledAssemblyTimeoutMilliseconds; use DisabledAssemblyTimeoutMilliseconds instead.")]
    public const uint DisabledAssemblyTimeout = DisabledAssemblyTimeoutMilliseconds;

    /// <summary>
    /// Sentinel value: pass as <see cref="MaximumSegments"/> to disable the segment count check, allowing up to the protocol maximum of 255 segments.
    /// </summary>
    public const uint DisabledMaximumSegments = 0;

    /// <summary>
    /// Sentinel value: pass as <see cref="MaximumConcurrentAssembliesPerConnection"/> to disable the concurrent assembly limit.
    /// </summary>
    public const uint DisabledMaximumConcurrentAssembliesPerConnection = 0;
}
