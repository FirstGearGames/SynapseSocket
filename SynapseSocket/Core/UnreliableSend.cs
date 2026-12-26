using System;
using SynapseSocket.Connections;

namespace SynapseSocket.Core;

/// <summary>
/// One datagram for <see cref="SynapseManager.TrySendParallel"/>. The caller owns the payload until the call returns.
/// </summary>
public struct UnreliableSend
{
    /// <summary>
    /// Destination on the sending manager.
    /// </summary>
    public readonly SynapseConnection Connection;
    /// <summary>
    /// Application bytes without a transport header.
    /// </summary>
    public readonly ArraySegment<byte> Payload;
    /// <summary>
    /// Gets the exception for this datagram, or <see langword="null"/> if the socket accepted all its bytes.
    /// </summary>
    /// <remarks>
    /// Read this only after <see cref="SynapseManager.TrySendParallel"/> returns <see langword="true"/>.
    /// A rejected group leaves earlier results unchanged.
    /// </remarks>
    public Exception? Failure { get; internal set; }

    /// <summary>
    /// Describe an unreliable send without copying the payload.
    /// </summary>
    /// <param name="synapseConnection">The connected peer on the sending manager.</param>
    /// <param name="payload">The application bytes to send. The caller retains ownership.</param>
    public UnreliableSend(SynapseConnection synapseConnection, ArraySegment<byte> payload)
    {
        Connection = synapseConnection;
        Payload = payload;
        Failure = null;
    }
}
