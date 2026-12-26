using System;
using System.Collections.Generic;
using SynapseSocket.Connections;

namespace SynapseSocket.Core;

public sealed partial class SynapseManager
{
    /// <summary>
    /// Gets whether this running manager can currently accept parallel sends.
    /// </summary>
    /// <remarks>
    /// This requires a positive <see cref="Configuration.SynapseConfig.AdditionalSendThreads"/> setting, an unconnected
    /// socket and no pending message batches, send throttle, packet transform or simulated network conditions.
    /// <see cref="TrySendParallel"/> also checks each destination and payload before sending anything.
    /// </remarks>
    public bool CanSendParallel => IsRunning && !_hasPendingBatches && _transmissionEngine!.CanSendParallel;

    /// <summary>
    /// Limits a single <see cref="TrySendParallel"/> call to 384 separate datagrams.
    /// </summary>
    public const int MaximumParallelSends = 384;

    /// <summary>
    /// Submits unreliable datagrams on the poll thread with help from the thread pool and waits for completion.
    /// </summary>
    /// <param name="sends">
    /// Two through <see cref="MaximumParallelSends"/> requests for connected peers on this manager.
    /// Each payload must fit in one datagram. Keep the span and payloads unchanged until the call returns.
    /// </param>
    /// <returns>
    /// Returns <see langword="false"/> without attempting any sends if the group is ineligible. The caller can then use
    /// <see cref="Send"/> for each entry. A <see langword="true"/> result means the group was processed.
    /// Check each <see cref="UnreliableSend.Failure"/> before retrying to avoid duplicating successful datagrams.
    /// </returns>
    /// <remarks>
    /// Call this on the thread that drives <see cref="Poll"/>. Each peer keeps its submission order even when
    /// destinations are interleaved. UDP can still lose or reorder packets. Each datagram goes out separately
    /// without waiting for another poll. After all socket calls finish, the caller raises <see cref="PacketSent"/>
    /// for successful sends in input order.
    /// </remarks>
    public bool TrySendParallel(Span<UnreliableSend> sends)
    {
        if (sends.Length is < 2 or > MaximumParallelSends || !CanSendParallel)
            return false;

        IReadOnlyList<SynapseConnection> connections = Connections.Connections;
        foreach (ref readonly UnreliableSend send in sends)
        {
            SynapseConnection synapseConnection = send.Connection;
            if (synapseConnection is not { State: ConnectionState.Connected, IsClosing: false, IsTornDown: false }
                || (uint)synapseConnection.ConnectionsIndex >= (uint)connections.Count
                || !ReferenceEquals(connections[synapseConnection.ConnectionsIndex], synapseConnection)
                || send.Payload.Count > MaximumPayloadSize - synapseConnection.DataSessionTokenReservedSize)
                return false;
        }

        _transmissionEngine!.SendParallel(sends);

        if (PacketSent is null)
            return true;

        // A handler may stop the manager. Keep every peer alive until its completion has been published.
        _pollDepth++;
        try
        {
            foreach (ref readonly UnreliableSend send in sends)
            {
                if (send.Failure is null)
                    RaisePacketSent(send.Connection.RemoteEndPoint, send.Payload, isReliable: false);
            }
        }
        finally
        {
            _pollDepth--;
            if (_pollDepth == 0 && !IsRunning)
                ReleaseTornDownConnections();
        }

        return true;
    }
}
