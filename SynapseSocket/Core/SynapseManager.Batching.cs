using System;
using System.Collections.Generic;
using CodeBoost.Performance;
using SynapseSocket.Connections;
using SynapseSocket.Transport;

namespace SynapseSocket.Core;

public sealed partial class SynapseManager
{
    /// <summary>
    /// Skips the connection scan when no one has batched a message since the last flush.
    /// </summary>
    private bool _hasPendingBatches;

    /// <summary>
    /// Copies a message into the connection's reliable or unreliable batch. The next <see cref="Poll"/>
    /// or <see cref="FlushBatches"/> sends it. A message that would overflow a batch sends that batch first.
    /// </summary>
    /// <param name="synapseConnection">The destination connection.</param>
    /// <param name="payload">A single application message. Its buffer may be reused on return.</param>
    /// <param name="isReliable">Whether the message needs reliable ordered delivery.</param>
    /// <returns>
    /// <see cref="SendResult.Queued"/> when buffered, or the usual <see cref="Send"/> result when a peer
    /// lacks support, a message needs its own packet, or the send throttle has too little queue space.
    /// A full reliable backlog refuses a new reliable batch.
    /// </returns>
    public SendResult SendBatched(SynapseConnection synapseConnection, ArraySegment<byte> payload, bool isReliable)
    {
        EnsureRunning();

        if (synapseConnection.IsTornDown || synapseConnection.IsClosing)
            throw new InvalidOperationException("Cannot send on a connection that has been closed.");

        int capacity = MaximumPayloadSize - synapseConnection.DataSessionTokenReservedSize;

        if (!synapseConnection.IsBatchingSupported || payload.Count > ushort.MaxValue || payload.Count > capacity - sizeof(ushort))
            return Send(synapseConnection, payload, isReliable);

        ref SendBatch batch = ref (isReliable ? ref synapseConnection.ReliableBatch : ref synapseConnection.UnreliableBatch);
        int length = payload.Count + sizeof(ushort);

        if (batch.Length + length > capacity)
            FlushBatch(synapseConnection, ref batch, isReliable);

        if (isReliable && batch.Length == 0 && synapseConnection.PendingReliableQueue.Count >= Config.Reliable.MaximumPendingPackets)
            return SendResult.Dropped;

        if (_isSendThrottleEnabled)
        {
            int reliableLength = synapseConnection.ReliableBatch.Length + (isReliable ? length : 0);
            int unreliableLength = synapseConnection.UnreliableBatch.Length + (isReliable ? 0 : length);

            if (!_transmissionEngine!.HasRoomForBatches(synapseConnection, reliableLength, unreliableLength))
                return Send(synapseConnection, payload, isReliable);
        }

        batch.Append(payload, capacity);
        _hasPendingBatches = true;
        RaisePacketSent(synapseConnection.RemoteEndPoint, payload, isReliable);

        return SendResult.Queued;
    }

    /// <summary>
    /// Submits pending application batches to the usual send path, including any configured throttle.
    /// Leaves receives, acknowledgements, timers and previously throttled packets for <see cref="Poll"/>.
    /// </summary>
    public void FlushBatches()
    {
        EnsureRunning();

        if (!_hasPendingBatches)
            return;

        _hasPendingBatches = false;
        IReadOnlyList<SynapseConnection> connections = Connections.Connections;

        for (int i = connections.Count - 1; i >= 0; i--)
        {
            if (i >= connections.Count || connections[i].IsTornDown)
                continue;

            try
            {
                FlushConnectionBatches(connections[i]);
            }
            catch (Exception unexpectedException)
            {
                _hasPendingBatches = true;
                UnhandledException?.Invoke(unexpectedException);
            }
        }
    }

    /// <summary>
    /// Submits both modes independently so each keeps its delivery guarantees.
    /// </summary>
    private void FlushConnectionBatches(SynapseConnection synapseConnection)
    {
        if (synapseConnection.ReliableBatch.Length > 0)
            FlushBatch(synapseConnection, ref synapseConnection.ReliableBatch, isReliable: true);

        if (synapseConnection.UnreliableBatch.Length > 0 && !synapseConnection.IsTornDown)
            FlushBatch(synapseConnection, ref synapseConnection.UnreliableBatch, isReliable: false);
    }

    /// <summary>
    /// Sends one detached packet. PacketSent already ran once for each accepted message.
    /// </summary>
    private void FlushBatch(SynapseConnection synapseConnection, ref SendBatch batch, bool isReliable)
    {
        ArraySegment<byte> payload = batch.Take(out bool isBatch);

        try
        {
            if (isReliable)
                _transmissionEngine!.SendReliableUnsegmented(synapseConnection, payload, isBatch);
            else
                _transmissionEngine!.SendUnreliableUnsegmented(synapseConnection, payload, isBatch);
        }
        finally
        {
            TrackedArrayPool<byte>.Return(payload.Array!, clearArray: false);
        }
    }
}
