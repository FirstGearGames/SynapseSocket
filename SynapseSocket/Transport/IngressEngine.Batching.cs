using System;
using System.Buffers.Binary;
using CodeBoost.Performance;
using SynapseSocket.Connections;

namespace SynapseSocket.Transport;

internal sealed partial class IngressEngine
{
    /// <summary>
    /// Dispatches a reliable sequence after ordering. The manager owns a single payload rental,
    /// while a shared batch rental stays here through the last callback.
    /// </summary>
    private void DeliverReliable(SynapseConnection synapseConnection, (ArraySegment<byte> Payload, bool IsBatch) packet, ushort sequence)
    {
        if (packet.Payload.Array is null)
        {
            RemoteSplitFailed?.Invoke(synapseConnection, sequence);
            return;
        }

        if (!packet.IsBatch)
        {
            PayloadDelivered?.Invoke(synapseConnection, packet.Payload, isReliable: true, isPayloadRented: true);
            return;
        }

        try
        {
            DeliverBatch(synapseConnection, packet.Payload, isReliable: true);
        }
        finally
        {
            TrackedArrayPool<byte>.Return(packet.Payload.Array!);
        }
    }

    /// <summary>
    /// Raises the existing receive event once per message, respecting the configured buffer lifetime.
    /// </summary>
    private void DeliverBatch(SynapseConnection synapseConnection, ArraySegment<byte> batch, bool isReliable)
    {
        while (batch.Count >= sizeof(ushort) && IsRunning && !synapseConnection.IsTornDown && !synapseConnection.IsClosing)
        {
            int length = BinaryPrimitives.ReadUInt16LittleEndian(batch.AsSpan());
            batch = batch.Slice(sizeof(ushort));

            // A zero-copy listener has access to the underlying array during its callback.
            if (length > batch.Count)
                return;

            if (_isReceivedPayloadCopyEnabled)
            {
                byte[] buffer = TrackedArrayPool<byte>.Rent(length);
                batch.AsSpan(0, length).CopyTo(buffer);
                PayloadDelivered?.Invoke(synapseConnection, new(buffer, 0, length), isReliable, isPayloadRented: true);
            }
            else
            {
                PayloadDelivered?.Invoke(synapseConnection, batch.Slice(0, length), isReliable, isPayloadRented: false);
            }

            batch = batch.Slice(length);
        }
    }

    /// <summary>
    /// Checks all lengths and requires at least two complete messages, including zero-byte messages.
    /// </summary>
    private static bool IsValidBatch(ReadOnlySpan<byte> batch)
    {
        int count = 0;

        while (batch.Length >= sizeof(ushort))
        {
            int length = sizeof(ushort) + BinaryPrimitives.ReadUInt16LittleEndian(batch);

            if (length > batch.Length)
                return false;

            batch = batch[length..];
            count++;
        }

        return count >= 2 && batch.IsEmpty;
    }
}
