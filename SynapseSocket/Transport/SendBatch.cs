using System;
using System.Buffers.Binary;
using CodeBoost.Performance;

namespace SynapseSocket.Transport;

/// <summary>
/// Holds at most one datagram of messages for a connection and delivery mode.
/// </summary>
internal struct SendBatch
{
    /// <summary>
    /// Bytes occupied by the messages and their lengths.
    /// </summary>
    internal int Length { get; private set; }
    /// <summary>
    /// Storage rented on the first append and returned at flush or teardown.
    /// </summary>
    private byte[]? _buffer;

    /// <summary>
    /// Copies a message into the available space so the caller can immediately reuse its payload.
    /// </summary>
    internal void Append(ArraySegment<byte> payload, int capacity)
    {
        _buffer ??= TrackedArrayPool<byte>.Rent(capacity);
        BinaryPrimitives.WriteUInt16LittleEndian(_buffer.AsSpan(Length), (ushort)payload.Count);
        Length += sizeof(ushort);
        payload.AsSpan().CopyTo(_buffer.AsSpan(Length));
        Length += payload.Count;
    }

    /// <summary>
    /// Transfers the rental to the sender before a transform or other callback can reenter.
    /// A single message can use its ordinary header and omit the length.
    /// </summary>
    internal ArraySegment<byte> Take(out bool isBatch)
    {
        byte[] buffer = _buffer!;
        int length = Length;
        this = default;
        isBatch = length != sizeof(ushort) + BinaryPrimitives.ReadUInt16LittleEndian(buffer);

        return isBatch ? new(buffer, 0, length) : new(buffer, sizeof(ushort), length - sizeof(ushort));
    }

    /// <summary>
    /// Discards an unsent batch when its session ends.
    /// </summary>
    internal void Clear()
    {
        if (_buffer is not null)
            TrackedArrayPool<byte>.Return(_buffer, clearArray: false);

        this = default;
    }
}
