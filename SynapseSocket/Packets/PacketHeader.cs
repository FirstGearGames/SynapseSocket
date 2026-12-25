using System;
using System.Runtime.CompilerServices;

namespace SynapseSocket.Packets;

/// <summary>
/// Wire-format header helpers for Synapse packets.
/// Layout:
///   [0]      : PacketType (1 byte)
///   [1..2]   : Sequence number (UInt16, little-endian), only for <see cref="PacketType.Reliable"/>, <see cref="PacketType.ReliableBatch"/>, <see cref="PacketType.Ack"/>, <see cref="PacketType.ReliableSegmented"/>
///   [3..4]   : Segment Id (UInt16), only for <see cref="PacketType.Segmented"/> and <see cref="PacketType.ReliableSegmented"/>
///   [5]      : Segment Index (Byte), only for <see cref="PacketType.Segmented"/> and <see cref="PacketType.ReliableSegmented"/>
///   [6]      : Segment Count (Byte), only for <see cref="PacketType.Segmented"/> and <see cref="PacketType.ReliableSegmented"/>
///   [...]    : Payload
///   [last 4] : Session token, only for <see cref="PacketType.Disconnect"/>, <see cref="PacketType.KeepAlive"/>, <see cref="PacketType.Ack"/> and <see cref="PacketType.SegmentAck"/> between peers that both advertise <see cref="SessionTokenVersion"/>, and for every data packet between peers whose handshakes both set <see cref="DataSessionTokenFlag"/>
/// Explicit little-endian ordering is used for cross-platform consistency.
/// </summary>
public static class PacketHeader
{
    /// <summary>
    /// Size in bytes of the mandatory type field.
    /// </summary>
    public const int TypeSize = 1;

    /// <summary>
    /// The highest leading byte that belongs to a Synapse packet. A leading byte strictly greater than this is an
    /// external protocol piggybacking on the socket via <see cref="SynapseSocket.Core.SynapseManager.SendRaw"/>, which
    /// the engine routes to <see cref="SynapseSocket.Core.SynapseManager.UnknownPacketReceived"/> and leaves out of the
    /// packet transform. This is the single boundary every such check shares, so it moves with the enum rather than
    /// being hard-coded against whichever member happened to be last when a check was written.
    /// </summary>
    public const byte HighestPacketTypeByte = (byte)PacketType.ReliableBatch;

    /// <summary>
    /// Size in bytes of the reliable sequence field when present.
    /// </summary>
    public const int SequenceSize = 2;

    /// <summary>
    /// Size in bytes of the segmentation fields when present.
    /// </summary>
    public const int SegmentSize = 4;

    /// <summary>
    /// Maximum theoretical header size (all optional fields present).
    /// </summary>
    public const int MaximumHeaderSize = TypeSize + SequenceSize + SegmentSize;
    /// <summary>
    /// The former name of <see cref="MaximumHeaderSize"/>.
    /// </summary>
    [Obsolete("MaxHeaderSize was renamed to MaximumHeaderSize; use MaximumHeaderSize instead.")]
    public const int MaxHeaderSize = MaximumHeaderSize;

    /// <summary>
    /// Bytes of segment bitmap carried by a <see cref="PacketType.SegmentAck"/>: one bit per segment index, and a
    /// message may hold at most 255 segments.
    /// </summary>
    public const int SegmentAckBitmapSize = 32;

    /// <summary>
    /// Payload bytes carried by an ordinary <see cref="PacketType.Handshake"/>: a nonce, followed by the protocol version. The nonce
    /// opens with the sender's session token for the connection, the same in every handshake it sends on that connection, and ends
    /// in random bytes, so each handshake is still a fresh replay key.
    /// </summary>
    public const int HandshakeNonceSize = 8;

    /// <summary>
    /// Payload bytes carried by a handshake return-routability challenge and by the proof answering it:
    /// the peer's nonce echoed back, followed by an 8-byte token bound to the peer's address and a time bucket.
    /// <para>
    /// The payload length is what distinguishes the two forms on the wire, so no new packet type is needed and
    /// nothing is added to data packets. The initiator echoes a challenge while waiting for an answer.
    /// </para>
    /// </summary>
    public const int HandshakeChallengeSize = HandshakeNonceSize + 8;

    /// <summary>
    /// Size in bytes of the protocol version a handshake, a challenge or a proof ends with, after its nonce or its token.
    /// <para>
    /// A peer that predates the version sends none and ignores one it receives, because it reads only the leading nonce. It tells a
    /// challenge from a handshake by the exact length of a challenge without one, though, and would read a challenge carrying the version
    /// as a handshake. So a handshake always carries the version, and a challenge carries it only when the handshake it answers did.
    /// </para>
    /// </summary>
    public const int HandshakeVersionSize = 1;

    /// <summary>
    /// The initiator confirms the responder's nonce and its own session token, omitting the version.
    /// </summary>
    internal const int HandshakeAckSize = HandshakeNonceSize + SessionTokenSize;
    /// <summary>
    /// The responder appends the initiator's session token to its nonce before the version.
    /// </summary>
    internal const int HandshakeAnswerSize = HandshakeAckSize + HandshakeVersionSize;

    /// <summary>
    /// The base handshake version. This engine also sets <see cref="BatchingFlag"/> and adds <see cref="DataSessionTokenFlag"/> while
    /// <see cref="SynapseSocket.Core.Configuration.SecurityConfig.DataSessionTokenEnabled"/> is on. Version 1 and later carry session
    /// tokens: a peer whose handshake carries one of them ends every <see cref="PacketType.Disconnect"/>, <see cref="PacketType.KeepAlive"/>,
    /// <see cref="PacketType.Ack"/> and <see cref="PacketType.SegmentAck"/> it sends with the session token, when the handshake it accepted
    /// from its peer did too.
    /// </summary>
    public const byte SessionTokenVersion = 1;

    /// <summary>
    /// The bit a handshake sets in its protocol version when its sender has
    /// <see cref="SynapseSocket.Core.Configuration.SecurityConfig.DataSessionTokenEnabled"/> on, asking for the session token on data
    /// packets too. A connection's data packets carry the token only when the handshakes from both sides set it.
    /// <para>
    /// A peer that predates it reads the whole byte as the version, which the bit keeps at or above <see cref="SessionTokenVersion"/>, so
    /// that peer still takes part in session tokens and carries none on data packets, exactly as before.
    /// </para>
    /// </summary>
    public const byte DataSessionTokenFlag = 0x80;
    /// <summary>
    /// Indicates that the peer can unpack multiple messages from a data packet.
    /// </summary>
    internal const byte BatchingFlag = 0x40;
    /// <summary>
    /// Requests acknowledgement before the responder reports the connection to the application.
    /// </summary>
    internal const byte HandshakeAckFlag = 0x20;

    /// <summary>
    /// Size in bytes of the session token a control packet ends with between two peers that both advertise
    /// <see cref="SessionTokenVersion"/>, and a data packet between two peers whose handshakes both set <see cref="DataSessionTokenFlag"/>:
    /// the first bytes of the handshake nonce the packet's receiver sent, which only the real peer received. A source address can be
    /// forged, but a sender off the path never sees the token.
    /// </summary>
    public const int SessionTokenSize = 4;

    /// <summary>
    /// Computes the header size for a given packet type.
    /// </summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static int ComputeHeaderSize(PacketType type) => type switch
    {
        PacketType.Reliable          => TypeSize + SequenceSize,
        PacketType.ReliableBatch     => TypeSize + SequenceSize,
        PacketType.Ack               => TypeSize + SequenceSize,
        PacketType.SegmentAck        => TypeSize + SequenceSize,
        PacketType.Segmented         => TypeSize + SegmentSize,
        PacketType.ReliableSegmented => TypeSize + SequenceSize + SegmentSize,
        _                            => TypeSize
    };

    /// <summary>
    /// Writes a header into the supplied buffer starting at offset 0.
    /// Returns the number of bytes written.
    /// </summary>
    public static int Write(Span<byte> buffer, PacketType type, ushort sequence, ushort segmentId, byte segmentIndex, byte segmentCount)
    {
        int offset = 0;
        buffer[offset++] = (byte)type;

        if (type is PacketType.Reliable or PacketType.ReliableBatch or PacketType.Ack or PacketType.ReliableSegmented or PacketType.SegmentAck)
        {
            buffer[offset++] = (byte)(sequence & 0xFF);
            buffer[offset++] = (byte)((sequence >> 8) & 0xFF);
        }

        if (type == PacketType.Segmented || type == PacketType.ReliableSegmented)
        {
            buffer[offset++] = (byte)(segmentId & 0xFF);
            buffer[offset++] = (byte)((segmentId >> 8) & 0xFF);
            buffer[offset++] = segmentIndex;
            buffer[offset++] = segmentCount;
        }

        return offset;
    }

    /// <summary>
    /// Writes a header followed by <paramref name="payload"/> into <paramref name="destination"/>.
    /// Returns the total number of bytes written (header + payload).
    /// </summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static int BuildPacket(Span<byte> destination, PacketType type, ushort sequence, ushort segmentId, byte segmentIndex, byte segmentCount, ReadOnlySpan<byte> payload)
    {
        int headerSize = Write(destination, type, sequence, segmentId, segmentIndex, segmentCount);
        payload.CopyTo(destination[headerSize..]);
        return headerSize + payload.Length;
    }

    /// <summary>
    /// Reads a header from the supplied buffer without throwing.
    /// Returns false when the buffer is too small for the fields the declared type requires.
    /// </summary>
    /// <param name="buffer">The datagram bytes.</param>
    /// <param name="headerSize">On success, the number of bytes consumed by the header.</param>
    /// <param name="type">The declared packet type.</param>
    /// <param name="sequence">The sequence number, or 0 when the type carries none.</param>
    /// <param name="segmentId">The segment id, or 0 when the type carries none.</param>
    /// <param name="segmentIndex">The segment index, or 0 when the type carries none.</param>
    /// <param name="segmentCount">The segment count, or 0 when the type carries none.</param>
    /// <returns>True when the header parsed cleanly.</returns>
    /// <remarks>
    /// Deliberately returns a bool rather than throwing. This sits on the unauthenticated receive path, where a
    /// truncated header is something any peer can send for the price of a two-byte datagram; signalling that by
    /// throwing costs an allocation, a message string and two stack walks per packet, which is orders of magnitude
    /// more than the parse itself and is trivially floodable.
    /// </remarks>
    public static bool TryRead(ReadOnlySpan<byte> buffer, out int headerSize, out PacketType type, out ushort sequence, out ushort segmentId, out byte segmentIndex, out byte segmentCount)
    {
        headerSize = 0;
        type = PacketType.None;
        sequence = 0;
        segmentId = 0;
        segmentIndex = 0;
        segmentCount = 0;

        if (buffer.Length < TypeSize)
            return false;

        int offset = 0;
        type = (PacketType)buffer[offset++];

        if (type is PacketType.Reliable or PacketType.ReliableBatch or PacketType.Ack or PacketType.ReliableSegmented or PacketType.SegmentAck)
        {
            if (buffer.Length < offset + SequenceSize)
                return false;

            sequence = (ushort)(buffer[offset] | (buffer[offset + 1] << 8));
            offset += 2;
        }

        if (type == PacketType.Segmented || type == PacketType.ReliableSegmented)
        {
            if (buffer.Length < offset + SegmentSize)
                return false;

            segmentId = (ushort)(buffer[offset] | (buffer[offset + 1] << 8));
            segmentIndex = buffer[offset + 2];
            segmentCount = buffer[offset + 3];
            offset += 4;
        }

        headerSize = offset;
        return true;
    }

    /// <summary>
    /// Returns true when a handshake, challenge or proof payload ends in a protocol version that carries session tokens.
    /// </summary>
    /// <param name="payload">The handshake payload, after the type byte.</param>
    /// <returns>True when the sender advertises session tokens.</returns>
    internal static bool IsSessionTokenAdvertised(ReadOnlySpan<byte> payload) =>
        payload.Length is HandshakeNonceSize + HandshakeVersionSize or HandshakeChallengeSize + HandshakeVersionSize or HandshakeAnswerSize
        && payload[payload.Length - 1] >= SessionTokenVersion;

    /// <summary>
    /// Returns true when a handshake, challenge or proof payload ends in a protocol version that carries session tokens and sets
    /// <see cref="DataSessionTokenFlag"/>.
    /// </summary>
    /// <param name="payload">The handshake payload, after the type byte.</param>
    /// <returns>True when the sender asks for the session token on data packets too.</returns>
    internal static bool IsDataSessionTokenAdvertised(ReadOnlySpan<byte> payload) =>
        IsSessionTokenAdvertised(payload) && (payload[payload.Length - 1] & DataSessionTokenFlag) != 0;
}
