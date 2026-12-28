namespace SynapseSocket.Packets;

/// <summary>
/// Identifies the type of a Synapse wire packet.
/// Encoded as the first byte of every packet header.
/// Optional header fields follow based on type:
/// <list type="bullet">
/// <item><see cref="Reliable"/>, <see cref="ReliableBatch"/>, <see cref="Ack"/>, <see cref="ReliableSegmented"/>: sequence number (2 bytes LE).</item>
/// <item><see cref="Segmented"/>: segment ID (2 bytes LE), segment index (1 byte), segment count (1 byte).</item>
/// <item><see cref="ReliableSegmented"/>: sequence number, then segment index and count.</item>
/// </list>
/// All other types carry no additional header fields; any further bytes are payload.
/// <para>
/// Between two peers that both advertise session tokens in their handshakes, <see cref="Ack"/>, <see cref="SegmentAck"/>,
/// <see cref="KeepAlive"/> and <see cref="Disconnect"/> end with the receiver's 4-byte session token. Between two peers whose
/// handshakes both set <see cref="PacketHeader.DataSessionTokenFlag"/>, <see cref="None"/>, <see cref="Reliable"/>,
/// <see cref="Batch"/>, <see cref="ReliableBatch"/>, <see cref="Segmented"/> and <see cref="ReliableSegmented"/> end with it too.
/// </para>
/// <para>
/// Byte values strictly greater than <see cref="ReliableSegmented"/> are reserved for external protocols
/// that piggyback on the Synapse UDP socket via <c>SynapseManager.UnknownPacketReceived</c>.
/// </para>
/// <para>
/// The reserved boundary moves whenever a member is added here, so an external protocol should sit well clear of
/// it rather than immediately above it. <c>SynapseBeacon</c> is the reference example: every one of its packet
/// types is greater than <c>0x7F</c>.
/// </para>
/// </summary>
public enum PacketType : byte
{
    /// <summary>
    /// Unreliable, unsegmented data payload.
    /// </summary>
    None = 0,

    /// <summary>
    /// Reliable, unsegmented data payload. Header includes a sequence number.
    /// </summary>
    Reliable = 1,

    /// <summary>
    /// Acknowledgment for a reliable packet. Header includes the acknowledged sequence number, and further sequences may follow it,
    /// before the session token between peers that both advertise one.
    /// </summary>
    Ack = 2,

    /// <summary>
    /// Handshake or handshake acknowledgment. Payload contains an 8-byte nonce, which opens with the sender's session token,
    /// followed by the protocol version.
    /// </summary>
    Handshake = 3,

    /// <summary>
    /// Keep-alive heartbeat. No payload, only the session token between peers that both advertise one.
    /// </summary>
    KeepAlive = 4,

    /// <summary>
    /// Graceful disconnect notification. No payload, only the session token between peers that both advertise one.
    /// </summary>
    Disconnect = 5,

    /// <summary>
    /// Unreliable, segmented data payload. Header includes segment fields.
    /// </summary>
    Segmented = 6,

    /// <summary>
    /// Reliable segments use the sequence as the identifier. Value 7 is reserved for the former seven-byte layout.
    /// </summary>
    ReliableSegmented = 13,

    /// <summary>
    /// NAT punch probe. Sent to open a NAT table mapping. No payload.
    /// </summary>
    NatProbe = 8,

    /// <summary>
    /// NAT challenge or challenge echo. Payload is an 8-byte HMAC token.
    /// </summary>
    NatChallenge = 9,

    /// <summary>
    /// Selective acknowledgement for a reliable segmented message: carries the message sequence followed by a
    /// bitmap of which segment indices the receiver already holds. Lets the sender retransmit only what is
    /// missing instead of the whole message.
    /// </summary>
    SegmentAck = 10,

    /// <summary>
    /// Unreliable messages, each prefixed with its little-endian 16-bit byte length.
    /// </summary>
    Batch = 11,

    /// <summary>
    /// A batch whose messages share one reliable sequence and acknowledgement.
    /// </summary>
    ReliableBatch = 12
}
