namespace SynapseSocket.Core;

/// <summary>
/// What became of a payload handed to <see cref="SynapseManager.Send"/> or <see cref="SynapseManager.SendBatched"/>.
/// </summary>
public enum SendResult : byte
{
    /// <summary>
    /// Every datagram of the payload was put on the wire before the call returned.
    /// </summary>
    Sent,

    /// <summary>
    /// The payload is waiting in an outbound batch or the send throttle. A later <see cref="SynapseManager.Poll"/> advances both.
    /// </summary>
    Queued,

    /// <summary>
    /// Nothing of the payload was sent: the connection's send queue was full and
    /// <see cref="Configuration.SendThrottleConfig.QueueFullAction"/> is <see cref="Configuration.SendQueueFullAction.DropNewest"/>, or
    /// the payload was reliable and <see cref="Configuration.ReliableConfig.MaximumPendingPackets"/> reliable messages already await
    /// acknowledgement.
    /// </summary>
    Dropped
}
