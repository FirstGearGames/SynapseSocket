using System;
using System.Buffers.Binary;
using System.Collections.Generic;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using CodeBoost.Performance;
using SynapseSocket.Connections;
using SynapseSocket.Core;
using SynapseSocket.Diagnostics;
using SynapseSocket.Packets;
using SynapseSocket.Core.Configuration;

namespace SynapseSocket.Transport;

/// <summary>
/// Transmission Engine (Sender).
/// Manages outgoing packet flow for both the unreliable and reliable channels.
/// Sends are synchronous and immediate (blocking <see cref="Socket.SendTo(byte[], int, int, SocketFlags, EndPoint)"/>).
/// The engine is single-threaded and driven by the host's poll, so there are no async continuations.
/// </summary>
public sealed partial class TransmissionEngine
{
    /// <summary>
    /// Primary UDP socket used for all outbound traffic; also handles IPv6 when no dedicated IPv6 socket is provided.
    /// </summary>
    private readonly Socket _ipv4Socket;
    /// <summary>
    /// Optional dedicated IPv6 UDP socket. When non-null, IPv6 datagrams are routed through this socket.
    /// </summary>
    private readonly Socket? _ipv6Socket;
    /// <summary>
    /// Engine configuration snapshot.
    /// </summary>
    private readonly SynapseConfig _config;
    /// <summary>
    /// Telemetry counters for sent-byte and packet tracking.
    /// </summary>
    private readonly Telemetry _telemetry;
    /// <summary>
    /// Latency simulator that may artificially delay or drop outbound packets for testing purposes.
    /// </summary>
    private readonly LatencySimulator _latencySimulator;
    /// <summary>
    /// Cached delegate for <see cref="SendDirect"/>, handed to the latency simulator to avoid a per-call allocation.
    /// </summary>
    private readonly Action<ArraySegment<byte>, IPEndPoint> _sendDirect;
    /// <summary>
    /// Optional layer that rewrites each outbound payload immediately before the socket write, or null when
    /// <see cref="SynapseConfig.PacketTransform"/> was left unset.
    /// </summary>
    private readonly IPacketTransform? _packetTransform;
    /// <summary>
    /// True when sends to each connection go through its <see cref="SendThrottle"/>. Read once from <see cref="SendThrottleConfig.Enabled"/>.
    /// </summary>
    private readonly bool _isSendThrottleEnabled;
    /// <summary>
    /// The most bytes one connection sends in a single release, from <see cref="SendThrottleConfig.MaximumBytesPerRelease"/>.
    /// </summary>
    private readonly int _maximumBytesPerRelease;
    /// <summary>
    /// The least time between one release to a connection opening and the next, in ticks, from
    /// <see cref="SendThrottleConfig.MinimumReleaseIntervalMilliseconds"/>.
    /// </summary>
    private readonly long _minimumReleaseIntervalTicks;
    /// <summary>
    /// The most bytes one connection's send queue may hold, from <see cref="SendThrottleConfig.MaximumQueuedBytes"/>.
    /// </summary>
    private readonly int _maximumQueuedBytes;
    /// <summary>
    /// What a send does when the queue is full, from <see cref="SendThrottleConfig.QueueFullAction"/>.
    /// </summary>
    private readonly SendQueueFullAction _sendQueueFullAction;
    /// <summary>
    /// The handshake advertises session tokens and batching, with
    /// <see cref="PacketHeader.DataSessionTokenFlag"/> set while <see cref="SecurityConfig.DataSessionTokenEnabled"/> is on.
    /// </summary>
    private readonly byte _handshakeVersion;
    /// <summary>
    /// Scratch buffer the transformed packet is assembled into, allocated once and reused for every send.
    /// Null when no transform is configured, so an engine without one allocates nothing.
    /// </summary>
    /// <remarks>
    /// The engine is single-threaded and the buffer is consumed by the socket write that immediately follows the
    /// transform, so one buffer for the whole engine is enough.
    /// </remarks>
    private readonly byte[]? _transformBuffer;
    /// <summary>
    /// The single remote the engine's socket is OS-connected to when <see cref="SynapseConfig.ConnectedSocketEnabled"/> engaged,
    /// or null for the ordinary any-target mode. Sends to it go through the endpoint-free Send call, no per-datagram target
    /// serialization on any runtime.
    /// </summary>
    private IPEndPoint? _connectedRemoteEndPoint;
    /// <summary>
    /// The OS-connected socket that sends to <see cref="_connectedRemoteEndPoint"/>, resolved once when the
    /// connection is made.
    /// </summary>
    private Socket? _connectedSocket;
#if NET8_0_OR_GREATER
    /// <summary>
    /// Serialized form of each send target, built once per endpoint. The EndPoint-based SendTo serializes the target into a
    /// fresh SocketAddress on every call, two allocations per sent datagram for endpoints that never change, while the
    /// SocketAddress overload sends with none.
    /// </summary>
    private readonly Dictionary<IPEndPoint, SocketAddress> _serializedSendTargets = new(Core.IPEndPointComparer.Default);
    /// <summary>
    /// Ceiling for <see cref="_serializedSendTargets"/>. Steady-state targets are the connected peers, so the cap only ever
    /// engages under a flood of transient handshake targets; clearing simply re-serializes on the next send.
    /// </summary>
    private const int MaximumSerializedSendTargets = 4096;
#else
    /// <summary>
    /// Raw sockaddr per send target, built once per endpoint and reused. The managed SendTo re-serialises the
    /// target into a fresh SocketAddress on every datagram; handing the syscall a prebuilt address costs nothing.
    /// The netstandard2.1 counterpart to the serialized-target cache, which that runtime has no SendTo overload for.
    /// </summary>
    private readonly Dictionary<IPEndPoint, NativeSendTarget> _nativeSendTargets = new(Core.IPEndPointComparer.Default);
    /// <summary>
    /// Ceiling for <see cref="_nativeSendTargets"/>, matching the serialized-target cache.
    /// </summary>
    private const int MaximumNativeSendTargets = 4096;
    /// <summary>
    /// True when this engine sends through the native binding.
    /// </summary>
    private readonly bool _isNativeSendEnabled;
#endif

    /// <summary>
    /// Creates a new transmission engine bound to the given sockets.
    /// </summary>
    /// <param name="ipv4Socket">The IPv4 UDP socket used for all outbound traffic.</param>
    /// <param name="ipv6Socket">Optional IPv6 UDP socket; falls back to <paramref name="ipv4Socket"/> when null.</param>
    /// <param name="config">Engine configuration snapshot.</param>
    /// <param name="telemetry">Telemetry counters for sent-byte and packet tracking.</param>
    /// <param name="latency">Latency simulator that may delay or drop outbound packets.</param>
    public TransmissionEngine(Socket ipv4Socket, Socket? ipv6Socket, SynapseConfig config, Telemetry telemetry, LatencySimulator latency)
    {
        _ipv4Socket = ipv4Socket ?? throw new ArgumentNullException(nameof(ipv4Socket));
        _ipv6Socket = ipv6Socket;
        _config = config;
        _telemetry = telemetry;

        _latencySimulator = latency;
        _sendDirect = SendDirect;
        _packetTransform = config.PacketTransform;

        SendThrottleConfig sendThrottleConfig = config.SendThrottle;
        _sendThreadCount = config.AdditionalSendThreads + 1;
        _isSendThrottleEnabled = sendThrottleConfig.Enabled;
        _maximumBytesPerRelease = (int)Math.Min(sendThrottleConfig.MaximumBytesPerRelease, int.MaxValue);
        _minimumReleaseIntervalTicks = sendThrottleConfig.MinimumReleaseIntervalMilliseconds * TimeSpan.TicksPerMillisecond;
        // Never below one datagram, so a full queue can always make room for the next one by sending what it holds.
        _maximumQueuedBytes = (int)Math.Min(Math.Max(sendThrottleConfig.MaximumQueuedBytes, config.MaximumTransmissionUnit), int.MaxValue);
        _sendQueueFullAction = sendThrottleConfig.QueueFullAction;
        _handshakeVersion = PacketHeader.SessionTokenVersion | PacketHeader.BatchingFlag;

        if (config.Security.DataSessionTokenEnabled)
            _handshakeVersion |= PacketHeader.DataSessionTokenFlag;

        // Sized for the largest packet the engine can legally frame plus the headroom the transform reserved,
        // so a transformed packet never runs out of destination.
        if (_packetTransform is not null)
            _transformBuffer = new byte[Math.Max(config.MaximumPacketSize, config.MaximumTransmissionUnit) + _packetTransform.ReservedBytes];

#if !NET8_0_OR_GREATER
        // net8.0 has no native send path to select: its SocketAddress SendTo overload already allocates nothing.
        _isNativeSendEnabled = config.NativeSocketEnabled && NativeSocket.IsSupported;
#endif
    }

    /// <summary>
    /// Routes every future send addressed to the remote through the endpoint-free Send call on the OS-connected socket.
    /// </summary>
    /// <param name="connectedSocket">The socket that has been OS-connected to <paramref name="remoteEndPoint"/>.</param>
    /// <param name="remoteEndPoint">The remote the socket is connected to.</param>
    public void SetConnectedRemote(Socket connectedSocket, IPEndPoint remoteEndPoint)
    {
        _connectedSocket = connectedSocket;
        _connectedRemoteEndPoint = remoteEndPoint;
    }

    /// <summary>
    /// Sends raw bytes to the target endpoint, routing through the latency simulator when enabled.
    /// </summary>
    /// <param name="segment">The wire-ready bytes to send.</param>
    /// <param name="target">The remote endpoint to send to.</param>
    /// <remarks>Whether the simulator is enabled is read on every send rather than once at construction, so conditions turned on or off while the engine runs take effect.</remarks>
    public void SendRaw(ArraySegment<byte> segment, IPEndPoint target)
    {
        if (!_latencySimulator.IsEnabled)
        {
            SendDirect(segment, target);
            return;
        }

        _latencySimulator.Process(segment, target, Clock.Ticks, _sendDirect);
    }

    /// <summary>
    /// Reports a rejected split once without placing it in the reliable queue or consuming its sequence.
    /// </summary>
    private void SendSegmentFault(SynapseConnection synapseConnection, ushort sequence, uint maximumTransmissionUnit)
    {
        int headerSize = PacketHeader.ComputeHeaderSize(PacketType.ReliableSegmented);
        bool isTokenEnabled = synapseConnection.DataSessionTokenState == DataSessionTokenState.Enabled;
        int length = headerSize + (isTokenEnabled ? PacketHeader.SessionTokenSize : 0);
        if (synapseConnection.State != ConnectionState.Connected || length > maximumTransmissionUnit)
            return;

        byte[] buffer = TrackedArrayPool<byte>.Rent(length);
        PacketHeader.Write(buffer, PacketType.ReliableSegmented, sequence, sequence, PacketHeader.SegmentFaultIndex, 0);
        if (isTokenEnabled)
            BinaryPrimitives.WriteUInt32LittleEndian(buffer.AsSpan(headerSize), synapseConnection.RemoteSessionToken);

        SendAndPoolBuffer(new(buffer, 0, length), synapseConnection);
    }

    /// <summary>
    /// Releases any latency-simulator-delayed packets whose due time has elapsed. Called once per engine poll.
    /// Runs whether or not the simulator is enabled, so packets parked before it was turned off are still delivered.
    /// </summary>
    /// <param name="nowTicks">Current time in <see cref="DateTime.Ticks"/>.</param>
    public void FlushDeferredSends(long nowTicks) => _latencySimulator.Flush(nowTicks, _sendDirect);

    /// <summary>
    /// Returns any still-parked latency-simulator buffers to the pool. Called on engine shutdown.
    /// </summary>
    public void ClearDeferredSends() => _latencySimulator.Clear();

    /// <summary>
    /// Sends an unreliable, unsegmented payload to the connection's remote endpoint.
    /// Builds a header-only packet, copies the payload after it, and sends immediately, or, when the send throttle holds it back,
    /// builds it straight into the connection's send queue.
    /// </summary>
    /// <param name="synapseConnection">The target connection.</param>
    /// <param name="payload">The application payload to send.</param>
    /// <param name="isBatch">Whether the payload contains multiple length-prefixed messages.</param>
    /// <returns>Whether the packet was sent, queued, or dropped.</returns>
    /// <remarks>
    /// Only a session that knows its peer's token ends the packet with it. Unreliable data sent while the session waits on its handshake
    /// carries none, and a peer requiring data session tokens drops it.
    /// </remarks>
    internal SendResult SendUnreliableUnsegmented(SynapseConnection synapseConnection, ArraySegment<byte> payload, bool isBatch = false)
    {
        PacketType type = isBatch ? PacketType.Batch : PacketType.None;
        bool isSessionTokenAppended = synapseConnection.DataSessionTokenState is DataSessionTokenState.Enabled;
        int packetLength = PacketHeader.ComputeHeaderSize(type) + payload.Count;
        int totalLength = isSessionTokenAppended ? packetLength + PacketHeader.SessionTokenSize : packetLength;

        if (_isSendThrottleEnabled)
        {
            SendResult sendResult = AdmitToSendThrottle(synapseConnection, totalLength, Clock.Ticks);

            if (sendResult is SendResult.Dropped)
                return SendResult.Dropped;

            if (sendResult is SendResult.Queued)
            {
                SendThrottle sendThrottle = synapseConnection.SendThrottle;
                ArraySegment<byte> reservedSegment = sendThrottle.Reserve(totalLength);
                int queuedLength = BuildDataPacket(reservedSegment.AsSpan(), type, sequence: 0, payload.AsSpan(), synapseConnection, isSessionTokenAppended);
                sendThrottle.EnqueueReserved(queuedLength);

                return SendResult.Queued;
            }
        }

        byte[] rentedBuffer = TrackedArrayPool<byte>.Rent(totalLength);
        try
        {
            int written = BuildDataPacket(rentedBuffer.AsSpan(), type, sequence: 0, payload.AsSpan(), synapseConnection, isSessionTokenAppended);
            SendToConnection(new(rentedBuffer, 0, written), synapseConnection);
        }
        finally
        {
            TrackedArrayPool<byte>.Return(rentedBuffer, clearArray: false);
        }

        return SendResult.Sent;
    }

    /// <summary>
    /// Sends a reliable, unsegmented payload to the connection's remote endpoint.
    /// Assigns a sequence number, stores a <see cref="SynapseConnection.PendingReliable"/>
    /// entry for retransmission, and sends immediately, or, when the send throttle holds it back, queues it by reference to that
    /// entry's buffer with the resend timer held until it leaves.
    /// </summary>
    /// <param name="synapseConnection">The target connection.</param>
    /// <param name="payload">The application payload to send reliably.</param>
    /// <param name="isBatch">Whether the payload contains multiple length-prefixed messages.</param>
    /// <returns>Whether the packet was sent, queued, or dropped. A dropped packet never took a sequence number.</returns>
    internal SendResult SendReliableUnsegmented(SynapseConnection synapseConnection, ArraySegment<byte> payload, bool isBatch = false)
    {
        /* Refused with a result rather than an exception: a peer that stops acknowledging fills the backlog, and an exception would then
         * be thrown, allocated and usually logged on every reliable send to it until the retry limit drops it. */
        if (synapseConnection.PendingReliableQueue.Count >= _config.Reliable.MaximumPendingPackets)
            return SendResult.Dropped;

        PacketType type = isBatch ? PacketType.ReliableBatch : PacketType.Reliable;
        bool isSessionTokenAppended = synapseConnection.DataSessionTokenState is DataSessionTokenState.Enabled;
        int packetLength = PacketHeader.ComputeHeaderSize(type) + payload.Count;
        int totalLength = isSessionTokenAppended ? packetLength + PacketHeader.SessionTokenSize : packetLength;
        long nowTicks = Clock.Ticks;
        SendResult sendResult = SendResult.Sent;

        if (_isSendThrottleEnabled)
        {
            sendResult = AdmitToSendThrottle(synapseConnection, totalLength, nowTicks);

            // Refused before the sequence is taken, so the reliable channel is never left waiting for a packet that will not come.
            if (sendResult is SendResult.Dropped)
                return SendResult.Dropped;
        }

        ushort sequence = synapseConnection.NextOutgoingSequence++;

        /* The room for the token is kept even while the session waits on its handshake, when the token is not written, so it can be written
         * once the session is established and the resends carry it. */
        byte[] packetBuffer = TrackedArrayPool<byte>.Rent(packetLength + synapseConnection.DataSessionTokenReservedSize);
        int written = BuildDataPacket(packetBuffer.AsSpan(), type, sequence, payload.AsSpan(), synapseConnection, isSessionTokenAppended);

        List<ArraySegment<byte>> segments = ListPool<ArraySegment<byte>>.Rent();
        segments.Add(new(packetBuffer, 0, written));

        bool isQueued = sendResult is SendResult.Queued;
        SynapseConnection.PendingReliable pendingReliable = ResettableObjectPool<SynapseConnection.PendingReliable>.Rent();
        pendingReliable.Initialize(segments, packetBuffer, isQueued ? SynapseConnection.PendingReliable.UnsetSentTicks : nowTicks);

        ParkPendingReliable(synapseConnection, sequence, pendingReliable);

        if (isQueued)
        {
            synapseConnection.SendThrottle.EnqueueReference(segments[0], arrayToReturn: null, pendingReliable);

            return SendResult.Queued;
        }

        SendToConnection(segments[0], synapseConnection);

        return SendResult.Sent;
    }

    /// <summary>
    /// Splits a payload into wire-ready segments and sends them all.
    /// For reliable sends, the segment array is stored in <see cref="SynapseConnection.PendingReliable"/>
    /// and its lifetime is managed by the retransmission sweep and ACK handler.
    /// For unreliable sends, the backing buffer is returned to the pool after the last send.
    /// Segments the send throttle holds back are queued by reference, in order, so the split is not copied again.
    /// </summary>
    /// <param name="synapseConnection">The target connection.</param>
    /// <param name="payload">The application payload to split and send.</param>
    /// <param name="isReliable">True to send segments reliably with retransmission; false for unreliable delivery.</param>
    /// <param name="splitter">The <see cref="PacketSplitter"/> instance used to produce the segment array.</param>
    /// <returns>Whether every segment was sent, at least one was queued, or the whole payload was dropped.</returns>
    internal SendResult SendSegmented(SynapseConnection synapseConnection, ArraySegment<byte> payload, bool isReliable, PacketSplitter splitter)
    {
        // Refused with a result rather than an exception, as in SendReliableUnsegmented.
        if (isReliable && synapseConnection.PendingReliableQueue.Count >= _config.Reliable.MaximumPendingPackets)
            return SendResult.Dropped;

        // One last-sent stamp covers the whole burst rather than routing each segment through SendToConnection.
        // The segments leave back to back, so a per-segment clock read would buy nothing on a send of up to 255 of them.
        long nowTicks = Clock.Ticks;
        int sessionTokenReservedSize = synapseConnection.DataSessionTokenReservedSize;

        /* Refused whole, before it takes a sequence number or is split, unless the queue has room for every segment. Checking the
         * whole payload against the room left is what lets the loops below queue each segment without ever being refused partway,
         * which would leave a reliable message waiting forever or an unreliable one that can never assemble. */
        if (_isSendThrottleEnabled && _sendQueueFullAction is SendQueueFullAction.DropNewest && !HasQueueRoomForSplit(synapseConnection, splitter, payload.Count, isReliable, sessionTokenReservedSize, out int droppedSegmentCount))
        {
            _telemetry.OnThrottleDroppedSent(droppedSegmentCount);

            return SendResult.Dropped;
        }

        ushort sequence = isReliable ? synapseConnection.NextOutgoingSequence : (ushort)0;
        List<ArraySegment<byte>> segments;
        int segmentCount;
        byte[] backingBuffer;
        try
        {
            segments = splitter.Split(payload.AsSpan(), isReliable, out segmentCount, sequence, out backingBuffer, sessionTokenReservedSize);
        }
        catch (InvalidOperationException splitException) when (isReliable)
        {
            try
            {
                SendSegmentFault(synapseConnection, sequence, splitter.MaximumTransmissionUnit);
            }
            catch (Exception sendException)
            {
                // Failure of the optional notice must never replace the original size error.
                splitException.Data[nameof(SendSegmentFault)] = sendException;
            }

            throw;
        }

        // Only a successfully split message can occupy a position in the reliable stream.
        if (isReliable)
            synapseConnection.NextOutgoingSequence++;

        /* Each segment has room for the token after it. While the session waits on its handshake the room stays empty, and a reliable
         * message's is filled once the session is established, so its resends carry the token. */
        if (synapseConnection.DataSessionTokenState is DataSessionTokenState.Enabled)
            synapseConnection.AppendSessionToken(segments);

        synapseConnection.LastSentTicks = nowTicks;

        SendResult sendResult = SendResult.Sent;
        SendThrottle sendThrottle = synapseConnection.SendThrottle;
        int lastSegmentIndex = segmentCount - 1;

        if (isReliable)
        {
            SynapseConnection.PendingReliable pendingReliable = ResettableObjectPool<SynapseConnection.PendingReliable>.Rent();
            pendingReliable.Initialize(segments, backingBuffer, nowTicks);

            ParkPendingReliable(synapseConnection, sequence, pendingReliable);

            // Segments are now owned by PendingReliable; do NOT return them here.
            // When the latency simulator is enabled it copies each segment, so an independent random
            // delay per segment produces genuine out-of-order arrival at the receiver.
            for (int i = 0; i < segmentCount; i++)
            {
                if (_isSendThrottleEnabled && AdmitToSendThrottle(synapseConnection, segments[i].Count, nowTicks) is SendResult.Queued)
                {
                    /* Once one segment waits, every later one waits behind it, so the last segment is always queued and it is the one
                     * that starts the resend timer, held until then because the message has not all left. */
                    pendingReliable.SentTicks = SynapseConnection.PendingReliable.UnsetSentTicks;
                    sendThrottle.EnqueueReference(segments[i], arrayToReturn: null, i == lastSegmentIndex ? pendingReliable : null);
                    sendResult = SendResult.Queued;

                    continue;
                }

                SendRaw(segments[i], synapseConnection.RemoteEndPoint);
            }
        }
        // Unreliable does not need to retain buffers.
        else
        {
            // Returned once the loop ends, unless the last segment waits in the queue, which then returns it after sending it.
            byte[]? backingBufferToReturn = backingBuffer;

            try
            {
                for (int i = 0; i < segmentCount; i++)
                {
                    if (_isSendThrottleEnabled && AdmitToSendThrottle(synapseConnection, segments[i].Count, nowTicks) is SendResult.Queued)
                    {
                        bool isLastSegment = i == lastSegmentIndex;
                        sendThrottle.EnqueueReference(segments[i], isLastSegment ? backingBuffer : null, pendingReliableToStart: null);
                        sendResult = SendResult.Queued;

                        if (isLastSegment)
                            backingBufferToReturn = null;

                        continue;
                    }

                    SendRaw(segments[i], synapseConnection.RemoteEndPoint);
                }
            }
            finally
            {
                if (backingBufferToReturn is not null)
                    TrackedArrayPool<byte>.Return(backingBufferToReturn);

                /* The reliable branch hands the list to PendingReliable, which returns it on ack or eviction.
                 * Nothing owns it here, so it has to go back explicitly, otherwise ListPool is permanently
                 * empty and every large unreliable send allocates a fresh list. The queue keeps its own copy of
                 * each segment's bounds, so it never reads the list. */
                ListPool<ArraySegment<byte>>.Return(segments);
            }
        }

        return sendResult;
    }

    /// <summary>
    /// Sends what the open release to a connection can cover from the front of its send queue, opening a new release first when
    /// the interval since the last one has passed. Called for every connection on each <see cref="Core.SynapseManager.Poll"/>.
    /// </summary>
    /// <param name="synapseConnection">The connection whose queue to release.</param>
    /// <param name="nowTicks">The time this poll started at.</param>
    internal void ReleaseQueuedSends(SynapseConnection synapseConnection, long nowTicks)
    {
        SendThrottle sendThrottle = synapseConnection.SendThrottle;

        if (sendThrottle.IsEmpty)
            return;

        sendThrottle.OpenReleaseIfDue(nowTicks, _minimumReleaseIntervalTicks);

        while (sendThrottle.TryPeekLength(out int length) && sendThrottle.TryCountRelease(length, _maximumBytesPerRelease))
            SendOldestQueued(synapseConnection, sendThrottle, nowTicks);
    }

    /// <summary>
    /// Sends a reliable-channel acknowledgement for the given sequence number.
    /// </summary>
    /// <param name="synapseConnection">The connection to acknowledge.</param>
    /// <param name="sequence">The sequence number being acknowledged.</param>
    public void SendAck(SynapseConnection synapseConnection, ushort sequence)
    {
        const PacketType Type = PacketType.Ack;
        int headerSize = PacketHeader.ComputeHeaderSize(Type);
        byte[] rentedBuffer = TrackedArrayPool<byte>.Rent(headerSize + PacketHeader.SessionTokenSize);
        PacketHeader.Write(rentedBuffer.AsSpan(), Type, sequence, 0, 0, 0);
        int totalLength = AppendSessionToken(synapseConnection, rentedBuffer, headerSize);
        SendAndPoolBuffer(new(rentedBuffer, 0, totalLength), synapseConnection);
    }

    /// <summary>
    /// Drains <paramref name="pendingAcks"/> into as few datagrams as the MTU allows, packing sequences back to
    /// back after the type byte.
    /// </summary>
    /// <param name="synapseConnection">The connection being acknowledged.</param>
    /// <param name="pendingAcks">Queued sequence numbers; fully drained by this call.</param>
    /// <remarks>
    /// One datagram per acknowledged sequence makes batching pure loss: it adds the flush delay without saving any
    /// packets, and under a reliable flood it emits an outbound datagram for every inbound one.
    /// </remarks>
    internal void SendAcks(SynapseConnection synapseConnection, Queue<ushort> pendingAcks)
    {
        if (pendingAcks.Count == 0)
            return;

        int sessionTokenSize = synapseConnection.SessionTokenState is SessionTokenState.Supported ? PacketHeader.SessionTokenSize : 0;
        int maximumPerDatagram = (int)((_config.MaximumTransmissionUnit - PacketHeader.TypeSize - sessionTokenSize) / PacketHeader.SequenceSize);

        if (maximumPerDatagram < 1)
            maximumPerDatagram = 1;

        while (pendingAcks.Count > 0)
        {
            int sequenceCount = Math.Min(pendingAcks.Count, maximumPerDatagram);
            int sequencesLength = PacketHeader.TypeSize + (sequenceCount * PacketHeader.SequenceSize);
            byte[] rentedBuffer = TrackedArrayPool<byte>.Rent(sequencesLength + sessionTokenSize);

            rentedBuffer[0] = (byte)PacketType.Ack;
            int offset = PacketHeader.TypeSize;

            for (int i = 0; i < sequenceCount; i++)
            {
                ushort sequence = pendingAcks.Dequeue();
                rentedBuffer[offset++] = (byte)(sequence & 0xFF);
                rentedBuffer[offset++] = (byte)((sequence >> 8) & 0xFF);
            }

            int totalLength = AppendSessionToken(synapseConnection, rentedBuffer, sequencesLength);
            SendAndPoolBuffer(new(rentedBuffer, 0, totalLength), synapseConnection);
        }
    }

    /// <summary>
    /// Sends a selective acknowledgement for a reliable segmented message: the message sequence followed by a
    /// bitmap of the segment indices already held.
    /// </summary>
    /// <param name="synapseConnection">The connection being acknowledged.</param>
    /// <param name="sequence">The message sequence.</param>
    /// <param name="bitmap">Received-segment bitmap.</param>
    internal void SendSegmentAck(SynapseConnection synapseConnection, ushort sequence, ReadOnlySpan<byte> bitmap)
    {
        const PacketType Type = PacketType.SegmentAck;
        int headerSize = PacketHeader.ComputeHeaderSize(Type);
        int bitmapEnd = headerSize + bitmap.Length;

        byte[] rentedBuffer = TrackedArrayPool<byte>.Rent(bitmapEnd + PacketHeader.SessionTokenSize);
        PacketHeader.Write(rentedBuffer.AsSpan(), Type, sequence, 0, 0, 0);
        bitmap.CopyTo(rentedBuffer.AsSpan(headerSize, bitmap.Length));
        int totalLength = AppendSessionToken(synapseConnection, rentedBuffer, bitmapEnd);

        SendAndPoolBuffer(new(rentedBuffer, 0, totalLength), synapseConnection);
    }

    /// <summary>
    /// Sends a handshake packet with an 8-byte cryptographic nonce in the payload, followed by the protocol version. Used only where
    /// no connection exists to send it for; a connection's handshakes go through <see cref="SendHandshake(SynapseConnection)"/>.
    /// </summary>
    /// <param name="target">The remote endpoint to send the handshake to.</param>
    public void SendHandshake(IPEndPoint target)
    {
        Span<byte> payload = stackalloc byte[PacketHeader.HandshakeNonceSize + PacketHeader.HandshakeVersionSize];
        RandomNumberGenerator.Fill(payload[..PacketHeader.HandshakeNonceSize]);
        payload[PacketHeader.HandshakeNonceSize] = _handshakeVersion;

        SendHandshakePayload(target, payload);
    }

    /// <summary>
    /// Sends a handshake for a connection: a nonce that opens with the connection's <see cref="SynapseConnection.LocalSessionToken"/>
    /// and ends in random bytes. A reply requiring acknowledgement echoes the initiator's token before the protocol version.
    /// Each attempt has a fresh nonce for the peer's replay cache.
    /// </summary>
    /// <param name="synapseConnection">The connection the handshake is for.</param>
    internal void SendHandshake(SynapseConnection synapseConnection)
    {
        bool isHandshakeAnswer = synapseConnection.IsHandshakeAckPending;
        int payloadLength = isHandshakeAnswer ? PacketHeader.HandshakeAnswerSize : PacketHeader.HandshakeNonceSize + PacketHeader.HandshakeVersionSize;
        Span<byte> payload = stackalloc byte[payloadLength];
        BinaryPrimitives.WriteUInt32LittleEndian(payload, synapseConnection.LocalSessionToken);
        RandomNumberGenerator.Fill(payload[PacketHeader.SessionTokenSize..PacketHeader.HandshakeNonceSize]);

        if (isHandshakeAnswer)
            BinaryPrimitives.WriteUInt32LittleEndian(payload[PacketHeader.HandshakeNonceSize..], synapseConnection.RemoteSessionToken);

        // Legacy initiators get the original reply after the responder has entered Connected.
        payload[^1] = synapseConnection.State == ConnectionState.Pending ? (byte)(_handshakeVersion | PacketHeader.HandshakeAckFlag) : _handshakeVersion;

        SendHandshakePayload(synapseConnection.RemoteEndPoint, payload);
    }

    /// <summary>
    /// Sends a handshake packet carrying an explicit payload, used for the return-routability challenge and for the
    /// proof answering it. Data packets are unaffected, only the handshake exchange carries these extra bytes.
    /// </summary>
    /// <param name="target">The remote endpoint to send to.</param>
    /// <param name="payload">The handshake payload to carry.</param>
    public void SendHandshakePayload(IPEndPoint target, ReadOnlySpan<byte> payload)
    {
        const PacketType Type = PacketType.Handshake;
        int headerSize = PacketHeader.ComputeHeaderSize(Type);
        int totalSize = headerSize + payload.Length;
        byte[] rentedBuffer = TrackedArrayPool<byte>.Rent(totalSize);
        PacketHeader.Write(rentedBuffer.AsSpan(), Type, 0, 0, 0, 0);
        payload.CopyTo(rentedBuffer.AsSpan(headerSize, payload.Length));
        SendAndPoolBuffer(new(rentedBuffer, 0, totalSize), target);
    }

    /// <summary>
    /// Sends a keep-alive heartbeat to the connection's remote endpoint.
    /// </summary>
    /// <param name="synapseConnection">The connection to send the heartbeat to.</param>
    public void SendKeepAlive(SynapseConnection synapseConnection)
    {
        const PacketType Type = PacketType.KeepAlive;
        int headerSize = PacketHeader.ComputeHeaderSize(Type);
        byte[] rentedBuffer = TrackedArrayPool<byte>.Rent(headerSize + PacketHeader.SessionTokenSize);
        PacketHeader.Write(rentedBuffer.AsSpan(), Type, 0, 0, 0, 0);
        int totalLength = AppendSessionToken(synapseConnection, rentedBuffer, headerSize);
        SendAndPoolBuffer(new(rentedBuffer, 0, totalLength), synapseConnection);
    }

    /// <summary>
    /// Sends a disconnect notification to the connection's remote endpoint.
    /// </summary>
    /// <param name="synapseConnection">The connection being torn down.</param>
    public void SendDisconnect(SynapseConnection synapseConnection)
    {
        const PacketType Type = PacketType.Disconnect;
        int headerSize = PacketHeader.ComputeHeaderSize(Type);
        byte[] rentedBuffer = TrackedArrayPool<byte>.Rent(headerSize + PacketHeader.SessionTokenSize);
        PacketHeader.Write(rentedBuffer.AsSpan(), Type, 0, 0, 0, 0);
        int totalLength = AppendSessionToken(synapseConnection, rentedBuffer, headerSize);
        SendAndPoolBuffer(new(rentedBuffer, 0, totalLength), synapseConnection);
    }

    /// <summary>
    /// Checks that a throttle which refuses new packets can still hold both pending batches.
    /// Each open batch reserves one header and any negotiated session token.
    /// </summary>
    internal bool HasRoomForBatches(SynapseConnection synapseConnection, int reliableLength, int unreliableLength)
    {
        if (_sendQueueFullAction is not SendQueueFullAction.DropNewest)
            return true;

        int overhead = PacketHeader.TypeSize + synapseConnection.DataSessionTokenReservedSize;
        long bytes = synapseConnection.SendThrottle.QueuedBytes;

        if (reliableLength > 0)
            bytes += reliableLength + overhead + PacketHeader.SequenceSize;

        if (unreliableLength > 0)
            bytes += unreliableLength + overhead;

        return bytes <= _maximumQueuedBytes;
    }

    /// <summary>
    /// Decides whether a datagram for a connection leaves now, waits in the connection's send queue, or is dropped. Under
    /// <see cref="SendQueueFullAction.SendOldest"/> a full queue first sends its oldest datagrams immediately until this one fits.
    /// </summary>
    /// <param name="synapseConnection">The connection the datagram is for.</param>
    /// <param name="length">The datagram's length.</param>
    /// <param name="nowTicks">The current time in <see cref="DateTime.Ticks"/> units.</param>
    /// <returns><see cref="SendResult.Sent"/> when the caller is to send it now, <see cref="SendResult.Queued"/> when the caller is to queue it, or <see cref="SendResult.Dropped"/> when the caller is to discard it.</returns>
    private SendResult AdmitToSendThrottle(SynapseConnection synapseConnection, int length, long nowTicks)
    {
        SendThrottle sendThrottle = synapseConnection.SendThrottle;

        // Anything already waiting leaves first, so a datagram only goes now when nothing is queued ahead of it.
        if (sendThrottle.IsEmpty)
        {
            sendThrottle.OpenReleaseIfDue(nowTicks, _minimumReleaseIntervalTicks);

            if (sendThrottle.TryCountRelease(length, _maximumBytesPerRelease))
                return SendResult.Sent;
        }

        if (sendThrottle.QueuedBytes + length <= _maximumQueuedBytes)
            return SendResult.Queued;

        if (_sendQueueFullAction is SendQueueFullAction.DropNewest)
        {
            _telemetry.OnThrottleDroppedSent(datagramCount: 1);

            return SendResult.Dropped;
        }

        /* Room is made by sending the oldest now, outside the release's limit but counted against it, so the releases after still
         * wait their turn. The queue's limit is never below one datagram, so this ends before the queue empties. */
        while (sendThrottle.QueuedBytes + length > _maximumQueuedBytes)
            sendThrottle.CountForcedRelease(SendOldestQueued(synapseConnection, sendThrottle, nowTicks));

        return SendResult.Queued;
    }

    /// <summary>
    /// Takes the oldest datagram off a connection's send queue and sends it.
    /// </summary>
    /// <param name="synapseConnection">The connection the datagram is for.</param>
    /// <param name="sendThrottle">The connection's send throttle.</param>
    /// <param name="nowTicks">The current time in <see cref="DateTime.Ticks"/> units.</param>
    /// <returns>The length of the datagram sent.</returns>
    private int SendOldestQueued(SynapseConnection synapseConnection, SendThrottle sendThrottle, long nowTicks)
    {
        SendThrottle.QueuedDatagram queuedDatagram = sendThrottle.Dequeue();
        synapseConnection.LastSentTicks = nowTicks;

        try
        {
            SendRaw(queuedDatagram.Segment, synapseConnection.RemoteEndPoint);
        }
        finally
        {
            // Finished even when the send throws, so its array still goes back and a reliable packet's resend timer still starts, which retries it.
            sendThrottle.Complete(in queuedDatagram, nowTicks);
        }

        return queuedDatagram.Segment.Count;
    }

    /// <summary>
    /// Reports whether a connection's send queue has room for every segment a payload splits into, counting none of them as
    /// leaving now. A split admitted on this answer is never refused partway.
    /// </summary>
    /// <param name="synapseConnection">The connection the payload is for.</param>
    /// <param name="splitter">The connection's splitter, whose transmission unit sizes the segments.</param>
    /// <param name="payloadLength">The payload's length.</param>
    /// <param name="isReliable">True when the payload is split into reliable segments.</param>
    /// <param name="sessionTokenReservedSize">
    /// The room each segment leaves for the session token, counted as sent. A session still waiting on its handshake leaves it empty, so
    /// there the count is a little high.
    /// </param>
    /// <param name="segmentCount">The segments the payload splits into, or zero when the transmission unit cannot hold a segment header.</param>
    /// <returns>True when the queue can take every segment.</returns>
    private bool HasQueueRoomForSplit(SynapseConnection synapseConnection, PacketSplitter splitter, int payloadLength, bool isReliable, int sessionTokenReservedSize, out int segmentCount)
    {
        // Each segment's header and the room it leaves for the session token.
        int segmentOverhead = PacketHeader.ComputeHeaderSize(isReliable ? PacketType.ReliableSegmented : PacketType.Segmented) + sessionTokenReservedSize;
        int segmentPayloadSize = (int)splitter.MaximumTransmissionUnit - segmentOverhead;

        // A transmission unit too small for a segment header is left for the split to report clearly.
        if (segmentPayloadSize <= 0)
        {
            segmentCount = 0;

            return true;
        }

        segmentCount = (payloadLength + segmentPayloadSize - 1) / segmentPayloadSize;

        return synapseConnection.SendThrottle.QueuedBytes + payloadLength + segmentCount * segmentOverhead <= _maximumQueuedBytes;
    }

    /// <summary>
    /// Parks <paramref name="pendingReliable"/> under <paramref name="sequence"/>, releasing whatever entry was
    /// already held there. A bare indexer assignment would drop the displaced entry silently, orphaning its backing
    /// array and its pooled segment list. That is reachable once
    /// <see cref="SynapseConnection.NextOutgoingSequence"/> wraps the 16-bit sequence space while an older entry is
    /// still unacknowledged.
    /// </summary>
    /// <param name="synapseConnection">Connection owning the pending-reliable table.</param>
    /// <param name="sequence">Sequence the entry is parked under.</param>
    /// <param name="pendingReliable">The entry taking ownership of the sequence.</param>
    private static void ParkPendingReliable(SynapseConnection synapseConnection, ushort sequence, SynapseConnection.PendingReliable pendingReliable)
    {
        if (synapseConnection.PendingReliableQueue.TryGetValue(sequence, out SynapseConnection.PendingReliable? displaced))
            SynapseConnection.ReleasePendingReliable(displaced);

        synapseConnection.PendingReliableQueue[sequence] = pendingReliable;
    }

    /// <summary>
    /// Sends bytes directly over the appropriate socket (IPv6 when available, otherwise IPv4)
    /// and records the sent byte count in telemetry.
    /// </summary>
    /// <param name="segment">The packet data to send, including offset and length.</param>
    /// <param name="target">The remote endpoint to send to.</param>
    private void SendDirect(ArraySegment<byte> segment, IPEndPoint target)
    {
        if (_packetTransform is not null && !TryTransformOutbound(ref segment, target))
            return;

        /* A connected socket sends through the endpoint-free Send call, the SendTo paths below serialize the target per
         * datagram (unavoidably so on Unity's Mono). Reference equality catches the steady state (every per-connection send
         * addresses the stored RemoteEndPoint instance); the value fallback covers a caller-built equal endpoint. */
        if (_connectedRemoteEndPoint is not null && (ReferenceEquals(target, _connectedRemoteEndPoint) || _connectedRemoteEndPoint.Equals(target)))
        {
            int connectedBytesSent = _connectedSocket!.Send(segment.Array!, segment.Offset, segment.Count, SocketFlags.None);
            _telemetry.OnSent(connectedBytesSent);

            return;
        }

        Socket socket = target.AddressFamily == AddressFamily.InterNetworkV6 && _ipv6Socket is not null ? _ipv6Socket : _ipv4Socket;

#if NET8_0_OR_GREATER
        SocketAddress serializedTarget = GetSerializedSendTarget(target);
        int bytesSent = socket.SendTo(segment.AsSpan(), SocketFlags.None, serializedTarget);
#else
        if (_isNativeSendEnabled && segment.Array is not null)
        {
            NativeSendTarget nativeTarget = GetNativeSendTarget(target);

            // A default instance means the address could not be built; fall through to the managed path.
            if (nativeTarget.SockAddr is not null)
            {
                int nativeSent = NativeSocket.SendTo(socket, segment.Array, segment.Offset, segment.Count, nativeTarget.SockAddr, nativeTarget.Length);

                if (nativeSent >= 0)
                {
                    _telemetry.OnSent(nativeSent);
                    return;
                }
            }
        }

        int bytesSent = socket.SendTo(segment.Array!, segment.Offset, segment.Count, SocketFlags.None, target);
#endif
        _telemetry.OnSent(bytesSent);
    }

#if NET8_0_OR_GREATER
    /// <summary>
    /// Resolve a cached address on the poll thread before a send.
    /// </summary>
    /// <param name="target">The remote endpoint for the datagram.</param>
    /// <returns>The cached address for the endpoint.</returns>
    private SocketAddress GetSerializedSendTarget(IPEndPoint target)
    {
        /* The SocketAddress overload sends without serializing the endpoint; the EndPoint overload in the legacy branch
         * re-serializes the same stable per-connection endpoint on every datagram. netstandard2.1 has no SocketAddress
         * overload, which is why it reaches for the native syscall instead. */
        if (!_serializedSendTargets.TryGetValue(target, out SocketAddress? serializedTarget))
        {
            if (_serializedSendTargets.Count >= MaximumSerializedSendTargets)
                _serializedSendTargets.Clear();

            serializedTarget = target.Serialize();
            _serializedSendTargets.Add(target, serializedTarget);
        }

        return serializedTarget;
    }
#else
    /// <summary>
    /// Resolve a native address on the poll thread, or return the default for a managed send.
    /// </summary>
    /// <param name="target">The remote endpoint for the datagram.</param>
    /// <returns>The cached address for the endpoint, or the default value when the managed fallback is needed.</returns>
    private NativeSendTarget GetNativeSendTarget(IPEndPoint target)
    {
        if (!_nativeSendTargets.TryGetValue(target, out NativeSendTarget nativeTarget))
        {
            /* Bounded like the serialized-target cache: steady-state targets are the connected peers, so the
             * cap only engages under a flood of transient handshake targets. */
            if (_nativeSendTargets.Count >= MaximumNativeSendTargets)
                _nativeSendTargets.Clear();

            byte[] sockAddr = new byte[NativeSocket.SockAddrSize];

            if (NativeSocket.TryBuildSockAddr(target, sockAddr, out int builtLength))
            {
                nativeTarget = new(sockAddr, builtLength);
                _nativeSendTargets[target] = nativeTarget;
            }
        }

        return nativeTarget;
    }
#endif

    /// <summary>
    /// Rewrites the payload of an outbound packet through <see cref="_packetTransform"/> and repoints
    /// <paramref name="segment"/> at the result. The header is copied through byte for byte, so the receiving side can
    /// still identify the packet before it reverses the transform.
    /// Datagrams whose leading byte is above <see cref="PacketHeader.HighestPacketTypeByte"/> belong to an external
    /// protocol piggybacking on the socket via <see cref="SendRaw"/> and pass through untouched.
    /// </summary>
    /// <param name="segment">The wire-ready bytes to send, replaced by the transformed packet when one was produced.</param>
    /// <param name="target">The remote endpoint the packet is addressed to.</param>
    /// <returns>True to send <paramref name="segment"/>, or false when the transform discarded the packet.</returns>
    private bool TryTransformOutbound(ref ArraySegment<byte> segment, IPEndPoint target)
    {
        byte typeByte = segment.Array![segment.Offset];

        if (typeByte > PacketHeader.HighestPacketTypeByte)
            return true;

        PacketType packetType = (PacketType)typeByte;
        int headerSize = PacketHeader.ComputeHeaderSize(packetType);

        // A caller-supplied packet too short for the header it declares is left alone rather than throwing here;
        // it is not something the engine's own framing can produce.
        if (segment.Count < headerSize)
            return true;

        byte[] transformBuffer = _transformBuffer!;
        Buffer.BlockCopy(segment.Array, segment.Offset, transformBuffer, 0, headerSize);

        bool isTransformed = _packetTransform!.TryTransform(PacketTransformDirection.Outbound, packetType, target, segment.AsSpan(headerSize), transformBuffer.AsSpan(headerSize), out int writtenLength);

        // The unsigned compare also catches a negative length, so a transform that misreports what it wrote cannot
        // push the socket into reading past the end of the buffer.
        if (!isTransformed || (uint)writtenLength > (uint)(transformBuffer.Length - headerSize))
            return false;

        segment = new(transformBuffer, 0, headerSize + writtenLength);

        return true;
    }

    /// <summary>
    /// Sends a packet and returns its backing buffer to the shared <see cref="TrackedArrayPool{T0}"/> afterwards,
    /// guaranteeing the rental is returned even if the send throws.
    /// </summary>
    /// <param name="segment">The wire-ready bytes to send; <see cref="ArraySegment{T}.Array"/> is returned to the pool after sending.</param>
    /// <param name="target">The remote endpoint to send to.</param>
    private void SendAndPoolBuffer(ArraySegment<byte> segment, IPEndPoint target)
    {
        try
        {
            SendRaw(segment, target);
        }
        finally
        {
            TrackedArrayPool<byte>.Return(segment.Array!, clearArray: false);
        }
    }

    /// <summary>
    /// Sends to a connection's remote endpoint, stamping <see cref="SynapseConnection.LastSentTicks"/> first. Every send
    /// routed at a connection must go through this or <see cref="SendAndPoolBuffer(ArraySegment{byte}, SynapseConnection)"/>:
    /// the keep-alive sweep reads that stamp to decide whether this side still owes the peer a heartbeat, so a send that
    /// skips it would let the sweep emit a redundant one.
    /// </summary>
    /// <param name="segment">The wire-ready bytes to send.</param>
    /// <param name="synapseConnection">The connection being sent to.</param>
    private void SendToConnection(ArraySegment<byte> segment, SynapseConnection synapseConnection)
    {
        synapseConnection.LastSentTicks = Clock.Ticks;
        SendRaw(segment, synapseConnection.RemoteEndPoint);
    }

    /// <summary>
    /// Connection-addressed <see cref="SendAndPoolBuffer(ArraySegment{byte}, IPEndPoint)"/>: stamps
    /// <see cref="SynapseConnection.LastSentTicks"/>, then sends and returns the rental.
    /// </summary>
    /// <param name="segment">The wire-ready bytes to send; <see cref="ArraySegment{T}.Array"/> is returned to the pool after sending.</param>
    /// <param name="synapseConnection">The connection being sent to.</param>
    private void SendAndPoolBuffer(ArraySegment<byte> segment, SynapseConnection synapseConnection)
    {
        synapseConnection.LastSentTicks = Clock.Ticks;
        SendAndPoolBuffer(segment, synapseConnection.RemoteEndPoint);
    }

    /// <summary>
    /// Ends a disconnect, keep-alive, acknowledgement or segment acknowledgement with the connection's
    /// <see cref="SynapseConnection.RemoteSessionToken"/> when its peer takes part in session tokens, and leaves it as it is otherwise.
    /// </summary>
    /// <param name="synapseConnection">The connection the packet is for.</param>
    /// <param name="buffer">The packet, with room for the token after <paramref name="packetLength"/>.</param>
    /// <param name="packetLength">The packet's length without the token.</param>
    /// <returns>The packet's length, including the token when one was written.</returns>
    private static int AppendSessionToken(SynapseConnection synapseConnection, byte[] buffer, int packetLength)
    {
        if (synapseConnection.SessionTokenState is not SessionTokenState.Supported)
            return packetLength;

        BinaryPrimitives.WriteUInt32LittleEndian(buffer.AsSpan(packetLength), synapseConnection.RemoteSessionToken);

        return packetLength + PacketHeader.SessionTokenSize;
    }

    /// <summary>
    /// Builds an unsegmented data packet into <paramref name="destination"/>, ending it with the connection's
    /// <see cref="SynapseConnection.RemoteSessionToken"/> when <paramref name="isSessionTokenAppended"/>.
    /// </summary>
    /// <param name="destination">Where the packet is built, with room for the token when it is appended.</param>
    /// <param name="type">The ordinary or batched packet type for the selected delivery mode.</param>
    /// <param name="sequence">The reliable sequence, written only when <paramref name="type"/> carries one.</param>
    /// <param name="payload">The application payload.</param>
    /// <param name="synapseConnection">The connection the packet is for.</param>
    /// <param name="isSessionTokenAppended">True when the connection's data packets carry the session token.</param>
    /// <returns>The packet's length, including the token when one was written.</returns>
    private static int BuildDataPacket(Span<byte> destination, PacketType type, ushort sequence, ReadOnlySpan<byte> payload, SynapseConnection synapseConnection, bool isSessionTokenAppended)
    {
        int packetLength = PacketHeader.BuildPacket(destination, type, sequence, segmentId: 0, segmentIndex: 0, segmentCount: 0, payload);

        if (!isSessionTokenAppended)
            return packetLength;

        BinaryPrimitives.WriteUInt32LittleEndian(destination[packetLength..], synapseConnection.RemoteSessionToken);

        return packetLength + PacketHeader.SessionTokenSize;
    }

#if !NET8_0_OR_GREATER
    /// <summary>
    /// A peer's raw <c>sockaddr</c> and the number of bytes of it that are valid, built once per target and
    /// reused for every send. Stored by value in <see cref="_nativeSendTargets"/>, so a lookup allocates nothing.
    /// </summary>
    private readonly struct NativeSendTarget
    {
        /// <summary>
        /// Raw address bytes. Null on a default instance, meaning the address could not be built.
        /// </summary>
        public readonly byte[]? SockAddr;
        /// <summary>
        /// Valid bytes within <see cref="SockAddr"/>.
        /// </summary>
        public readonly int Length;

        /// <summary>
        /// Creates a target from a prebuilt address.
        /// </summary>
        /// <param name="sockAddr">Raw address bytes.</param>
        /// <param name="length">Valid bytes within <paramref name="sockAddr"/>.</param>
        public NativeSendTarget(byte[] sockAddr, int length)
        {
            SockAddr = sockAddr;
            Length = length;
        }
    }
#endif
}
