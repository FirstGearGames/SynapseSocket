using System;
using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Net;
using System.Net.Sockets;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Threading;
using System.Threading.Tasks;
using CodeBoost.Logging;
using CodeBoost.Networking;
using CodeBoost.Performance;
using SynapseSocket.Connections;
using SynapseSocket.Core;
using SynapseSocket.Diagnostics;
using SynapseSocket.Packets;
using SynapseSocket.Security;
using SynapseSocket.Core.Configuration;
using SynapseSocket.Core.Events;
using ReliablePayload = (System.ArraySegment<byte> Payload, bool IsBatch);

namespace SynapseSocket.Transport;

/// <summary>
/// Ingress Engine (Receiver).
/// Manages incoming data and initial filtering.
/// Applies lowest-level mitigations BEFORE any payload copy.
/// </summary>
internal sealed partial class IngressEngine
{
    /// <summary>
    /// Raised when a complete payload (unsegmented or fully reassembled) is ready for the application layer.
    /// </summary>
    internal event PayloadDeliveredHandler? PayloadDelivered;
    /// <summary>
    /// Reports a peer's failed reliable split in delivery order.
    /// </summary>
    internal event Action<SynapseConnection, ushort>? RemoteSplitFailed;
    /// <summary>
    /// Raised when a new connection is established via a successful handshake.
    /// </summary>
    internal event ConnectionHandler? ConnectionEstablished;
    /// <summary>
    /// Raised when a remote peer sends a disconnect packet.
    /// </summary>
    internal event ConnectionHandler? ConnectionClosed;
    /// <summary>
    /// Raised when the ingress path has determined a connection is finished and the manager should run its single
    /// teardown. The manager owns teardown because only it can retire NAT punches and schedule the pool return;
    /// the ingress engine must not touch the connection after raising this.
    /// </summary>
    internal event ConnectionHandler? TeardownRequested;
    /// <summary>
    /// Raised when an acknowledgement leaves a connection that is closing after delivery with nothing outstanding, so the manager can
    /// disconnect it. The ingress engine must not touch the connection after raising this.
    /// </summary>
    internal event ConnectionHandler? DeliveryCompleted;
    /// <summary>
    /// Raised when a connection attempt is rejected before it can be established.
    /// </summary>
    internal event ConnectionFailedCallbackHandler? ConnectionFailed;
    /// <summary>
    /// Raised when a protocol violation is detected on the ingress path.
    /// </summary>
    internal event ViolationCallbackHandler? ViolationOccurred;
    /// <summary>
    /// Raised when an unexpected exception escapes the receive loop.
    /// </summary>
    internal event UnhandledExceptionHandler? UnhandledException;
    /// <summary>
    /// Raised when the ingress path receives a datagram whose leading type byte is not a recognised
    /// Synapse <see cref="PacketType"/>. Allows external protocols to piggyback on the UDP socket.
    /// </summary>
    internal event UnknownPacketReceivedHandler? UnknownPacketReceived;
    /// <summary>
    /// True when the ingress receive loop is running.
    /// </summary>
    internal bool IsRunning { get; private set; }
    /// <summary>
    /// True while the receive buffer is rented from the pool. Diagnostic surface.
    /// </summary>
    internal bool IsReceiveBufferRented => _receiveBuffer is not null;
    /// <summary>
    /// The UDP socket this engine receives from.
    /// </summary>
    private readonly Socket _socket;
    /// <summary>
    /// Engine configuration snapshot.
    /// </summary>
    private readonly SynapseConfig _config;
    /// <summary>
    /// Security provider for signature computation, blacklist, and rate limiting.
    /// </summary>
    private readonly SecurityProvider _security;
    /// <summary>
    /// Active connection table.
    /// </summary>
    private readonly ConnectionManager _connections;
    /// <summary>
    /// Transmission engine used to send acknowledgements and handshake responses.
    /// </summary>
    private readonly TransmissionEngine _sender;
    /// <summary>
    /// Telemetry counters for this engine.
    /// </summary>
    private readonly Telemetry _telemetry;
    /// <summary>
    /// Tracks the last probe-response tick per source IP to enforce the per-address rate limit.
    /// </summary>
    private readonly ConcurrentDictionary<IpKey, long> _natProbeLastResponseTicks = [];
    /// <summary>
    /// Monotonic <see cref="Clock.Ticks"/> of the last stale-entry eviction pass for <see cref="_natProbeLastResponseTicks"/>.
    /// </summary>
    private long _lastProbeEvictionTicks;
    /// <summary>
    /// Replay cache mapping handshake signature to the first-seen <see cref="Clock.Ticks"/> value.
    /// Prevents replayed handshakes from re-establishing connections after the original session ends.
    /// </summary>
    private readonly ConcurrentDictionary<ulong, long> _seenHandshakes = [];
    /// <summary>
    /// Monotonic <see cref="Clock.Ticks"/> of the last stale-entry eviction pass for <see cref="_seenHandshakes"/>.
    /// </summary>
    private long _lastHandshakeEvictionTicks;
    /// <summary>
    /// Every key in <see cref="_seenHandshakes"/> with its first-seen <see cref="Clock.Ticks"/>, oldest first.
    /// </summary>
    /// <remarks>
    /// Handshakes are cached in the order they arrive, so they also expire in that order, and the sweep removes them from the front
    /// of this queue instead of enumerating the table. Enumerating a ConcurrentDictionary allocates its enumerator, and a
    /// connected peer's handshake stays cached for twice the connection timeout, so the enumerating sweep allocated every second
    /// for that whole time, and once more when the entry finally expired.
    /// </remarks>
    private readonly Queue<(long SeenTicks, ulong ReplayKey)> _seenHandshakeOrder = new();
    /// <summary>
    /// Live entry count of the handshake replay cache. Diagnostic surface for verifying the cache stays bounded.
    /// </summary>
    internal int ReplayCacheCount => _seenHandshakes.Count;
    /// <summary>
    /// Live entry count of the replay cache's expiry queue, which must always equal <see cref="ReplayCacheCount"/>. Diagnostic surface
    /// for verifying the two are added to, expired and cleared together.
    /// </summary>
    internal int ReplayCacheOrderCount => _seenHandshakeOrder.Count;
    /// <summary>
    /// How long a replay-cache entry stays meaningful. Sized off the connection timeout so a handshake cannot be
    /// replayed within any window where the original session could still be alive.
    /// </summary>
    private long ReplayCacheEntryLifetimeTicks => _config.Connection.TimeoutMilliseconds * TimeSpan.TicksPerMillisecond * 2;

    /// <summary>
    /// True when received payloads are copied before being dispatched to event handlers.
    /// </summary>
    private readonly bool _isReceivedPayloadCopyEnabled;
    /// <summary>
    /// Keyed HMAC signing NAT challenge tokens. The key is generated once at construction and never transmitted.
    /// </summary>
    private readonly System.Security.Cryptography.HMACSHA256 _natChallengeHmac;
    /// <summary>
    /// Keyed HMAC signing handshake return-routability tokens. Keyed separately from
    /// <see cref="_natChallengeHmac"/> so a token minted for one exchange cannot be replayed into the other.
    /// </summary>
    private readonly System.Security.Cryptography.HMACSHA256 _handshakeChallengeHmac;
    /// <summary>
    /// Live connection count at or above which unknown endpoints must prove return-routability before any state is
    /// allocated for them, or <see cref="SynapseConfig.EffectiveUnlimitedValueUInt32"/> when the gate is disabled, or 0 when
    /// <see cref="SynapseConfig.MaximumConcurrentConnections"/> is set at or below <see cref="SecurityConfig.HandshakeChallengeThreshold"/>,
    /// so that every unknown endpoint is challenged.
    /// </summary>
    private readonly uint _handshakeChallengeThreshold;
    /// <summary>
    /// True when Ack batching is enabled and the interval is not unset.
    /// </summary>
    private readonly bool _isAckBatchingEnabled;
    /// <summary>
    /// True if SecurityConfig is enabled.
    /// </summary>
    private readonly bool _isSecurityEnabled;
    /// <summary>
    /// Effective reorder buffer cap: <see cref="SecurityConfig.MaximumOutOfOrderReliablePackets"/> converted from
    /// 0 (disabled) to <see cref="SynapseConfig.EffectiveUnlimitedValueUInt32"/> so the hot-path check is a single
    /// comparison with no zero guard.
    /// </summary>
    private readonly uint _effectiveMaximumOutOfOrderReliablePackets;
    /// <summary>
    /// Effective MTU: <see cref="SynapseConfig.MaximumTransmissionUnit"/> less the
    /// <see cref="IPacketTransform.ReservedBytes"/> of a configured <see cref="SynapseConfig.PacketTransform"/>, cached
    /// to avoid repeated config dereferences on the receive path. Payloads are reversed through the transform before
    /// any size accounting runs, so this is the ceiling an arriving segment payload is measured against.
    /// </summary>
    private readonly uint _effectiveMaximumTransmissionUnit;
    /// <summary>
    /// Optional layer that reverses each inbound payload before the packet is parsed, or null when
    /// <see cref="SynapseConfig.PacketTransform"/> was left unset.
    /// </summary>
    private readonly IPacketTransform? _packetTransform;
    /// <summary>
    /// Effective reassembled packet size cap: <see cref="SecurityConfig.MaximumReassembledPacketBytes"/> converted from
    /// 0 (disabled) to <see cref="SynapseConfig.EffectiveUnlimitedValueUInt32"/> so the hot-path check is a single
    /// comparison with no zero guard.
    /// </summary>
    private readonly uint _effectiveMaximumReassembledPacketSize;
    /// <summary>
    /// Effective connection cap: <see cref="SynapseConfig.MaximumConcurrentConnections"/> converted from
    /// 0 (disabled) to <see cref="SynapseConfig.EffectiveUnlimitedValueUInt32"/> so the handshake check is a single
    /// comparison with no zero guard.
    /// </summary>
    private readonly uint _effectiveMaximumConcurrentConnections;
    /// <summary>
    /// Effective per-poll receive budget: <see cref="SynapseConfig.MaximumReceivesPerPoll"/> converted from
    /// 0 (disabled) to <see cref="SynapseConfig.EffectiveUnlimitedValueUInt32"/>.
    /// </summary>
    private readonly uint _effectiveMaximumReceivesPerPoll;
    /// <summary>
    /// The most segments a received message may declare: <see cref="SegmentConfig.MaximumSegments"/>, or
    /// <see cref="PacketReassembler.MaximumSegmentCount"/> while that is <see cref="SegmentConfig.DisabledMaximumSegments"/>.
    /// </summary>
    private readonly uint _effectiveMaximumSegments;
    /// <summary>
    /// The most payload bytes one connection may hold waiting for a reliable gap, across its reorder buffer and its incomplete reliable
    /// messages: <see cref="SecurityConfig.MaximumBytesPerSecond"/>, or <see cref="UnlimitedHeldByteBudget"/> where that allowance is not
    /// enforced, because it is 0 or <see cref="SecurityConfig.Enabled"/> is false.
    /// </summary>
    /// <remarks>
    /// An out-of-order reliable packet or a reliable segment that would take a connection past it is dropped unacknowledged, and reported
    /// as the per-second rate limit reports a drop, so an honest sender resends it once the gap has drained. The segments of the message
    /// the gap waits on are held to it too: a peer holding a whole second of its allowance behind its own gap is sending far more than it
    /// should, and if that gap cannot fill, the peer's resends run out and the connection ends like any dead link. A connection marked
    /// <see cref="SynapseConnection.IsRateLimitExempt"/> skips the budget as it skips the rate limits.
    /// </remarks>
    private readonly ulong _heldByteBudget;
    /// <summary>
    /// The most reliable messages <see cref="SynapseConnection.SplitMessages"/> counts for one connection: the concurrent-assembly cap,
    /// at which the reassembler itself refuses one more, or the table's length where the cap is larger or disabled.
    /// </summary>
    private readonly int _splitMessageLimit;
    /// <summary>
    /// True where the budget applies and the reassembler can hold more messages than <see cref="_splitMessageLimit"/>, so a segment opening
    /// one the table has no room to count is dropped as past the budget rather than held uncounted.
    /// </summary>
    private readonly bool _uncountedSplitMessageRefusalEnabled;
    /// <summary>
    /// The least time between two segment acknowledgements one reliable message draws from duplicate segments:
    /// <see cref="ReliableConfig.ResendMilliseconds"/>, the interval an honest sender resends at.
    /// </summary>
    private readonly long _segmentAckIntervalTicks;
    /// <summary>
    /// True when this side asks for the session token on data packets, from <see cref="SecurityConfig.DataSessionTokenEnabled"/>.
    /// </summary>
    private readonly bool _dataSessionTokenEnabled;

    /// <summary>
    /// Window within which an inbound handshake is read as the peer's answer to one we just sent, rather than as a
    /// fresh request that would reset the session. Must comfortably exceed a real round trip.
    /// </summary>
    private const long HandshakeAnswerWindowTicks = TimeSpan.TicksPerSecond;
    /// <summary>
    /// Half the 16-bit reliable sequence space. A sequence this far or further past the next expected one is behind it: a resend of a
    /// packet already delivered.
    /// </summary>
    private const ushort SequenceHalfSpace = 32768;
    /// <summary>
    /// The value of <see cref="_heldByteBudget"/> where the budget is not applied, which no connection can reach, so the check stays one
    /// comparison.
    /// </summary>
    private const ulong UnlimitedHeldByteBudget = ulong.MaxValue;

    /// <summary>
    /// Violation detail reported when a peer declares a reassembled size above the configured ceiling.
    /// </summary>
    private const string ViolationSegmentAssemblyOversized = "Declared segment assembly size exceeds MaximumReassembledPacketBytes.";
    /// <summary>
    /// Violation detail reported when a segment reappears with a different segment count or reliability flag than
    /// the assembly it belongs to was opened with.
    /// </summary>
    private const string ViolationSegmentMismatch = "Segment resent with mismatched segment count or reliability flag.";
    /// <summary>
    /// Violation detail reported when a segment carries more payload than one transmission unit.
    /// </summary>
    private const string ViolationSegmentLargerThanTransmissionUnit = "Segment payload larger than the maximum transmission unit.";
    /// <summary>
    /// Violation detail reported when a peer holds more out-of-order reliable packets than the reorder buffer allows.
    /// </summary>
    private const string ViolationReorderBufferExceeded = "Reorder buffer capacity exceeded.";
    /// <summary>
    /// Violation detail reported when a datagram is larger than the receive buffer.
    /// </summary>
    private const string ViolationDatagramLargerThanBuffer = "Datagram larger than the receive buffer.";
    /// <summary>
    /// Violation detail reported when a packet header cannot be parsed.
    /// </summary>
    private const string ViolationHeaderParseFailure = "Header parse failure.";
    /// <summary>
    /// Violation detail reported when a packet declares a negative payload length.
    /// </summary>
    private const string ViolationNegativePayloadLength = "Negative payload length.";
    /// <summary>
    /// Violation detail reported when a filter refuses a packet as oversized.
    /// </summary>
    private const string ViolationFilterOversized = "Refused by the filter as oversized.";
    /// <summary>
    /// Violation detail reported when a filter refuses a packet from a blacklisted sender.
    /// </summary>
    private const string ViolationFilterBlacklisted = "Refused by the filter as blacklisted.";
    /// <summary>
    /// Violation detail reported when a filter refuses a packet for exceeding the rate limit.
    /// </summary>
    private const string ViolationFilterRateLimited = "Refused by the filter as rate limited.";
    /// <summary>
    /// Violation detail reported when a filter refuses a packet whose signature does not verify.
    /// </summary>
    private const string ViolationFilterSignatureFailure = "Refused by the filter for a signature failure.";
    /// <summary>
    /// Violation detail reported when a filter refuses a packet for a reason this engine does not name.
    /// </summary>
    private const string ViolationFilterRefused = "Refused by the filter.";
    /// <summary>
    /// Rejection detail reported when a handshake arrives while the server is at its connection limit.
    /// </summary>
    private const string RejectionConnectionLimitReached = "Connection limit reached.";
    /// <summary>
    /// Rejection detail reported when a handshake repeats one already seen.
    /// </summary>
    private const string RejectionHandshakeReplay = "Handshake replay detected.";
    /// <summary>
    /// Rejection detail reported when the configured handshake validator refuses a peer.
    /// </summary>
    private const string RejectionValidatorRefused = "Validator returned false.";

    /// <summary>
    /// Creates a new ingress engine bound to the provided socket.
    /// </summary>
    /// <param name="socket">The bound UDP socket to receive from.</param>
    /// <param name="config">Engine configuration snapshot.</param>
    /// <param name="security">Security provider for signature, blacklist, and rate-limit checks.</param>
    /// <param name="connections">Active connection table shared with the rest of the engine.</param>
    /// <param name="sender">Transmission engine used to emit acknowledgements and handshake responses.</param>
    /// <param name="telemetry">Telemetry counters for this engine instance.</param>
    internal IngressEngine(Socket socket, SynapseConfig config, SecurityProvider security, ConnectionManager connections, TransmissionEngine sender, Telemetry telemetry)
    {
        _socket = socket;
        _config = config;
        _security = security;
        _connections = connections;
        _sender = sender;
        _telemetry = telemetry;

        _isReceivedPayloadCopyEnabled = _config.ReceivedPayloadCopyEnabled;
        _isNatEnabled = _config.NatTraversal.Mode != NatTraversalMode.Disabled;
        _isAckBatchingEnabled = _config.Reliable.AckBatchingEnabled;
        _isSecurityEnabled = config.Security.Enabled;
        _dataSessionTokenEnabled = config.Security.DataSessionTokenEnabled;
        _packetTransform = config.PacketTransform;
        _effectiveMaximumTransmissionUnit = config.MaximumTransmissionUnit - (_packetTransform?.ReservedBytes ?? 0);
        _effectiveMaximumOutOfOrderReliablePackets = SynapseConfig.ToEffectiveLimit(config.Security.MaximumOutOfOrderReliablePackets);
        _effectiveMaximumReassembledPacketSize = SynapseConfig.ToEffectiveLimit(config.Security.MaximumReassembledPacketBytes);
        _effectiveMaximumConcurrentConnections = SynapseConfig.ToEffectiveLimit(config.MaximumConcurrentConnections);
        _effectiveMaximumReceivesPerPoll = SynapseConfig.ToEffectiveLimit(config.MaximumReceivesPerPoll);
        _handshakeChallengeThreshold = SynapseConfig.ToEffectiveLimit(config.Security.HandshakeChallengeThreshold);
        _effectiveMaximumSegments = config.Segment.MaximumSegments == SegmentConfig.DisabledMaximumSegments ? PacketReassembler.MaximumSegmentCount : config.Segment.MaximumSegments;

        uint effectiveMaximumConcurrentAssemblies = SynapseConfig.ToEffectiveLimit(config.Segment.MaximumConcurrentAssembliesPerConnection);
        _splitMessageLimit = (int)Math.Min(effectiveMaximumConcurrentAssemblies, SynapseConnection.SplitMessageTableLength);
        _segmentAckIntervalTicks = config.Reliable.ResendMilliseconds * TimeSpan.TicksPerMillisecond;

        /* The budget applies exactly where the byte allowance does. A client that sets no limits on its server therefore holds whatever a
         * gap in a large reliable snapshot needs, as it always has. */
        if (_isSecurityEnabled && config.Security.MaximumBytesPerSecond != SecurityConfig.DisabledMaximumBytesPerSecond)
        {
            _heldByteBudget = config.Security.MaximumBytesPerSecond;
            _uncountedSplitMessageRefusalEnabled = effectiveMaximumConcurrentAssemblies > SynapseConnection.SplitMessageTableLength;
        }
        else
            _heldByteBudget = UnlimitedHeldByteBudget;

        /* A connection cap at or below the threshold fills before the gate engages, so every slot would go to whoever sends a
         * handshake, from any source address, spoofed or not. Under such a cap every handshake from an unknown endpoint is
         * challenged instead, which costs a joining peer one round trip. A threshold of 0 still means never challenge. */
        if (config.MaximumConcurrentConnections is not SynapseConfig.DisabledMaximumConcurrentConnections && config.MaximumConcurrentConnections <= config.Security.HandshakeChallengeThreshold)
            _handshakeChallengeThreshold = 0;

        Span<byte> secret = stackalloc byte[32];

        System.Security.Cryptography.RandomNumberGenerator.Fill(secret);
        _natChallengeHmac = new(secret.ToArray());

        System.Security.Cryptography.RandomNumberGenerator.Fill(secret);
        _handshakeChallengeHmac = new(secret.ToArray());
    }

    /// <summary>
    /// Maximum UDP datagram size. The engine always receives into a buffer this large so that oversized datagrams
    /// are not silently truncated by the kernel, the security layer must see them to raise an Oversized violation.
    /// </summary>
    private const int MaximumUdpDatagramSize = 65535;
    /// <summary>
    /// Receive buffer rented for this engine's lifetime and reused across every <see cref="Drain"/>.
    /// </summary>
    private byte[]? _receiveBuffer;
    /// <summary>
    /// The received-segment bitmap written for a segment acknowledgement, reused for every one; the engine is single-threaded.
    /// </summary>
    private readonly byte[] _receivedBitmapBuffer = new byte[PacketHeader.SegmentAckBitmapSize];
    /// <summary>
    /// Buffer the reversed packet is assembled into, rented alongside <see cref="_receiveBuffer"/> and reused for every
    /// datagram. Null when no <see cref="SynapseConfig.PacketTransform"/> is configured, so an engine without one
    /// rents nothing extra.
    /// </summary>
    /// <remarks>
    /// A reversed packet is handed to the packet handlers straight out of this buffer, which makes it exactly as stable
    /// across a <see cref="SynapseManager.PacketReceived"/> handler as <see cref="_receiveBuffer"/> is under
    /// <see cref="SynapseConfig.ReceivedPayloadCopyEnabled"/> being false.
    /// </remarks>
    private byte[]? _transformBuffer;
    /// <summary>
    /// True while <see cref="Drain"/> is reading from the pooled buffers, so a <see cref="Stop"/> raised by a handler
    /// defers releasing them until the drain unwinds.
    /// </summary>
    private bool _isDraining;
    /// <summary>
    /// Holds a contiguous batch while its callbacks run. Only the active drain can use it. The first gap rents
    /// the list, each batch clears its references, and the stopped engine returns the list after the drain exits.
    /// </summary>
    private List<ReliablePayload>? _reorderedBatch;
    /// <summary>
    /// Caller-owned sockaddr the native receive fills per datagram, reused for the engine's lifetime. Replaces the
    /// SocketAddress, IPEndPoint and IPAddress that the managed any-sender receive creates every time.
    /// </summary>
    private byte[]? _receiveSockAddr;
#if !NET8_0_OR_GREATER
    /// <summary>
    /// True when this engine takes the native receive path. Engaged where the managed API cannot receive from an
    /// unspecified sender without allocating, which is every runtime lacking the SocketAddress overloads.
    /// Absent on net8.0, whose SocketAddress overloads already receive without allocating.
    /// </summary>
    private bool _isNativeReceiveEnabled;
#endif
    /// <summary>
    /// Wildcard source endpoint handed (by ref) to each blocking receive; the kernel overwrites it with the sender.
    /// </summary>
    private EndPoint? _anyEndPoint;
    /// <summary>
    /// The single remote the socket is OS-connected to when <see cref="SynapseConfig.ConnectedSocketEnabled"/> engaged, or null
    /// for the ordinary any-sender mode. A connected socket receives through the endpoint-free Receive call and every datagram
    /// is attributed to this stable instance, no per-datagram endpoint serialization or materialization on any runtime.
    /// </summary>
    private IPEndPoint? _connectedRemoteEndPoint;
#if NET8_0_OR_GREATER
    /// <summary>
    /// Reusable sender address the allocation-free receive overload fills per datagram, resolved against the connection
    /// table without materializing an <see cref="IPEndPoint"/>. The classic ref-EndPoint receive allocates a SocketAddress,
    /// an IPEndPoint, and an IPAddress per datagram; this instance replaces all three for every known sender.
    /// </summary>
    private SocketAddress? _receivedSocketAddress;
    /// <summary>
    /// Template endpoint <see cref="_receivedSocketAddress"/> materializes unknown senders through, handshake and
    /// violation paths still need a real <see cref="IPEndPoint"/>, and creating one is the exception, not the per-datagram rule.
    /// </summary>
    private IPEndPoint? _endPointTemplate;
#endif

    /// <summary>
    /// Allocates the receive buffer and marks the engine running. Called once by the manager before the first poll.
    /// </summary>
    public void Start()
    {
        _anyEndPoint = _socket.AddressFamily == AddressFamily.InterNetworkV6 ? new IPEndPoint(IPAddress.IPv6Any, 0) : new IPEndPoint(IPAddress.Any, 0);
#if NET8_0_OR_GREATER
        _receivedSocketAddress = new(_socket.AddressFamily);
        _endPointTemplate = (IPEndPoint)_anyEndPoint;
#endif
        _receiveBuffer = TrackedArrayPool<byte>.Rent(MaximumUdpDatagramSize);

        if (_packetTransform is not null)
            _transformBuffer = TrackedArrayPool<byte>.Rent(MaximumUdpDatagramSize);

        _receiveSockAddr = new byte[NativeSocket.SockAddrSize];

        /* Only worth engaging where the managed receive allocates. On NET8 the SocketAddress overload already
         * costs nothing, so the syscall binding buys nothing and is left alone. */
#if !NET8_0_OR_GREATER
        _isNativeReceiveEnabled = _config.NativeSocketEnabled && NativeSocket.IsSupported;
#endif
        IsRunning = true;
    }

    /// <summary>
    /// Attributes every future receive to the single remote the socket has been OS-connected to, switching the drain onto the
    /// endpoint-free Receive path.
    /// </summary>
    /// <param name="remoteEndPoint">The remote the socket is connected to.</param>
    public void SetConnectedRemote(IPEndPoint remoteEndPoint) => _connectedRemoteEndPoint = remoteEndPoint;

    /// <summary>
    /// Marks the engine stopped and returns the receive buffer to the pool.
    /// </summary>
    /// <remarks>
    /// A handler raised from inside <see cref="Drain"/> can stop the manager while a datagram is still being read out
    /// of the pooled buffers further up the stack. In that case only the running flag is cleared here, and the buffers
    /// and HMACs are released once the drain unwinds.
    /// </remarks>
    public void Stop()
    {
        IsRunning = false;

        if (_isDraining)
            return;

        ReleaseResources();
    }

    /// <summary>
    /// Drains every datagram currently buffered on the socket, running lowest-level filters and dispatching each
    /// to the packet handlers inline. Called once per engine poll on the host's thread; returns when the socket
    /// has nothing more to read. The kernel receive buffer (SO_RCVBUF) bounds how much can accumulate between polls.
    /// </summary>
    /// <param name="nowTicks">
    /// The tick this poll started at, reused for every datagram in the batch rather than re-read per datagram.
    /// <see cref="Clock.Ticks"/> is a QPC/vDSO call at roughly 20-30ns, an order of magnitude above anything else
    /// on this path, and a drain completes in microseconds, so per-datagram precision buys nothing against a 15s
    /// timeout or a 250ms resend interval.
    /// </param>
    public void Drain(long nowTicks)
    {
        // A nested poll must not overwrite a borrowed payload or release the outer drain's receive buffer.
        if (_isDraining)
            return;

        _isDraining = true;

        try
        {
            DrainCore(nowTicks);
        }
        finally
        {
            _isDraining = false;

            // A handler stopped the engine mid-drain, so the release Stop deferred happens now that nothing reads the buffers.
            if (!IsRunning)
                ReleaseResources();
        }
    }


    /// <summary>
    /// Periodic upkeep for this engine, driven from <see cref="SynapseManager.Poll"/>.
    /// Runs the replay-cache and NAT probe-table sweeps here rather than from the receive path: both are O(n) scans
    /// over tables an attacker sizes, and running them inline meant the pause landed on a timer the attacker chose.
    /// </summary>
    /// <param name="nowTicks">Current time in <see cref="DateTime.Ticks"/>.</param>
    internal void RunMaintenance(long nowTicks)
    {
        if (nowTicks - _lastHandshakeEvictionTicks > TimeSpan.TicksPerSecond)
        {
            _lastHandshakeEvictionTicks = nowTicks;
            RemoveExpiredHandshakeEntries(nowTicks, ReplayCacheEntryLifetimeTicks);
        }

        if (_isNatEnabled && nowTicks - _lastProbeEvictionTicks > TimeSpan.TicksPerSecond)
        {
            _lastProbeEvictionTicks = nowTicks;
            RemoveExpiredProbeLimitEntries(nowTicks, _config.NatTraversal.IntervalMilliseconds * TimeSpan.TicksPerMillisecond * 10);
        }
    }

    /// <summary>
    /// Returns the pooled buffers and disposes the challenge HMACs. Safe to call more than once.
    /// </summary>
    private void ReleaseResources()
    {
        if (_receiveBuffer is not null)
        {
            TrackedArrayPool<byte>.Return(_receiveBuffer, clearArray: false);
            _receiveBuffer = null;
        }

        if (_transformBuffer is not null)
        {
            TrackedArrayPool<byte>.Return(_transformBuffer, clearArray: false);
            _transformBuffer = null;
        }

        if (_reorderedBatch is not null)
            ListPool<ReliablePayload>.ReturnAndNullifyReference(ref _reorderedBatch);

        // The manager builds fresh ingress engines on every Start, so a stopped engine is never reused.
        _natChallengeHmac.Dispose();
        _handshakeChallengeHmac.Dispose();
    }

    /// <summary>
    /// Receives and dispatches datagrams for <see cref="Drain"/>, which owns the deferred release around it.
    /// </summary>
    /// <param name="nowTicks">The tick this poll started at.</param>
    private void DrainCore(long nowTicks)
    {
        if (_receiveBuffer is null)
            return;

        uint receivesThisPoll = 0;
        while (true)
        {
            // A handler stopped the engine, so nothing more is read from the buffers it is about to release.
            if (!IsRunning)
                break;

            /* Bounded work per poll. Without this the loop runs until the socket is empty, so traffic arriving
             * faster than the engine processes it keeps the loop fed and Poll never returns. The host frame loop
             * stalls for the duration of the flood. Counting every iteration rather than every successful receive
             * also guarantees forward progress: an error path that continues without consuming its datagram can no
             * longer spin here indefinitely. Whatever is left stays queued for the next poll.
             */
            if (receivesThisPoll >= _effectiveMaximumReceivesPerPoll)
                break;

            receivesThisPoll++;
            int receivedLength;
#if !NET8_0_OR_GREATER
            int nativeSockAddrLength = 0;
#endif
            EndPoint remoteEndPoint = _anyEndPoint!;

            try
            {
                /* Kept deliberately, despite costing a syscall per datagram on top of the receive. The alternative
                 * (non-blocking mode with WouldBlock as the exit condition) would halve the syscalls, but
                 * Blocking is a socket-wide property: every send would then have to handle WouldBlock too, turning
                 * a guaranteed send into a partial one under buffer pressure. The per-poll receive budget already
                 * bounds this loop, which was the actual hazard. */
                // Available (FIONREAD) reports the pending datagram bytes and is reliable across runtimes, whereas
                // Socket.Poll(0, SelectRead) under Unity's Mono can report no data on a UDP socket that has some, the
                // single-process loopback handshake stalls there while it connects under .NET. The socket stays in blocking
                // mode, so sends are unaffected, and because the engine is single-threaded a positive Available guarantees
                // ReceiveFrom will not block.
                if (_socket.Available == 0)
                    break;

                /* A connected socket receives through the endpoint-free Receive call, no endpoint is serialized or
                 * materialized on any runtime, which is the only zero-allocation receive Unity's Mono has at all. The kernel
                 * already filtered the datagram to the connected remote, so attribution is the stable stored instance. */
                if (_connectedRemoteEndPoint is not null)
                {
                    receivedLength = _socket.Receive(_receiveBuffer, 0, MaximumUdpDatagramSize, SocketFlags.None);
                }
#if NET8_0_OR_GREATER
                /* The SocketAddress overload fills the reusable instance in place. The classic ref-EndPoint overload below
                 * allocates a SocketAddress, an IPEndPoint, and an IPAddress for every datagram; netstandard2.1 has no
                 * allocation-free any-sender alternative, so only the modern build takes this path. */
                else
                {
                    receivedLength = _socket.ReceiveFrom(_receiveBuffer.AsSpan(0, MaximumUdpDatagramSize), SocketFlags.None, _receivedSocketAddress!);
                }
#else
                else if (_isNativeReceiveEnabled)
                {
                    /* recvfrom writes the sender into our own buffer, so nothing is created per datagram. The
                     * managed overload below allocates a SocketAddress, an IPEndPoint and an IPAddress every time. */
                    receivedLength = NativeSocket.ReceiveFrom(_socket, _receiveBuffer, MaximumUdpDatagramSize, _receiveSockAddr!, out nativeSockAddrLength);

                    /* A failed receive consumes only its own error, such as a connection reset reported for an earlier send, so the
                     * datagrams behind it are still read, as the managed path does. Ending the drain here let a stream of those
                     * reports starve every peer on the socket. */
                    if (receivedLength < 0)
                        continue;
                }
                else
                {
                    receivedLength = _socket.ReceiveFrom(_receiveBuffer, 0, MaximumUdpDatagramSize, SocketFlags.None, ref remoteEndPoint);
                }
#endif
            }
            catch (ObjectDisposedException)
            {
                break;
            }
            catch (SocketException socketException) when (socketException.SocketErrorCode is SocketError.Interrupted or SocketError.OperationAborted or SocketError.NotSocket)
            {
                // Socket closed during shutdown.
                break;
            }
            catch (SocketException socketException) when (socketException.SocketErrorCode == SocketError.MessageSize)
            {
                // Datagram larger than our buffer (should not happen with 64K, but be defensive).
                ViolationOccurred?.Invoke(new(IPAddress.Any, 0), 0, ViolationReason.Oversized, 0, LogEntry.Warning(ViolationDatagramLargerThanBuffer), ViolationAction.KickAndBlacklist);
                continue;
            }
            catch (SocketException)
            {
                // Datagram-specific error (e.g. a prior ICMP port-unreachable surfacing as ConnectionReset). Skip it.
                continue;
            }
            catch (Exception unexpectedException)
            {
                UnhandledException?.Invoke(unexpectedException);
                continue;
            }

            try
            {
                if (_connectedRemoteEndPoint is not null)
                {
                    HandleDatagram(_receiveBuffer, receivedLength, _connectedRemoteEndPoint, nowTicks);
                }
#if NET8_0_OR_GREATER
                /* A known sender resolves to its connection's stable endpoint without materializing anything; only an unknown
                 * sender (a handshake, probe, or violation, never the steady state) pays for a fresh IPEndPoint. */
                else
                {
                    IPEndPoint fromEndPoint = _connections.TryGetBySocketAddress(_receivedSocketAddress!, out SynapseConnection? resolvedConnection)
                        ? resolvedConnection!.RemoteEndPoint
                        : (IPEndPoint)_endPointTemplate!.Create(_receivedSocketAddress!);

                    HandleDatagram(_receiveBuffer, receivedLength, fromEndPoint, nowTicks, resolvedConnection);
                }
#else
                else if (_isNativeReceiveEnabled)
                {
                    /* An established peer resolves straight from the raw address the kernel filled. Only an unknown
                     * sender (a handshake, probe or violation, never the steady state) pays to materialise one. */
                    ulong addressKey = NativeSocket.ComputeAddressKey(_receiveSockAddr!, nativeSockAddrLength);

                    IPEndPoint? nativeEndPoint = _connections.TryGetByAddressKey(addressKey, out SynapseConnection? nativeConnection)
                        ? nativeConnection!.RemoteEndPoint
                        : NativeSocket.ToEndPoint(_receiveSockAddr!);

                    if (nativeEndPoint is not null)
                        HandleDatagram(_receiveBuffer, receivedLength, nativeEndPoint, nowTicks, nativeConnection);
                }
                else
                {
                    HandleDatagram(_receiveBuffer, receivedLength, (IPEndPoint)remoteEndPoint, nowTicks);
                }
#endif
            }
            catch (Exception unexpectedException)
            {
                // A single bad packet must not stop the drain.
                UnhandledException?.Invoke(unexpectedException);
            }
        }
    }

    /// <summary>
    /// Runs the lowest-level mitigations on one received datagram and dispatches it to the packet handlers.
    /// Established connections skip signature recomputation and blacklist lookup, those only apply at handshake
    /// time. Size and rate-limit checks still run for all senders.
    /// </summary>
    /// <param name="buffer">The raw receive buffer containing the datagram.</param>
    /// <param name="receivedLength">Number of valid bytes in <paramref name="buffer"/>.</param>
    /// <param name="fromEndPoint">The source endpoint of the datagram.</param>
    /// <param name="nowTicks">Monotonic timestamp for the current poll, resolved once by the caller.</param>
    /// <param name="resolvedConnection">Connection the caller already resolved for <paramref name="fromEndPoint"/>, or null to resolve it here.</param>
    private void HandleDatagram(byte[] buffer, int receivedLength, IPEndPoint fromEndPoint, long nowTicks, SynapseConnection? resolvedConnection = null)
    {
        FilterResult filterResult;
        ulong signature;

        /* The drain may already have resolved the sender while avoiding an endpoint materialisation; reuse that
         * rather than hashing the endpoint a second time for the same datagram. */
        SynapseConnection? synapseConnection = resolvedConnection;
        bool isEstablished = synapseConnection is not null || _connections.ConnectionsByEndPoint.TryGetValue(fromEndPoint, out synapseConnection);

        if (isEstablished)
        {
            signature = synapseConnection!.Signature;
            filterResult = _security.InspectEstablished(synapseConnection, receivedLength);
        }
        else
            filterResult = _security.InspectNew(fromEndPoint, receivedLength, out signature);

        if (filterResult is FilterResult.Allowed)
        {
            // Counted before the transform runs so telemetry, the rate limiter, and the oversize check all measure the
            // datagram as it actually crossed the wire.
            _telemetry.OnReceived(receivedLength);

            if (_packetTransform is not null && !TryTransformInbound(fromEndPoint, ref buffer, ref receivedLength))
            {
                _telemetry.OnSecurityDroppedReceived();
                ViolationOccurred?.Invoke(fromEndPoint, signature, ViolationReason.TransformRejected, receivedLength, logEntry: default, ViolationAction.Drop);

                return;
            }

            ProcessPacket(buffer, receivedLength, fromEndPoint, synapseConnection, nowTicks);

            return;
        }

        _telemetry.OnSecurityDroppedReceived();

        if (filterResult is FilterResult.Blacklisted)
        {
            // Blacklisted = REJECTION, not a per-packet violation. The peer is already known-bad.
            ConnectionFailed?.Invoke(fromEndPoint, ConnectionFailedReason.Blacklisted, ResolveFilterViolationDetails(filterResult));
            return;
        }

        /* A sender with no connection is dropped with nothing but the count above, here and wherever else this engine refuses one.
         * There is nothing to kick, and the source address is unauthenticated, so a violation would let anyone write a warning line
         * per datagram, churn the violation table, and spend another address's strikes toward a ban.
         *
         * An oversized datagram is dropped the same way from a peer that takes part in session tokens, or may yet: a datagram this
         * engine refuses unread cannot show the token, so it proves no more about its source than one from a stranger. A peer that
         * predates session tokens is still reported as it always was. */
        if (!isEstablished || (filterResult is FilterResult.Oversized && synapseConnection!.SessionTokenState is not SessionTokenState.Unsupported))
            return;

        ViolationReason violationReason = filterResult switch
        {
            FilterResult.Oversized => ViolationReason.Oversized,
            FilterResult.RateLimited => ViolationReason.RateLimitExceeded,
            _ => ViolationReason.Malformed
        };

        /* Rate limiting sheds load; it does not ban. Banning on a single threshold crossing turns a legitimate
         * burst into a lockout, and because the source address of an unauthenticated datagram is attacker-chosen it
         * also hands over a way to evict any endpoint that can be forged. Excess is dropped and nothing more. */
        ViolationAction violationAction = violationReason == ViolationReason.RateLimitExceeded
            ? ViolationAction.Drop
            : ViolationAction.KickAndBlacklist;

        ViolationOccurred?.Invoke(fromEndPoint, signature, violationReason, receivedLength, violationAction is ViolationAction.Drop ? default : LogEntry.Warning(ResolveFilterViolationDetails(filterResult)), violationAction);
    }

    /// <summary>
    /// Reverses the payload of an arriving packet through <see cref="_packetTransform"/> and repoints
    /// <paramref name="buffer"/> and <paramref name="receivedLength"/> at the rebuilt packet, header first.
    /// Datagrams whose leading byte is above <see cref="PacketHeader.HighestPacketTypeByte"/> belong to an external
    /// protocol piggybacking on the socket and pass through untouched, as do datagrams too short for the header they
    /// declare, which <see cref="ProcessPacket"/> already reports as malformed.
    /// </summary>
    /// <param name="fromEndPoint">The source endpoint of the datagram.</param>
    /// <param name="buffer">The receive buffer, replaced by the transform buffer when a payload was reversed.</param>
    /// <param name="receivedLength">Number of valid bytes, updated to the reversed packet's length.</param>
    /// <returns>True to keep processing the datagram, or false when the transform rejected it.</returns>
    private bool TryTransformInbound(IPEndPoint fromEndPoint, ref byte[] buffer, ref int receivedLength)
    {
        if (receivedLength <= 0)
            return true;

        byte typeByte = buffer[0];

        if (typeByte > PacketHeader.HighestPacketTypeByte)
            return true;

        PacketType packetType = (PacketType)typeByte;
        int headerSize = PacketHeader.ComputeHeaderSize(packetType);

        if (receivedLength < headerSize)
            return true;

        byte[] transformBuffer = _transformBuffer!;
        Buffer.BlockCopy(buffer, 0, transformBuffer, 0, headerSize);

        bool isTransformed = _packetTransform!.TryTransform(PacketTransformDirection.Inbound, packetType, fromEndPoint, buffer.AsSpan(headerSize, receivedLength - headerSize), transformBuffer.AsSpan(headerSize), out int writtenLength);

        // The unsigned compare also catches a negative length, so a transform that misreports what it wrote cannot
        // hand the packet handlers a length that runs off the end of the buffer.
        if (!isTransformed || (uint)writtenLength > (uint)(transformBuffer.Length - headerSize))
            return false;

        buffer = transformBuffer;
        receivedLength = headerSize + writtenLength;

        return true;
    }

    /// <summary>
    /// Parses a single received datagram and routes it to the appropriate handler (handshake, data, ack, disconnect, keep-alive, or NAT probe/challenge).
    /// </summary>
    /// <param name="buffer">The raw receive buffer containing the datagram.</param>
    /// <param name="length">Number of valid bytes in <paramref name="buffer"/>.</param>
    /// <param name="fromEndPoint">The source endpoint of the datagram.</param>
    /// <param name="synapseConnection">The connection this datagram was resolved to, or null when the sender is not an established peer.</param>
    /// <param name="nowTicks">Monotonic timestamp for the current poll, resolved once by the caller.</param>
    private void ProcessPacket(byte[] buffer, int length, IPEndPoint fromEndPoint, SynapseConnection? synapseConnection, long nowTicks)
    {
        // Fast path: unreliable unsegmented payload, the dominant case.
        // PacketType.None = 0, header is exactly one byte. Filter guarantees length > 0.
        // Skip PacketHeader.Read entirely; no other fields are needed.
        if (buffer[0] == (byte)PacketType.None)
        {
            if (synapseConnection is null)
            {
                _telemetry.OnSecurityDroppedReceived();
                return;
            }

            // A data packet without the session token, where this connection's data packets carry one, proves nothing about its sender.
            if (synapseConnection.DataSessionTokenState is not DataSessionTokenState.Disabled && !TryRemoveSessionToken(buffer, ref length, PacketHeader.TypeSize, synapseConnection))
                return;

            /* Stamped whatever the state, so this stays a truthful record of the last packet seen. A pending
             * session cannot be held open by that: its timeout is measured from
             * <see cref="SynapseConnection.HandshakeStartedTicks"/>, which inbound traffic never refreshes. */
            synapseConnection.LastReceivedTicks = nowTicks;

            // Drop early data before delivery. Reliable senders will retry after confirmation.
            if (!synapseConnection.CanReceiveData)
                return;

            int fastPayloadLength = length - PacketHeader.TypeSize;

            if (!_isReceivedPayloadCopyEnabled)
            {
                /* Zero-copy: the segment points straight into this engine's receive buffer, which is rented once in
                 * Start and reused for every datagram. Ownership stays here, so the delivery is flagged unrented and
                 * the subscriber must not return the array. */
                PayloadDelivered?.Invoke(synapseConnection, new(buffer, PacketHeader.TypeSize, fastPayloadLength), isReliable: false, isPayloadRented: false);
            }
            else
            {
                byte[] payloadCopyBuffer = TrackedArrayPool<byte>.Rent(fastPayloadLength);
                buffer.AsSpan(PacketHeader.TypeSize, fastPayloadLength).CopyTo(payloadCopyBuffer);
                PayloadDelivered?.Invoke(synapseConnection, new(payloadCopyBuffer, 0, fastPayloadLength), isReliable: false, isPayloadRented: true);
            }

            return;
        }

        if (buffer[0] > PacketHeader.HighestPacketTypeByte)
        {
            ProcessUnknownPacket(buffer, length, fromEndPoint, synapseConnection);
            return;
        }

        if (!PacketHeader.TryRead(buffer.AsSpan(0, length), out int headerSize, out PacketType type, out ushort sequence, out ushort segmentId, out byte segmentIndex, out byte segmentCount))
        {
            _telemetry.OnSecurityDroppedReceived();

            // A sender with no connection is only counted, and so is a peer that takes part in session tokens; see HandleDatagram.
            if (synapseConnection is { SessionTokenState: SessionTokenState.Unsupported })
                ViolationOccurred?.Invoke(fromEndPoint, _security.ComputeSignature(fromEndPoint, ReadOnlySpan<byte>.Empty), ViolationReason.Malformed, length, LogEntry.Warning(ViolationHeaderParseFailure), ViolationAction.KickAndBlacklist);

            return;
        }

        // Handshakes and NAT traffic need no connection. A keep-alive only updates an existing peer.
        switch (type)
        {
            case PacketType.Handshake:
                ProcessHandshake(fromEndPoint, buffer, headerSize, length);
                return;

            case PacketType.NatProbe:
                ProcessNatProbe(fromEndPoint);
                return;

            case PacketType.NatChallenge:
                ProcessNatChallengeExchange(fromEndPoint, buffer.AsSpan(headerSize, length - headerSize));
                return;

            case PacketType.KeepAlive when synapseConnection is not null:
                _ = TryAcceptControlPacket(buffer, ref length, headerSize, synapseConnection, nowTicks);
                return;
        }

        if (synapseConnection is null)
        {
            _telemetry.OnSecurityDroppedReceived();
            return;
        }

        switch (type)
        {
            case PacketType.Disconnect:
                if (TryAcceptControlPacket(buffer, ref length, headerSize, synapseConnection, nowTicks))
                    ProcessDisconnect(fromEndPoint, synapseConnection);

                return;

            case PacketType.SegmentAck:
                if (TryAcceptControlPacket(buffer, ref length, headerSize, synapseConnection, nowTicks))
                    ProcessSegmentAck(buffer, length, headerSize, synapseConnection, sequence);

                return;

            case PacketType.Ack:
                if (TryAcceptControlPacket(buffer, ref length, headerSize, synapseConnection, nowTicks))
                    ProcessAcks(buffer, length, synapseConnection, sequence);

                return;
        }

        // As on the fast path, and before anything is held, acknowledged or reported as a violation for the packet.
        if (synapseConnection.DataSessionTokenState is not DataSessionTokenState.Disabled && !TryRemoveSessionToken(buffer, ref length, headerSize, synapseConnection))
            return;

        /* See the note on the fast path for why this is stamped in every state.
         *
         * Unless both sides have SecurityConfig.DataSessionTokenEnabled on, data packets carry no session token, so a data packet forged
         * from a spoofed source does refresh this, holding a session alive after the real peer is gone. That is accepted risk by design for
         * the default, which does not spend bytes per data packet: damage is bounded to a held connection slot, and anyone able to forge
         * here can already inject payloads as that peer. */
        synapseConnection.LastReceivedTicks = nowTicks;

        // Pending and closing connections must not consume sequence numbers or acknowledge data.
        if (!synapseConnection.CanReceiveData)
            return;

        int payloadLength = length - headerSize;

        if (payloadLength < 0)
        {
            _telemetry.OnSecurityDroppedReceived();
            ViolationOccurred?.Invoke(fromEndPoint, synapseConnection.Signature, ViolationReason.Malformed, length, LogEntry.Warning(ViolationNegativePayloadLength), ViolationAction.KickAndBlacklist);
            return;
        }

        if (type is PacketType.Batch or PacketType.ReliableBatch)
        {
            ArraySegment<byte> batch = new(buffer, headerSize, payloadLength);

            // Reject the entire datagram before delivering a prefix or acknowledging a malformed sequence.
            if (!synapseConnection.IsBatchingSupported || length > _effectiveMaximumTransmissionUnit || !IsValidBatch(batch.AsSpan()))
            {
                _telemetry.OnSecurityDroppedReceived();
                return;
            }

            if (type is PacketType.ReliableBatch)
                ProcessReliablePacket(batch, length, fromEndPoint, synapseConnection, sequence, isBatch: true);
            else
                DeliverBatch(synapseConnection, batch, isReliable: false);

            return;
        }

        if (type is PacketType.Reliable)
        {
            ProcessReliablePacket(new(buffer, headerSize, payloadLength), length, fromEndPoint, synapseConnection, sequence);
            return;
        }

        // The marker occupies one reliable position. Even empty application messages own a non-null buffer.
        if (type == PacketType.ReliableSegmented && segmentIndex == PacketHeader.SegmentFaultIndex && segmentCount == 0 && payloadLength == 0)
        {
            DeliverOrdered(synapseConnection, sequence, default);
            return;
        }

        if (type is not (PacketType.Segmented or PacketType.ReliableSegmented))
            return;

        /* Ungated: a bound on memory a remote peer controls is not a switchable feature. The product is a
         * sound upper bound only because TryReassemble now refuses any segment larger than the MTU; widened
         * to ulong so a large configured MTU cannot wrap the multiplication. */
        if ((ulong)segmentCount * _effectiveMaximumTransmissionUnit > _effectiveMaximumReassembledPacketSize)
        {
            _telemetry.OnSecurityDroppedReceived();
            ViolationOccurred?.Invoke(fromEndPoint, synapseConnection.Signature, ViolationReason.Oversized, length, LogEntry.Warning(ViolationSegmentAssemblyOversized), ViolationAction.KickAndBlacklist);
            return;
        }

        if (type == PacketType.ReliableSegmented)
        {
            if (_config.Segment.ReliableEnabled)
                ProcessReliableSegment(new(buffer, headerSize, payloadLength), length, fromEndPoint, synapseConnection, sequence, segmentId, segmentIndex, segmentCount, nowTicks);
        }
        else if (_config.Segment.UnreliableMode != UnreliableSegmentMode.Disabled)
            ProcessUnreliableSegment(new(buffer, headerSize, payloadLength), length, fromEndPoint, synapseConnection, segmentId, segmentIndex, segmentCount, nowTicks);
    }

    /// <summary>
    /// Offers a datagram outside the Synapse type range to the configured external protocol handler.
    /// </summary>
    /// <param name="buffer">The borrowed receive buffer.</param>
    /// <param name="length">The length of the datagram in bytes.</param>
    /// <param name="fromEndPoint">The endpoint that sent the datagram.</param>
    /// <param name="synapseConnection">The connection for the sender, or null for an unknown endpoint.</param>
    private void ProcessUnknownPacket(byte[] buffer, int length, IPEndPoint fromEndPoint, SynapseConnection? synapseConnection)
    {
        /* UnknownPacketsEnabled value is not cached
         * because this condition is rare. */
        if (!_config.Security.UnknownPacketsEnabled)
        {
            _telemetry.OnSecurityDroppedReceived();

            // A sender with no connection is only counted, and so is a peer that takes part in session tokens; see HandleDatagram.
            if (synapseConnection is { SessionTokenState: SessionTokenState.Unsupported })
                ViolationOccurred?.Invoke(fromEndPoint, synapseConnection.Signature, ViolationReason.UnknownPacket, length, logEntry: default, ViolationAction.KickAndBlacklist);

            return;
        }

        FilterResult unknownFilterResult = UnknownPacketReceived?.Invoke(fromEndPoint, new(buffer, 0, length)) ?? FilterResult.Allowed;

        if (unknownFilterResult != FilterResult.Allowed)
        {
            _telemetry.OnSecurityDroppedReceived();

            if (synapseConnection is { SessionTokenState: SessionTokenState.Unsupported })
                ViolationOccurred?.Invoke(fromEndPoint, synapseConnection.Signature, ViolationReason.UnknownPacket, length, LogEntry.Warning(ResolveFilterViolationDetails(unknownFilterResult)), ViolationAction.KickAndBlacklist);
        }
    }

    /// <summary>
    /// Reports a verified disconnect before tearing down the peer.
    /// </summary>
    /// <param name="fromEndPoint">The endpoint that sent the datagram.</param>
    /// <param name="synapseConnection">The connection that received the datagram.</param>
    private void ProcessDisconnect(IPEndPoint fromEndPoint, SynapseConnection synapseConnection)
    {
        /* Reported before the teardown, so the violation's observers still find the connection live, and torn down
         * whatever action was settled. A kick has already torn it down, which the teardown checks for, and a handler
         * that stopped the engine has released it, so nothing more is done then. */
        ViolationOccurred?.Invoke(fromEndPoint, synapseConnection.Signature, ViolationReason.PeerDisconnect, packetSize: 0, logEntry: default, ViolationAction.Ignore);

        if (IsRunning)
            TeardownRequested?.Invoke(synapseConnection);
    }

    /// <summary>
    /// Records a selective acknowledgement and releases the message once all transmitted segments are acknowledged.
    /// </summary>
    /// <param name="buffer">The borrowed receive buffer.</param>
    /// <param name="length">The length of the datagram in bytes.</param>
    /// <param name="headerSize">The number of bytes before the payload.</param>
    /// <param name="synapseConnection">The connection that received the datagram.</param>
    /// <param name="sequence">The reliable sequence of the message.</param>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private void ProcessSegmentAck(byte[] buffer, int length, int headerSize, SynapseConnection synapseConnection, ushort sequence)
    {
        /* Selective acknowledgement: the peer is telling us which segments of this message it already
         * holds, so the retransmit sweep can skip them instead of resending the whole thing. */
        if (synapseConnection.PendingReliableQueue.TryGetValue(sequence, out SynapseConnection.PendingReliable? partiallyAcked))
        {
            int bitmapLength = length - headerSize;

            // A packet the send throttle still holds cannot all have arrived, so a report claiming it has is not released on.
            if (bitmapLength > 0 && partiallyAcked.ApplyAckedBitmap(buffer.AsSpan(headerSize, bitmapLength)) && !partiallyAcked.IsQueued)
            {
                // Every segment confirmed: the message is delivered, so drop it like a full ack would.
                synapseConnection.PendingReliableQueue.Remove(sequence);
                SynapseConnection.ReleasePendingReliable(partiallyAcked);

                if (synapseConnection.IsClosing && synapseConnection.PendingReliableQueue.Count == 0)
                    DeliveryCompleted?.Invoke(synapseConnection);
            }
        }
    }

    /// <summary>
    /// Releases acknowledged messages before testing whether a graceful close can finish.
    /// </summary>
    /// <param name="buffer">The borrowed receive buffer.</param>
    /// <param name="length">The length of the datagram in bytes.</param>
    /// <param name="synapseConnection">The connection that received the datagram.</param>
    /// <param name="sequence">The first sequence, already read from the header.</param>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private void ProcessAcks(byte[] buffer, int length, SynapseConnection synapseConnection, ushort sequence)
    {
        /* An ack datagram carries one or more sequences packed back to back after the type byte. Remove
         * each immediately (stopping retransmission and freeing backpressure) and return its buffer now:
         * the engine is single-threaded, so no retransmit can be reading it concurrently. */
        for (int offset = PacketHeader.TypeSize + PacketHeader.SequenceSize; ; offset += PacketHeader.SequenceSize)
        {
            if (synapseConnection.PendingReliableQueue.Remove(sequence, out SynapseConnection.PendingReliable? acked))
            {
                /* A packet the send throttle still holds has not been sent, so an acknowledgement of it is not genuine. It goes
                 * back rather than being released, which would free the bytes the queue is still waiting to send. */
                if (acked.IsQueued)
                    synapseConnection.PendingReliableQueue[sequence] = acked;
                else
                    SynapseConnection.ReleasePendingReliable(acked);
            }

            if (offset + PacketHeader.SequenceSize > length)
                break;

            sequence = BinaryPrimitives.ReadUInt16LittleEndian(buffer.AsSpan(offset));
        }

        // The last acknowledgement a connection closing after delivery was waiting for is what lets it close.
        if (synapseConnection.IsClosing && synapseConnection.PendingReliableQueue.Count == 0)
            DeliveryCompleted?.Invoke(synapseConnection);
    }

    /// <summary>
    /// Checks the receive budget before taking ownership of an unsegmented reliable payload.
    /// </summary>
    /// <param name="payload">The payload borrowed from the receive buffer.</param>
    /// <param name="length">The length of the datagram in bytes.</param>
    /// <param name="fromEndPoint">The endpoint that sent the datagram.</param>
    /// <param name="synapseConnection">The connection that received the datagram.</param>
    /// <param name="sequence">The reliable sequence of the message.</param>
    /// <param name="isBatch">Whether this sequence carries multiple messages.</param>
    private void ProcessReliablePacket(ArraySegment<byte> payload, int length, IPEndPoint fromEndPoint, SynapseConnection synapseConnection, ushort sequence, bool isBatch = false)
    {
        /* An out-of-order packet is held until its gap fills, so it has to fit the budget before it is acknowledged. One that
         * does not is dropped unacknowledged, and the sender resends it once the gap has drained. */
        if (sequence != synapseConnection.NextExpectedSequence && IsOutOfOrderPacketPastBudget(synapseConnection, sequence, payload.Count))
        {
            ReportHeldByteBudgetExceeded(fromEndPoint, synapseConnection, length);
            return;
        }

        byte[] payloadBuffer = TrackedArrayPool<byte>.Rent(payload.Count);
        payload.AsSpan().CopyTo(payloadBuffer);
        DeliverOrdered(synapseConnection, sequence, new(payloadBuffer, 0, payload.Count), isBatch);
    }

    /// <summary>
    /// Accounts for held bytes and reports missing segments until the message can enter ordered delivery.
    /// </summary>
    /// <param name="segment">The segment borrowed from the receive buffer.</param>
    /// <param name="length">The length of the datagram in bytes.</param>
    /// <param name="fromEndPoint">The endpoint that sent the datagram.</param>
    /// <param name="synapseConnection">The connection that received the datagram.</param>
    /// <param name="sequence">The reliable sequence of the message.</param>
    /// <param name="segmentId">The identifier shared by the segments of this message.</param>
    /// <param name="segmentIndex">The zero-based position of the segment.</param>
    /// <param name="segmentCount">The number of segments in the message.</param>
    /// <param name="nowTicks">The timestamp of this poll.</param>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private void ProcessReliableSegment(ArraySegment<byte> segment, int length, IPEndPoint fromEndPoint, SynapseConnection synapseConnection, ushort sequence, ushort segmentId, byte segmentIndex, byte segmentCount, long nowTicks)
    {
        PacketReassembler reassembler = GetOrRentReassembler(synapseConnection);
        int splitMessageIndex = synapseConnection.FindSplitMessage(segmentId);
        bool hasSplitMessageRoom = splitMessageIndex != SynapseConnection.UnsetSplitMessageIndex || synapseConnection.SplitMessageCount < _splitMessageLimit;

        // Held until its message completes, so a segment past the budget is dropped before it is stored; the sender resends it.
        if (IsReliableSegmentPastBudget(synapseConnection, segment.Count, hasSplitMessageRoom))
        {
            ReportHeldByteBudgetExceeded(fromEndPoint, synapseConnection, length);
            return;
        }

        /* Read straight out of the receive buffer. TryReassemble copies each segment into the
         * assembly's own storage anyway, so renting an intermediate buffer just to copy into it and
         * immediately return it was a second copy and a pool round-trip per segment. */
        bool isAssembled = reassembler.TryReassemble(segmentId, segmentIndex, segmentCount, segment, isReliable: true, nowTicks, out ArraySegment<byte> assembledPayload, out bool isProtocolViolation, out bool isDuplicateSegment);

        if (isAssembled)
        {
            if (splitMessageIndex != SynapseConnection.UnsetSplitMessageIndex)
                synapseConnection.RemoveSplitMessage(splitMessageIndex);

            DeliverOrdered(synapseConnection, sequence, assembledPayload);

            return;
        }

        /* The reassembler stored a new segment of a well-formed message it had room for, so it is counted. A message it discards
         * for a contradicting segment keeps its entry until the entry expires: only a peer breaking the protocol sends one, and
         * the bytes still counted come out of that peer's own allowance. */
        if (!isDuplicateSegment && !isProtocolViolation && hasSplitMessageRoom && segmentIndex < segmentCount && segmentCount <= _effectiveMaximumSegments)
            splitMessageIndex = synapseConnection.AddSplitMessageBytes(splitMessageIndex, segmentId, segment.Count, nowTicks);

        if (isDuplicateSegment || segmentIndex == segmentCount - 1)
        {
            /* Report what we hold, so the sender repairs the gap instead of resending the message.
             *
             * Two triggers. The last segment arriving while the assembly is still incomplete means the
             * burst finished and something was lost. Reporting immediately avoids the sender's first
             * blind retransmit of everything. A duplicate segment covers the case where the last one
             * was itself lost, so the only signal is the sender retransmitting.
             *
             * A duplicate draws a report at most once per resend interval for its message: resending a held
             * segment costs a few bytes, and every report is a full bitmap. It is paced rather than dropped,
             * because a sender whose final acknowledgement was lost recovers the message through it. */
            if ((!isDuplicateSegment || synapseConnection.IsSegmentAckDue(splitMessageIndex, nowTicks, _segmentAckIntervalTicks))
                && reassembler.TryWriteReceivedBitmap(segmentId, isReliable: true, new(_receivedBitmapBuffer), out _))
            {
                synapseConnection.RecordSegmentAck(splitMessageIndex, nowTicks);
                _sender.SendSegmentAck(synapseConnection, sequence, _receivedBitmapBuffer);
            }
        }
        else if (isProtocolViolation)
            ReportSegmentViolation(fromEndPoint, synapseConnection, segment.Count, length);
    }

    /// <summary>
    /// Delivers the assembled rental as soon as the last missing unreliable segment arrives.
    /// </summary>
    /// <param name="segment">The segment borrowed from the receive buffer.</param>
    /// <param name="length">The length of the datagram in bytes.</param>
    /// <param name="fromEndPoint">The endpoint that sent the datagram.</param>
    /// <param name="synapseConnection">The connection that received the datagram.</param>
    /// <param name="segmentId">The identifier shared by the segments of this message.</param>
    /// <param name="segmentIndex">The zero-based position of the segment.</param>
    /// <param name="segmentCount">The number of segments in the message.</param>
    /// <param name="nowTicks">The timestamp of this poll.</param>
    private void ProcessUnreliableSegment(ArraySegment<byte> segment, int length, IPEndPoint fromEndPoint, SynapseConnection synapseConnection, ushort segmentId, byte segmentIndex, byte segmentCount, long nowTicks)
    {
        // See the reliable case: the assembly copies internally, so the intermediate rental was dead weight.
        PacketReassembler reassembler = GetOrRentReassembler(synapseConnection);

        if (reassembler.TryReassemble(segmentId, segmentIndex, segmentCount, segment, isReliable: false, nowTicks, out ArraySegment<byte> assembledPayload, out bool isProtocolViolation, out _))
            PayloadDelivered?.Invoke(synapseConnection, assembledPayload, isReliable: false, isPayloadRented: true);
        else if (isProtocolViolation)
            ReportSegmentViolation(fromEndPoint, synapseConnection, segment.Count, length);
    }

    /// <summary>
    /// Accepts a disconnect, keep-alive, acknowledgement or segment acknowledgement from an established peer when it ends with the
    /// session token this side expects, or the peer predates session tokens: <paramref name="length"/> then stops short of the token, and
    /// the packet is stamped as received. Anything else is dropped and counted.
    /// </summary>
    /// <param name="buffer">The raw receive buffer containing the datagram.</param>
    /// <param name="length">The datagram's length, set to exclude the session token when the packet is accepted.</param>
    /// <param name="headerSize">The size of the packet's header, which the token must not overlap.</param>
    /// <param name="synapseConnection">The connection the datagram was resolved to.</param>
    /// <param name="nowTicks">Monotonic timestamp for the current poll.</param>
    /// <returns>True when the packet may be acted on.</returns>
    /// <remarks>
    /// Each of these packets ends the session, holds it open, or releases reliable messages the peer may never have received, and a
    /// source address proves nothing over UDP. The token opened every handshake nonce this side sent on the connection, so only a
    /// sender that received one of those handshakes knows it. A packet without it is never reported as a violation, because nothing
    /// about it can be pinned on the peer whose address it carries.
    /// </remarks>
    private bool TryAcceptControlPacket(byte[] buffer, ref int length, int headerSize, SynapseConnection synapseConnection, long nowTicks)
    {
        if (synapseConnection.SessionTokenState is not SessionTokenState.Unsupported && !TryRemoveSessionToken(buffer, ref length, headerSize, synapseConnection))
            return false;

        // See the note on the fast path for why this is stamped in every state.
        synapseConnection.LastReceivedTicks = nowTicks;

        return true;
    }

    /// <summary>
    /// Takes the session token this side expects off the end of a packet from an established peer: <paramref name="length"/> then stops
    /// short of it. A packet that does not end with it is dropped and counted, never reported as a violation, because nothing about it
    /// can be pinned on the peer whose address it carries.
    /// </summary>
    /// <param name="buffer">The raw receive buffer containing the datagram.</param>
    /// <param name="length">The datagram's length, set to exclude the session token when it is there.</param>
    /// <param name="headerSize">The size of the packet's header, which the token must not overlap.</param>
    /// <param name="synapseConnection">The connection the datagram was resolved to.</param>
    /// <returns>True when the packet ended with the token.</returns>
    /// <remarks>One 4-byte comparison, allocating nothing.</remarks>
    private bool TryRemoveSessionToken(byte[] buffer, ref int length, int headerSize, SynapseConnection synapseConnection)
    {
        int sessionTokenOffset = length - PacketHeader.SessionTokenSize;

        if (sessionTokenOffset < headerSize || BinaryPrimitives.ReadUInt32LittleEndian(buffer.AsSpan(sessionTokenOffset)) != synapseConnection.LocalSessionToken)
        {
            _telemetry.OnSecurityDroppedReceived();

            return false;
        }

        length = sessionTokenOffset;

        return true;
    }

    /// <summary>
    /// Reports a segment the reassembler refused as a protocol violation, naming which check it failed.
    /// </summary>
    /// <param name="fromEndPoint">The sender.</param>
    /// <param name="synapseConnection">The sender's connection.</param>
    /// <param name="payloadLength">The segment's payload length.</param>
    /// <param name="length">The whole datagram's length.</param>
    private void ReportSegmentViolation(IPEndPoint fromEndPoint, SynapseConnection synapseConnection, int payloadLength, int length)
    {
        _telemetry.OnSecurityDroppedReceived();

        if (payloadLength > _effectiveMaximumTransmissionUnit)
            ViolationOccurred?.Invoke(fromEndPoint, synapseConnection.Signature, ViolationReason.Oversized, length, LogEntry.Warning(ViolationSegmentLargerThanTransmissionUnit), ViolationAction.KickAndBlacklist);
        else
            ViolationOccurred?.Invoke(fromEndPoint, synapseConnection.Signature, ViolationReason.Malformed, length, LogEntry.Warning(ViolationSegmentMismatch), ViolationAction.KickAndBlacklist);
    }

    /// <summary>
    /// Returns the existing reassembler for <paramref name="synapseConnection"/>, or rents a fresh one from the pool and atomically assigns it.
    /// If two threads race, the loser's instance is returned to the pool and the winner's instance is used.
    /// </summary>
    /// <param name="synapseConnection">The connection whose reassembler is needed.</param>
    /// <returns>The initialised <see cref="PacketReassembler"/> assigned to the connection.</returns>
    private PacketReassembler GetOrRentReassembler(SynapseConnection synapseConnection) => synapseConnection.Reassembler ?? RentReassembler(synapseConnection);

    /// <summary>
    /// Initializes a reassembler for the connection, returning the spare if another thread assigned one first.
    /// </summary>
    /// <param name="synapseConnection">The connection receiving a segmented message.</param>
    /// <returns>The reassembler held by the connection.</returns>
    private PacketReassembler RentReassembler(SynapseConnection synapseConnection)
    {
        PacketReassembler rented = ResettableObjectPool<PacketReassembler>.Rent();
        rented.Initialize(_effectiveMaximumTransmissionUnit, _effectiveMaximumSegments, _config.Segment.MaximumConcurrentAssembliesPerConnection);

        PacketReassembler? existing = Interlocked.CompareExchange(ref synapseConnection.Reassembler, rented, null);

        if (existing is not null)
        {
            ResettableObjectPool<PacketReassembler>.Return(rented);
            return existing;
        }

        return rented;
    }

    /// <summary>
    /// True when an out-of-order reliable packet would be held past <see cref="_heldByteBudget"/>: it is ahead of the gap rather than a
    /// resend of a packet already delivered, it is not held already, and its bytes would take the connection past the budget.
    /// </summary>
    /// <param name="synapseConnection">The connection the packet arrived on.</param>
    /// <param name="sequence">The packet's sequence, which is not the next expected one.</param>
    /// <param name="payloadLength">The packet's payload length.</param>
    /// <returns>True when the packet must be dropped without being acknowledged.</returns>
    private bool IsOutOfOrderPacketPastBudget(SynapseConnection synapseConnection, ushort sequence, int payloadLength)
    {
        // Behind the gap, it is a resend of a delivered packet, which is acknowledged again and never held.
        if (unchecked((ushort)(sequence - synapseConnection.NextExpectedSequence)) >= SequenceHalfSpace)
            return false;

        // The exemption is read only past the budget. A packet already held lost its acknowledgement, which is sent again, and adds nothing.
        return synapseConnection.HeldByteCount + (uint)payloadLength > _heldByteBudget
            && !synapseConnection.IsRateLimitExempt
            && !synapseConnection.ReorderBuffer.ContainsKey(sequence);
    }

    /// <summary>
    /// True when a reliable segment would be held past the budget: its bytes would take what the connection holds waiting for a gap past
    /// it, or it would open a message the reassembler can hold but <see cref="SynapseConnection.SplitMessages"/> has no room to count.
    /// </summary>
    /// <param name="synapseConnection">The connection the segment arrived on.</param>
    /// <param name="payloadLength">The segment's payload length.</param>
    /// <param name="hasSplitMessageRoom">True when the segment's message has an entry or there is room to open one.</param>
    /// <returns>True when the segment must be dropped.</returns>
    /// <remarks>Within the budget this costs one addition and one comparison; the exemption is read only past it.</remarks>
    private bool IsReliableSegmentPastBudget(SynapseConnection synapseConnection, int payloadLength, bool hasSplitMessageRoom)
    {
        bool isPastBudget = synapseConnection.HeldByteCount + (uint)payloadLength > _heldByteBudget || (!hasSplitMessageRoom && _uncountedSplitMessageRefusalEnabled);

        return isPastBudget && !synapseConnection.IsRateLimitExempt;
    }

    /// <summary>
    /// Reports a datagram dropped because it would take what its connection holds waiting for a gap past the budget, exactly as the
    /// per-second rate limit reports one: counted in <see cref="Telemetry.PacketsDroppedIn"/> and raised as
    /// <see cref="ViolationReason.RateLimitExceeded"/> with <see cref="ViolationAction.Drop"/> and no log entry, so it never kicks or bans.
    /// </summary>
    /// <param name="fromEndPoint">The sender.</param>
    /// <param name="synapseConnection">The sender's connection.</param>
    /// <param name="length">The whole datagram's length.</param>
    private void ReportHeldByteBudgetExceeded(IPEndPoint fromEndPoint, SynapseConnection synapseConnection, int length)
    {
        _telemetry.OnSecurityDroppedReceived();
        ViolationOccurred?.Invoke(fromEndPoint, synapseConnection.Signature, ViolationReason.RateLimitExceeded, length, logEntry: default, ViolationAction.Drop);
    }

    /// <summary>
    /// Delivers reliable payloads in order and drains consecutive packets held behind a gap.
    /// </summary>
    /// <param name="synapseConnection">The connection the payload belongs to.</param>
    /// <param name="sequence">The sequence number of the arriving packet.</param>
    /// <param name="payload">The payload bytes to deliver.</param>
    /// <param name="isBatch">Whether this sequence carries multiple messages.</param>
    /// <remarks>
    /// Every payload reaching this method is backed by a buffer rented from <see cref="TrackedArrayPool{T0}"/>, whether it
    /// arrived unsegmented, was reassembled, or was held in the reorder buffer. Ownership therefore always transfers to
    /// the delivery, and the buffer is returned here on each path that drops a payload instead of delivering it.
    /// </remarks>
    private void DeliverOrdered(SynapseConnection synapseConnection, ushort sequence, ArraySegment<byte> payload, bool isBatch = false)
    {
        // Only complete messages within budget arrive here. A retransmission still needs its acknowledgement.
        EnqueueOrSendAck(synapseConnection, sequence);

        if (sequence != synapseConnection.NextExpectedSequence)
        {
            // Half-space comparison: if (sequence - NextExpectedSequence) wraps past the midpoint,
            // the sequence is "behind", a retransmit of an already-delivered packet. Discard it.
            if (unchecked((ushort)(sequence - synapseConnection.NextExpectedSequence)) >= SequenceHalfSpace)
            {
                if (payload.Array is not null)
                    TrackedArrayPool<byte>.Return(payload.Array);
                return;
            }

            // Out of order - buffer (only if not already received).
            /* Ungated for the same reason as the assembly bound above: with Security.Enabled false the half-space
             * check still admits sequences up to 32,767 ahead, so one peer could pin that many pooled payload
             * buffers by never sending the gap. */
            if (synapseConnection.ReorderBuffer.Count >= _effectiveMaximumOutOfOrderReliablePackets)
            {
                if (payload.Array is not null)
                    TrackedArrayPool<byte>.Return(payload.Array);

                ViolationOccurred?.Invoke(synapseConnection.RemoteEndPoint, synapseConnection.Signature, ViolationReason.Oversized, 0, LogEntry.Warning(ViolationReorderBufferExceeded), ViolationAction.KickAndBlacklist);
                return;
            }

            if (synapseConnection.ReorderBuffer.TryAdd(sequence, (payload, isBatch)))
                synapseConnection.ReorderBufferByteCount += (uint)payload.Count;
            else if (payload.Array is not null)
                TrackedArrayPool<byte>.Return(payload.Array);

            return;
        }

        synapseConnection.NextExpectedSequence++;

        // Most arrivals have nothing waiting behind them. When a gap closes, take the next payload in one lookup.
        if (synapseConnection.ReorderBuffer.Count == 0 || !synapseConnection.ReorderBuffer.Remove(synapseConnection.NextExpectedSequence, out ReliablePayload nextPayload))
        {
            DeliverReliable(synapseConnection, (payload, isBatch), sequence);
            return;
        }

        DeliverReorderedBatch(synapseConnection, (payload, isBatch), nextPayload, sequence);
    }

    /// <summary>
    /// Detaches contiguous messages before the first callback and returns any that a stop prevents from being delivered.
    /// </summary>
    /// <param name="synapseConnection">The connection whose gap just closed.</param>
    /// <param name="payload">The reliable payload that closed the gap.</param>
    /// <param name="nextPayload">The first buffered payload after the gap.</param>
    /// <param name="firstSequence">Sequence that closed the gap, before advancing through the queued messages.</param>
    private void DeliverReorderedBatch(SynapseConnection synapseConnection, ReliablePayload payload, ReliablePayload nextPayload, ushort firstSequence)
    {
        /* This packet closed a gap, so drain everything now contiguous. The batch is assembled before any handler
         * runs, so the reorder buffer and sequence are fully settled if a callback re-enters the engine. */
        List<ReliablePayload> toDeliver = _reorderedBatch ??= ListPool<ReliablePayload>.Rent();
        toDeliver.Add(payload);

        do
        {
            synapseConnection.ReorderBufferByteCount -= (uint)nextPayload.Payload.Count;
            synapseConnection.NextExpectedSequence++;
            toDeliver.Add(nextPayload);
        }
        while (synapseConnection.ReorderBuffer.Count > 0 && synapseConnection.ReorderBuffer.Remove(synapseConnection.NextExpectedSequence, out nextPayload));

        // The batch owns each rental until the manager takes it. A callback can stop the engine or disconnect this peer.
        int nextIndex = 0;
        try
        {
            while (nextIndex < toDeliver.Count && IsRunning && !synapseConnection.IsTornDown && synapseConnection.CanReceiveData)
            {
                ushort sequence = unchecked((ushort)(firstSequence + nextIndex));
                DeliverReliable(synapseConnection, toDeliver[nextIndex++], sequence);
            }
        }
        finally
        {
            // The manager returns the current payload even when a listener throws. Only the unclaimed tail remains here.
            for (; nextIndex < toDeliver.Count; nextIndex++)
            {
                if (toDeliver[nextIndex].Payload.Array is { } buffer)
                    TrackedArrayPool<byte>.Return(buffer);
            }

            toDeliver.Clear();
        }
    }

    /// <summary>
    /// Processes an inbound handshake: checks blacklist, return-routability, connection cap, replay cache, and signature validation.
    /// Waits for acknowledgement when the initiator supports it. A connected peer that takes part in session tokens must prove
    /// return-routability before its handshake can start a new session.
    /// </summary>
    /// <param name="fromEndPoint">The source endpoint of the handshake datagram.</param>
    /// <param name="buffer">The raw receive buffer.</param>
    /// <param name="headerSize">Byte offset where the payload begins in <paramref name="buffer"/>.</param>
    /// <param name="length">Total number of valid bytes in <paramref name="buffer"/>.</param>
    private void ProcessHandshake(IPEndPoint fromEndPoint, byte[] buffer, int headerSize, int length)
    {
        long entryTicks = Clock.Ticks;

        ReadOnlySpan<byte> handshakePayload = buffer.AsSpan(headerSize, length - headerSize);
        ulong signature = _security.ComputeSignature(fromEndPoint, handshakePayload);

        if (_security.IsBlacklisted(signature))
        {
            // Blacklisted handshake = REJECTION, not violation.
            ConnectionFailed?.Invoke(fromEndPoint, ConnectionFailedReason.Blacklisted, null);
            return;
        }

        /* A handshake shorter than a nonce is malformed. Rejecting it here also denies the cheapest reflection
         * shape: a 1-byte datagram that would otherwise draw a full challenge in reply. */
        if (handshakePayload.Length < PacketHeader.HandshakeNonceSize)
            return;

        bool isChallengeOrProof = handshakePayload.Length is PacketHeader.HandshakeChallengeSize or PacketHeader.HandshakeChallengeSize + PacketHeader.HandshakeVersionSize;
        bool hasConnection = _connections.ConnectionsByEndPoint.TryGetValue(fromEndPoint, out SynapseConnection? existingConnection);
        uint peerToken = BinaryPrimitives.ReadUInt32LittleEndian(handshakePayload);
        bool isHandshakeAckSupported = PacketHeader.IsSessionTokenAdvertised(handshakePayload) && (handshakePayload[^1] & PacketHeader.HandshakeAckFlag) != 0;
        bool isHandshakeAnswer = handshakePayload.Length == PacketHeader.HandshakeAnswerSize;
        bool isHandshakeAckPending = existingConnection is { IsHandshakeAckPending: true };

        // The confirmation echoes our nonce followed by the initiator's token. It can only finish an existing exchange.
        if (handshakePayload.Length == PacketHeader.HandshakeAckSize)
        {
            if (existingConnection is { IsHandshakeAckPending: true } && peerToken == existingConnection.LocalSessionToken
                && BinaryPrimitives.ReadUInt32LittleEndian(handshakePayload[PacketHeader.HandshakeNonceSize..]) == existingConnection.RemoteSessionToken)
                EstablishConnection(existingConnection, isAnswerRequired: false);

            return;
        }

        if (isHandshakeAnswer)
        {
            if (!isHandshakeAckSupported || existingConnection is null
                || BinaryPrimitives.ReadUInt32LittleEndian(handshakePayload[PacketHeader.HandshakeNonceSize..]) != existingConnection.LocalSessionToken)
                return;

            if (existingConnection.SessionTokenState == SessionTokenState.Supported && existingConnection.RemoteSessionToken != peerToken)
                return;

            // Our confirmation may have been lost. Answer a repeated accept without reopening the session.
            if (existingConnection.State == ConnectionState.Connected)
            {
                if (existingConnection.SessionTokenState == SessionTokenState.Supported)
                    _sender.SendHandshakePayload(fromEndPoint, handshakePayload[..PacketHeader.HandshakeAckSize]);

                return;
            }
        }
        else if (isHandshakeAckSupported && existingConnection is { SessionTokenState: SessionTokenState.Supported } && existingConnection.RemoteSessionToken == peerToken)
        {
            // The responder's own retry timer resends its accept. A repeated request never restarts the session.
            return;
        }

        // Legacy replies look identical to requests. Keep the timing guard for those peers to avoid a reset loop.
        bool isAnswerToOurHandshake = !isHandshakeAckSupported && !isHandshakeAckPending && hasConnection
            && existingConnection!.LastHandshakeSentTicks != 0
            && entryTicks - existingConnection.LastHandshakeSentTicks < HandshakeAnswerWindowTicks;

        /* We initiated to this peer and it is asking us to prove we can receive at the address we claimed. Echo the
         * challenge back verbatim and stay Pending; the peer allocates nothing until this proof lands. */
        if (existingConnection is { State: ConnectionState.Pending, SessionTokenState: SessionTokenState.Unknown } && isChallengeOrProof)
        {
            if (isHandshakeAckSupported && peerToken != existingConnection.LocalSessionToken)
                return;

            _sender.SendHandshakePayload(fromEndPoint, handshakePayload);
            return;
        }

        /* A session with a peer that takes part in session tokens is never reset by a handshake that has not proven it comes from
         * the peer's address, because any sender can claim that address. Once the window in which a plain handshake reads as the
         * peer's answer to ours has passed, one is answered with the same stateless challenge an unknown endpoint gets, so a peer
         * that really restarted pays one round trip and its proof starts the new session below. A challenge from the peer, or a
         * proof of a challenge this side never sent, is dropped unanswered, so two engines can never bounce challenges between them. */
        // A fresh Connect can replace an unconfirmed attempt too, but only after proving return-routability.
        bool isReplacingSession = !isHandshakeAnswer && (isHandshakeAckPending || existingConnection is { State: ConnectionState.Connected });
        if (isReplacingSession && existingConnection!.SessionTokenState == SessionTokenState.Supported)
        {
            if (!isChallengeOrProof)
            {
                if (!isAnswerToOurHandshake)
                    SendHandshakeChallenge(fromEndPoint, handshakePayload);

                return;
            }

            if (!VerifyHandshakeProof(fromEndPoint, handshakePayload))
            {
                _telemetry.OnSecurityDroppedReceived();

                return;
            }
        }

        /* Return-routability gate. Above the occupancy threshold an unknown endpoint gets a stateless token instead
         * of a connection: no table entry, no replay-cache entry, no keep-alive stream aimed at an address that may
         * not be theirs. A spoofed source never receives the challenge and so can never consume a slot. Endpoints we
         * already hold a connection for skip this. We chose to talk to them. */
        if (!hasConnection && _connections.Count >= _handshakeChallengeThreshold)
        {
            bool isProven = isChallengeOrProof && VerifyHandshakeProof(fromEndPoint, handshakePayload);

            if (!isProven)
            {
                SendHandshakeChallenge(fromEndPoint, handshakePayload);
                return;
            }
        }

        // Connection cap: reject new peers when the engine is full.
        if (!hasConnection && _connections.Count >= _effectiveMaximumConcurrentConnections)
        {
            ConnectionFailed?.Invoke(fromEndPoint, ConnectionFailedReason.ServerFull, RejectionConnectionLimitReached);
            return;
        }

        // Replay check: mix the handshake nonce into the cache key independently of the connection signature.
        // The connection signature is IP-based (stable across reconnects) so blacklisting survives reconnects.
        // The replay key adds the nonce so each handshake is unique, reconnections from the same IP are
        // not incorrectly rejected, and the nonce is meaningfully consumed.
        long nowTicks = Clock.Ticks;
        ulong replayKey = MixHandshakeNonce(signature, handshakePayload);

        /* Bounded. The key folds in the peer-supplied nonce, so one peer mints a fresh entry per handshake it
         * sends; without a ceiling the table grows for as long as the flood lasts. Expired entries are swept
         * first, and only if that recovers nothing is the table cleared. Briefly re-admitting replays under
         * active flood is a far smaller problem than unbounded growth. */
        if (_seenHandshakes.Count >= SynapseManager.MaximumReplayCacheEntries)
        {
            RemoveExpiredHandshakeEntries(nowTicks, ReplayCacheEntryLifetimeTicks);

            if (_seenHandshakes.Count >= SynapseManager.MaximumReplayCacheEntries)
            {
                _seenHandshakes.Clear();
                _seenHandshakeOrder.Clear();
            }
        }

        if (!_seenHandshakes.TryAdd(replayKey, nowTicks))
        {
            // Exact same bytes received again - replay.
            ConnectionFailed?.Invoke(fromEndPoint, ConnectionFailedReason.SignatureRejected, RejectionHandshakeReplay);
            return;
        }

        _seenHandshakeOrder.Enqueue((nowTicks, replayKey));

        if (_config.Security.SignatureValidator is not null && !_config.Security.SignatureValidator.Validate(fromEndPoint, signature, handshakePayload))
        {
            ConnectionFailed?.Invoke(fromEndPoint, ConnectionFailedReason.SignatureRejected, RejectionValidatorRefused);
            return;
        }

        SynapseConnection synapseConnection = _connections.GetOrAdd(fromEndPoint, signature, out bool isExistingConnection);

        // A new attempt can replace either a connected session or an unconfirmed one.
        bool isReconnecting = isReplacingSession && !isAnswerToOurHandshake;

        if (isReconnecting)
        {
            // Peer reconnected without a clean disconnect (e.g. dropped disconnect packet).
            // Reset per-session state so the new session starts with fresh sequence numbers
            // and a clean reorder buffer, then fall through to normal connection initialisation.
            synapseConnection.ResetForReconnect();

            /* Data a ConnectionClosed handler sends on the connection belongs to the new session, so it leaves room for that session's token,
             * which is written once the session is established, rather than carrying the old session's. */
            if (_dataSessionTokenEnabled)
                synapseConnection.DataSessionTokenState = DataSessionTokenState.Requested;

            ConnectionClosed?.Invoke(synapseConnection);

            /* A ConnectionClosed handler that disconnected this connection, or stopped the engine, has torn it down and
             * removed it from the tables. Establishing the new session on it would hand the application a dead, untabled
             * connection. The flag still holds here because the release it queued waits for this poll to end. */
            if (synapseConnection.IsTornDown)
                return;
        }

        if (!isExistingConnection || synapseConnection.State != ConnectionState.Connected)
        {
            synapseConnection.TransmissionEngine = _sender;

            /* The session takes the peer's session token from the nonce this handshake opens with, which a proof echoes back
             * unchanged, and takes part in session tokens only when the handshake advertises them. Its data packets carry the token
             * only when this side asks for that and the handshake does too, a proof carrying back the version of the handshake it answers. */
            DataSessionTokenState previousDataSessionTokenState = synapseConnection.DataSessionTokenState;

            synapseConnection.IsBatchingSupported = PacketHeader.IsSessionTokenAdvertised(handshakePayload) && (handshakePayload[^1] & PacketHeader.BatchingFlag) != 0;
            synapseConnection.RemoteSessionToken = peerToken;
            synapseConnection.SessionTokenState = PacketHeader.IsSessionTokenAdvertised(handshakePayload) ? SessionTokenState.Supported : SessionTokenState.Unsupported;
            synapseConnection.DataSessionTokenState = _dataSessionTokenEnabled && PacketHeader.IsDataSessionTokenAdvertised(handshakePayload) ? DataSessionTokenState.Enabled : DataSessionTokenState.Disabled;

            // Reliable messages sent while the peer's token was not known left room for it; written now, their resends carry it.
            if (previousDataSessionTokenState is DataSessionTokenState.Requested && synapseConnection.DataSessionTokenState is DataSessionTokenState.Enabled)
                synapseConnection.AppendSessionTokenToPendingReliables();

            if (isHandshakeAckSupported && !isHandshakeAnswer)
            {
                synapseConnection.State = ConnectionState.Pending;
                _sender.SendHandshake(synapseConnection);
                synapseConnection.LastHandshakeSentTicks = Clock.Ticks;
                return;
            }

            // Send the confirmation before the application can send its first message.
            if (isHandshakeAnswer)
                _sender.SendHandshakePayload(fromEndPoint, handshakePayload[..PacketHeader.HandshakeAckSize]);

            EstablishConnection(synapseConnection, isAnswerRequired: !isExistingConnection || isReconnecting);
        }
    }

    /// <summary>
    /// Opens delivery before notifying the application. Only legacy requests need a reply at this point.
    /// </summary>
    /// <param name="synapseConnection">The connection that completed the handshake.</param>
    /// <param name="isAnswerRequired">Whether to send a legacy handshake reply.</param>
    private void EstablishConnection(SynapseConnection synapseConnection, bool isAnswerRequired)
    {
        long establishedTicks = Clock.Ticks;
        synapseConnection.State = ConnectionState.Connected;
        synapseConnection.CanReceiveData = !synapseConnection.IsClosing;
        synapseConnection.LastReceivedTicks = establishedTicks;
        synapseConnection.LastSentTicks = establishedTicks;

        if (isAnswerRequired)
        {
            _sender.SendHandshake(synapseConnection);
            synapseConnection.LastHandshakeSentTicks = Clock.Ticks;
        }

        ConnectionEstablished?.Invoke(synapseConnection);
    }

    /// <summary>
    /// Evicts stale entries from the handshake replay cache.
    /// </summary>
    /// <param name="nowTicks">Current timestamp in <see cref="System.DateTime.Ticks"/>.</param>
    /// <param name="staleTicks">Age in ticks beyond which a cached handshake signature is considered expired.</param>
    /// <remarks>Removes from the front of <see cref="_seenHandshakeOrder"/>, oldest first, so the table is never enumerated.</remarks>
    private void RemoveExpiredHandshakeEntries(long nowTicks, long staleTicks)
    {
        while (_seenHandshakeOrder.Count > 0 && nowTicks - _seenHandshakeOrder.Peek().SeenTicks > staleTicks)
            _seenHandshakes.TryRemove(_seenHandshakeOrder.Dequeue().ReplayKey, out _);
    }

    /// <summary>
    /// Resolves the constant detail text for a packet a filter refused.
    /// </summary>
    /// <param name="filterResult">Why the filter refused the packet.</param>
    /// <returns>A constant string, so reporting a refusal never allocates.</returns>
    /// <remarks>A switch over constants rather than the enum's ToString, which builds a new string on every call; a refusal can repeat on every packet a hostile peer sends.</remarks>
    private static string ResolveFilterViolationDetails(FilterResult filterResult) => filterResult switch
    {
        FilterResult.Oversized => ViolationFilterOversized,
        FilterResult.Blacklisted => ViolationFilterBlacklisted,
        FilterResult.RateLimited => ViolationFilterRateLimited,
        FilterResult.SignatureFailure => ViolationFilterSignatureFailure,
        _ => ViolationFilterRefused
    };

    /// <summary>
    /// Mixes <paramref name="payload"/> into <paramref name="signature"/> using FNV-1a to produce a per-handshake replay cache key.
    /// The connection signature remains IP-based (stable across reconnects) for blacklisting; this key adds the nonce
    /// so that each handshake produces a distinct cache entry and the nonce is meaningfully consumed.
    /// Returns <paramref name="signature"/> unchanged when <paramref name="payload"/> is empty.
    /// </summary>
    private static ulong MixHandshakeNonce(ulong signature, ReadOnlySpan<byte> payload)
    {
        const ulong FnvPrime = 1099511628211UL;
        ulong key = signature;

        /* Only the nonce the protocol defines is folded in. Hashing the whole payload let a peer decide how much
         * work each of its handshakes cost, on a path that runs before any rate limit applies. */
        int mixLength = Math.Min(payload.Length, PacketHeader.HandshakeNonceSize);

        for (int i = 0; i < mixLength; i++)
        {
            key ^= payload[i];
            key *= FnvPrime;
        }

        return key;
    }

    /// <summary>
    /// Queues an ACK for batch delivery when batching is enabled, or sends it immediately when disabled.
    /// </summary>
    /// <param name="synapseConnection">The connection whose ACK queue receives the sequence, or that receives the immediate send when batching is disabled.</param>
    /// <param name="sequence">The reliable sequence number being acknowledged.</param>
    private void EnqueueOrSendAck(SynapseConnection synapseConnection, ushort sequence)
    {
        if (_isAckBatchingEnabled)
            synapseConnection.PendingAcks.Enqueue(sequence);
        else
            _sender.SendAck(synapseConnection, sequence);
    }

    /// <summary>
    /// Removes entries from <paramref name="dictionary"/> whose tick-stamped values are older than <paramref name="staleTicks"/> relative to <paramref name="nowTicks"/>.
    /// </summary>
    /// <param name="dictionary">The dictionary to prune.</param>
    /// <param name="nowTicks">Current timestamp in <see cref="DateTime.Ticks"/>.</param>
    /// <param name="staleTicks">Age threshold in ticks; entries older than this are removed.</param>
    private static void RemoveExpiredEntries<T0>(ConcurrentDictionary<T0, long> dictionary, long nowTicks, long staleTicks) where T0 : notnull
    {
        // Enumerating a ConcurrentDictionary allocates its enumerator, and in steady state these caches are empty: nothing to expire, nothing to allocate.
        if (dictionary.IsEmpty)
            return;

        foreach (KeyValuePair<T0, long> entry in dictionary)
        {
            if (nowTicks - entry.Value > staleTicks)
                dictionary.TryRemove(entry.Key, out _);
        }
    }

    /// <summary>
    /// Zero-allocation dictionary key covering both IPv4 (4 bytes packed into <c>_upper64</c>)
    /// and IPv6 (16 bytes split across <c>_upper64</c> and <c>_lower64</c> via stackalloc + MemoryMarshal).
    /// </summary>
    private readonly struct IpKey : IEquatable<IpKey>
    {
        /// <summary>
        /// High 64 bits of the address (holds the full IPv4 address or the first 8 bytes of an IPv6 address).
        /// </summary>
        private readonly ulong _upper64;
        /// <summary>
        /// Low 64 bits of the address (zero for IPv4; bytes 8-15 of an IPv6 address).
        /// </summary>
        private readonly ulong _lower64;

        /// <summary>
        /// Initialises an <see cref="IpKey"/> from its raw 128-bit representation.
        /// </summary>
        /// <param name="upper64">High 64 bits of the address.</param>
        /// <param name="lower64">Low 64 bits of the address.</param>
        private IpKey(ulong upper64, ulong lower64)
        {
            _upper64 = upper64;
            _lower64 = lower64;
        }

        /// <summary>
        /// Creates an <see cref="IpKey"/> from the raw bytes of the given <paramref name="address"/>.
        /// </summary>
        public static IpKey From(IPAddress address)
        {
            if (address.AddressFamily == AddressFamily.InterNetwork)
            {
                Span<byte> b = stackalloc byte[4];
                address.TryWriteBytes(b, out _);
                return new(MemoryMarshal.Read<uint>(b), 0UL);
            }
            else
            {
                Span<byte> b = stackalloc byte[16];
                address.TryWriteBytes(b, out _);
                return new(MemoryMarshal.Read<ulong>(b), MemoryMarshal.Read<ulong>(b.Slice(8)));
            }
        }

        /// <inheritdoc/>
        public bool Equals(IpKey other) => _upper64 == other._upper64 && _lower64 == other._lower64;

        /// <inheritdoc/>
        public override bool Equals(object? obj) => obj is IpKey other && Equals(other);

        /// <inheritdoc/>
        public override int GetHashCode() => HashCode.Combine(_upper64, _lower64);
    }
}
