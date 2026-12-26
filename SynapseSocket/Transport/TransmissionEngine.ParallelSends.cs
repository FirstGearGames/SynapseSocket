using System;
using System.Net;
using System.Net.Sockets;
using System.Threading.Tasks;
using CodeBoost.Performance;
using SynapseSocket.Connections;
using SynapseSocket.Core;
using SynapseSocket.Packets;

namespace SynapseSocket.Transport;

public sealed partial class TransmissionEngine
{
    /// <summary>
    /// True only for plain, unconnected sockets with no queue or simulator to drive.
    /// </summary>
    internal bool CanSendParallel => _sendThreadCount > 1 && !_isSendThrottleEnabled && !_latencySimulator.IsEnabled && _packetTransform is null && _connectedRemoteEndPoint is null && _parallelCount == 0;

    /// <summary>
    /// Concurrency limit including the poll thread.
    /// </summary>
    private readonly int _sendThreadCount;
    /// <summary>
    /// Only allocated for an opted-in manager after its first eligible send.
    /// </summary>
    private Datagram[]? _datagrams;
    /// <summary>
    /// Number of prepared datagrams visible to workers.
    /// </summary>
    private int _parallelCount;
    /// <summary>
    /// Cached worker entry point.
    /// </summary>
    private Action<int>? _sendRange;

    /// <summary>
    /// Prepare on the poll thread, join all socket calls, then account for successful datagrams.
    /// </summary>
    /// <param name="sends">The validated requests whose results are filled in before return.</param>
    internal void SendParallel(Span<UnreliableSend> sends)
    {
        _datagrams ??= new Datagram[SynapseManager.MaximumParallelSends];
        try
        {
            foreach (ref readonly UnreliableSend send in sends)
            {
                ref Datagram datagram = ref _datagrams[_parallelCount++];
                PrepareDatagram(ref datagram, in send);
            }

            Exception? failure = null;
            try
            {
                Parallel.For(0, _sendThreadCount, _sendRange ??= SendRange);
            }
            catch (Exception exception)
            {
                // A scheduler can fail after some ranges ran. Never retry a datagram already submitted.
                failure = exception;
            }

            long nowTicks = Clock.Ticks;
            for (int index = 0; index < _parallelCount; index++)
            {
                ref Datagram datagram = ref _datagrams[index];
                ref UnreliableSend send = ref sends[index];
                send.Failure = null;
                if (datagram.Sent == datagram.Length)
                {
                    send.Connection.LastSentTicks = nowTicks;
                    _telemetry.OnSent(datagram.Length);
                }
                else
                {
                    send.Failure = datagram.Failure ?? failure ?? new InvalidOperationException("The UDP datagram was not sent in full.");
                }
            }
        }
        finally
        {
            for (int index = 0; index < _parallelCount; index++)
            {
                ref Datagram datagram = ref _datagrams[index];
                if (datagram.Buffer is not null)
                    TrackedArrayPool<byte>.Return(datagram.Buffer, clearArray: false);

                datagram = default;
            }

            _parallelCount = 0;
        }
    }

    /// <summary>
    /// Build the ordinary wire representation and resolve mutable address caches before publishing work.
    /// </summary>
    /// <param name="datagram">The slot that owns the rented wire buffer until all workers finish.</param>
    /// <param name="send">The request whose payload and destination are copied into the slot.</param>
    private void PrepareDatagram(ref Datagram datagram, in UnreliableSend send)
    {
        SynapseConnection synapseConnection = send.Connection;
        IPEndPoint target = synapseConnection.RemoteEndPoint;
        bool isSessionTokenAppended = synapseConnection.DataSessionTokenState is DataSessionTokenState.Enabled;
        int length = PacketHeader.ComputeHeaderSize(PacketType.None) + send.Payload.Count + (isSessionTokenAppended ? PacketHeader.SessionTokenSize : 0);
        datagram.Buffer = TrackedArrayPool<byte>.Rent(length);
        datagram.Length = BuildDataPacket(datagram.Buffer.AsSpan(), PacketType.None, sequence: 0, send.Payload.AsSpan(), synapseConnection, isSessionTokenAppended);
        datagram.Range = synapseConnection.ConnectionsIndex % _sendThreadCount;
        datagram.Socket = target.AddressFamily == AddressFamily.InterNetworkV6 && _ipv6Socket is not null ? _ipv6Socket : _ipv4Socket;
#if NET8_0_OR_GREATER
        datagram.Address = GetSerializedSendTarget(target);
#else
        datagram.Target = target;
        if (_isNativeSendEnabled)
            datagram.NativeTarget = GetNativeSendTarget(target);
#endif
    }

    /// <summary>
    /// All datagrams for a peer run on one thread, in input order, even when peers are interleaved.
    /// </summary>
    /// <param name="range">The worker index that owns these destinations.</param>
    private void SendRange(int range)
    {
        for (int index = 0; index < _parallelCount; index++)
        {
            ref Datagram datagram = ref _datagrams![index];
            if (datagram.Range != range)
                continue;

            try
            {
#if NET8_0_OR_GREATER
                datagram.Sent = datagram.Socket.SendTo(datagram.Buffer.AsSpan(0, datagram.Length), SocketFlags.None, datagram.Address);
#else
                NativeSendTarget nativeSendTarget = datagram.NativeTarget;
                int sent = nativeSendTarget.SockAddr is null ? -1 : NativeSocket.SendTo(datagram.Socket, datagram.Buffer, 0, datagram.Length, nativeSendTarget.SockAddr, nativeSendTarget.Length);
                datagram.Sent = sent < 0 ? datagram.Socket.SendTo(datagram.Buffer, 0, datagram.Length, SocketFlags.None, datagram.Target) : sent;
#endif
            }
            catch (Exception exception)
            {
                datagram.Failure = exception;
            }
        }
    }

    /// <summary>
    /// One wire buffer and its destination. Only the owning range writes the result.
    /// </summary>
    private struct Datagram
    {
        /// <summary>
        /// Socket bound for this address family.
        /// </summary>
        internal Socket Socket;
        /// <summary>
        /// Wire bytes, rented and returned by the poll thread.
        /// </summary>
        internal byte[] Buffer;
        /// <summary>
        /// Number of bytes to send.
        /// </summary>
        internal int Length;
        /// <summary>
        /// Range assigned to this peer.
        /// </summary>
        internal int Range;
        /// <summary>
        /// Bytes accepted by the socket.
        /// </summary>
        internal int Sent;
        /// <summary>
        /// Exception from this send only.
        /// </summary>
        internal Exception? Failure;
#if NET8_0_OR_GREATER
        /// <summary>
        /// Cached socket address.
        /// </summary>
        internal SocketAddress Address;
#else
        /// <summary>
        /// Managed fallback address.
        /// </summary>
        internal IPEndPoint Target;
        /// <summary>
        /// Native address when supported.
        /// </summary>
        internal NativeSendTarget NativeTarget;
#endif
    }
}
