using System;
using System.Collections.Generic;
using System.Net;
using CodeBoost.Performance;
using SynapseSocket.Core.Configuration;
using SynapseSocket.Core.Events;
using SynapseSocket.Packets;

namespace SynapseSocket.Diagnostics;

/// <summary>
/// Optional middleware for testing network degradation.
/// Adds latency, jitter, out-of-order delivery, packet loss and bursts of loss to outgoing packets.
/// <para>
/// In the synchronous/poll-driven engine this never blocks the sender: a packet that should be
/// delayed is copied into a private buffer and parked on an internal queue, then released by
/// <see cref="Flush"/> when its due time elapses. <see cref="Flush"/> is driven from the engine's
/// poll, so the simulator runs entirely on the engine's single thread: no timers, no Tasks.
/// </para>
/// </summary>
public sealed class LatencySimulator
{
    /// <summary>
    /// Raised by <see cref="Flush"/> when sending a delayed packet throws, with the first such exception of that flush. The packet is
    /// dropped either way. Raised once the flush has finished, so a throwing handler cannot leave packets queued to go out twice.
    /// </summary>
    public event UnhandledExceptionHandler? SendFailed;

    /// <summary>
    /// True if the simulator is enabled.
    /// </summary>
    public bool IsEnabled => _config.Enabled;

    /// <summary>
    /// Configuration driving all simulator behavior.
    /// </summary>
    private readonly LatencySimulatorConfig _config;

    /// <summary>
    /// Packets parked for delayed release, in insertion order. Drained by <see cref="Flush"/> on the
    /// engine's poll thread. The engine is single-threaded, so no synchronization is required.
    /// </summary>
    private readonly List<Deferred> _deferred = [];

    /// <summary>
    /// Random source for loss/jitter/reorder rolls, seeded from <see cref="LatencySimulatorConfig.Seed"/> when one is set. The
    /// engine drives the simulator from one thread, so a single instance is sufficient.
    /// </summary>
    private readonly Random _random;

    /// <summary>
    /// When the burst of loss under way ends, in <see cref="DateTime.Ticks"/>, or 0 when none has started.
    /// </summary>
    private long _burstEndTicks;

    /// <summary>
    /// Creates a simulator from the provided configuration.
    /// </summary>
    /// <param name="config">The latency simulator configuration to apply.</param>
    public LatencySimulator(LatencySimulatorConfig config)
    {
        _config = config ?? throw new ArgumentNullException(nameof(config));
        _random = _config.Seed == LatencySimulatorConfig.UnsetSeed ? new() : new(_config.Seed);
    }

    /// <summary>
    /// Routes an outbound packet through the simulator. Connection-setup packets bypass the simulator
    /// and are sent immediately; in-session packets may be dropped, sent immediately, or parked for
    /// later release by <see cref="Flush"/>.
    /// </summary>
    /// <param name="segment">The packet data to send, including offset and length.</param>
    /// <param name="target">The remote endpoint the packet is addressed to.</param>
    /// <param name="nowTicks">Current time in <see cref="DateTime.Ticks"/>, used to compute the release time.</param>
    /// <param name="sender">The underlying send function, invoked now for non-delayed packets.</param>
    public void Process(ArraySegment<byte> segment, IPEndPoint target, long nowTicks, Action<ArraySegment<byte>, IPEndPoint> sender)
    {
        // Handshake and NAT setup packets bypass the sim, they represent connection
        // establishment, not in-session traffic, so loss/delay here would prevent
        // connection from ever succeeding rather than simulating realistic degradation.
        if (segment.Count > 0 && segment.Array != null)
        {
            PacketType type = (PacketType)segment.Array[segment.Offset];
            if (type is PacketType.Handshake or PacketType.NatProbe or PacketType.NatChallenge)
            {
                sender(segment, target);
                return;
            }
        }

        double lossRoll = _random.NextDouble();
        int jitter = _config.JitterMilliseconds > 0 ? _random.Next(0, (int)_config.JitterMilliseconds) : 0;
        int delayMilliseconds = (int)_config.BaseLatencyMilliseconds + jitter;

        if (_config.OutOfOrderChance > 0 && _random.NextDouble() < _config.OutOfOrderChance)
            delayMilliseconds += _config.OutOfOrderExtraDelayMilliseconds > 0 ? _random.Next(0, (int)_config.OutOfOrderExtraDelayMilliseconds) : 0;

        if (lossRoll < _config.PacketLossChance)
            return;

        if (IsLostToBurst(nowTicks))
            return;

        if (delayMilliseconds <= 0)
        {
            sender(segment, target);
            return;
        }

        // Copy into a private buffer: the caller's backing array may be returned to the pool
        // (e.g. on reliable-packet ACK) before the delay elapses, which would corrupt in-flight data.
        byte[] owned = TrackedArrayPool<byte>.Rent(segment.Count);
        segment.AsSpan().CopyTo(owned);

        _deferred.Add(new Deferred
        {
            Buffer = owned,
            Count = segment.Count,
            Target = target,
            DueTicks = nowTicks + delayMilliseconds * TimeSpan.TicksPerMillisecond
        });
    }

    /// <summary>
    /// Releases every parked packet whose due time has elapsed, sending it via <paramref name="sender"/>
    /// and returning its private buffer to the pool. Called once per engine poll.
    /// </summary>
    /// <param name="nowTicks">Current time in <see cref="DateTime.Ticks"/>.</param>
    /// <param name="sender">The underlying send function.</param>
    public void Flush(long nowTicks, Action<ArraySegment<byte>, IPEndPoint> sender)
    {
        int writeIndex = 0;
        Exception? firstSendFailure = null;

        for (int readIndex = 0; readIndex < _deferred.Count; readIndex++)
        {
            Deferred deferred = _deferred[readIndex];

            if (deferred.DueTicks > nowTicks)
            {
                // Keep the not-yet-due entry, compacting toward the front to preserve insertion order.
                _deferred[writeIndex++] = deferred;
                continue;
            }

            try
            {
                sender(new ArraySegment<byte>(deferred.Buffer, 0, deferred.Count), deferred.Target);
            }
            catch (Exception exception)
            {
                /* A failed send consumes the entry like any other. Letting the exception escape would abandon the
                 * compaction below, leaving already-sent entries queued to go out a second time from buffers that
                 * are already back in the pool, duplicate delivery on top of a double return. The failure is kept
                 * and reported once the compaction is done, so a throwing handler cannot abandon it either. */
                firstSendFailure ??= exception;
            }
            finally
            {
                TrackedArrayPool<byte>.Return(deferred.Buffer);
            }
        }

        if (writeIndex < _deferred.Count)
            _deferred.RemoveRange(writeIndex, _deferred.Count - writeIndex);

        if (firstSendFailure is not null)
            SendFailed?.Invoke(firstSendFailure);
    }

    /// <summary>
    /// Returns all parked buffers to the pool and clears the queue. Called on engine shutdown so no
    /// rented buffers are leaked when packets are still awaiting release.
    /// </summary>
    public void Clear()
    {
        foreach (Deferred deferred in _deferred)
            TrackedArrayPool<byte>.Return(deferred.Buffer);

        _deferred.Clear();
    }

    /// <summary>
    /// Returns whether a packet sent now falls in a burst of loss, starting one when its chance comes up.
    /// </summary>
    /// <param name="nowTicks">Current time in <see cref="DateTime.Ticks"/>.</param>
    /// <returns>True when the packet is lost to a burst.</returns>
    /// <remarks>
    /// One burst covers every packet this simulator sends, so on a server it silences every client at once. The roll is skipped when
    /// no burst chance is set, so a seeded run without bursts makes the same choices it made before bursts existed.
    /// </remarks>
    private bool IsLostToBurst(long nowTicks)
    {
        if (nowTicks < _burstEndTicks)
            return true;

        if (_config.BurstLossChance <= 0 || _random.NextDouble() >= _config.BurstLossChance)
            return false;

        _burstEndTicks = nowTicks + _config.BurstLossMilliseconds * TimeSpan.TicksPerMillisecond;
        return true;
    }

    /// <summary>
    /// A single outbound packet awaiting its release time. <see cref="Buffer"/> is a private rental
    /// (the caller's backing array may be recycled before the delay elapses), returned to the pool
    /// once the packet is released.
    /// </summary>
    private struct Deferred
    {
        public byte[] Buffer;
        public int Count;
        public IPEndPoint Target;
        public long DueTicks;
    }
}
