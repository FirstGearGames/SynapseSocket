using System;
using System.Buffers;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Net;
using System.Threading;
using System.Threading.Tasks;
using CodeBoost.Performance;
using SynapseSocket.Connections;
using SynapseSocket.Core;
using SynapseSocket.Core.Configuration;
using Xunit;
using Xunit.Abstractions;

namespace SynapseSocket.Tests.Stress;

/// <summary>
/// Attempts to reproduce, purely at the SynapseSocket level, received-payload corruption: a buffer handed to two
/// owners so a receiver reads bytes overwritten by an unrelated rental. Each message carries a verifiable pattern;
/// the receiver checks content exactly. Canary buffers rented from the shared pool are held across engine activity
/// and re-verified to catch cross-component double-returns into <see cref="ArrayPool{T}.Shared"/>.
/// <para>
/// In the synchronous/poll-driven engine, all engine work runs on the test thread (via the pump), so the
/// teardown-vs-receive races that previously poisoned the pool cannot occur by construction. These tests stand as
/// regression guards.
/// </para>
/// </summary>
public class PayloadIntegrityStressTests
{
    private readonly ITestOutputHelper _output;

    public PayloadIntegrityStressTests(ITestOutputHelper output) => _output = output;

    /// <summary>
    /// Payload sizes per message; mixes unsegmented (&lt;=MTU) and multi-segment payloads.
    /// </summary>
    private static readonly int[] PayloadSizes = [16, 200, 1_100, 1_500, 3_000, 5_000, 800, 2_400];

    /// <summary>
    /// Payload sizes that all stay under the MTU, so every send takes the unsegmented unreliable fast path.
    /// </summary>
    private static readonly int[] UnsegmentedPayloadSizes = [16, 200, 512, 800, 1_100];

    /// <summary>
    /// Size the ingress engine rents its receive buffer at, mirroring <c>IngressEngine.MaximumUdpDatagramSize</c>.
    /// Canaries rented at this size land in the same <see cref="ArrayPool{T}.Shared"/> size class as that buffer.
    /// </summary>
    private const int MaximumUdpDatagramSize = 65535;

    /// <summary>
    /// Fills a buffer with a pattern derived from <paramref name="seed"/>: bytes 0..3 hold the seed,
    /// every later byte is (seed + index) truncated to a byte.
    /// </summary>
    private static byte[] MakePatternedPayload(uint seed, int length)
    {
        byte[] payload = new byte[length];
        FillPattern(payload, seed, length);

        return payload;
    }

    /// <summary>
    /// Writes the seed-derived pattern into the first <paramref name="length"/> bytes of <paramref name="buffer"/>.
    /// </summary>
    private static void FillPattern(byte[] buffer, uint seed, int length)
    {
        buffer[0] = (byte)(seed & 0xFF);
        buffer[1] = (byte)((seed >> 8) & 0xFF);
        buffer[2] = (byte)((seed >> 16) & 0xFF);
        buffer[3] = (byte)((seed >> 24) & 0xFF);

        for (int i = 4; i < length; i++)
            buffer[i] = (byte)((seed + (uint)i) & 0xFF);
    }

    /// <summary>
    /// Returns a description of the first pattern violation in <paramref name="payload"/>, or null when it is intact.
    /// </summary>
    private static string? ValidatePattern(byte[] payload) => ValidatePattern(payload, payload.Length);

    /// <summary>
    /// Validates the first <paramref name="length"/> bytes of <paramref name="payload"/> against the seed-derived pattern.
    /// </summary>
    private static string? ValidatePattern(byte[] payload, int length)
    {
        if (length < 4)
            return $"length {length} below 4-byte header";

        uint seed = (uint)(payload[0] | (payload[1] << 8) | (payload[2] << 16) | (payload[3] << 24));
        for (int i = 4; i < length; i++)
        {
            byte expected = (byte)((seed + (uint)i) & 0xFF);
            if (payload[i] != expected)
                return $"seed={seed} len={length} byte[{i}]={payload[i]} expected={expected}";
        }

        return null;
    }

    [Fact]
    public void ReliablePayloads_StayIntact_AcrossManyCyclesAndSizes()
    {
        const int Cycles = 120;
        const int MessagesPerCycle = 24;

        ConcurrentBag<string> corruptions = [];
        int totalSent = 0;
        int totalReceived = 0;
        int totalLost = 0;

        for (int cycle = 0; cycle < Cycles && corruptions.IsEmpty; cycle++)
        {
            int port = TestHarness.GetFreePort();

            void Tweak(SynapseConfig config)
            {
                config.ReceivedPayloadCopyEnabled = true;
                config.Security.Enabled = false;
                config.Reliable.MaximumPendingPackets = 1000;
            }

            using SynapseManager server = new(TestHarness.ServerConfig(port, Tweak));
            using SynapseManager client = new(TestHarness.ClientConfig(Tweak));

            using TestHarness.FailureObserver observer = TestHarness.ObserveFailures(server, client);

            // Validate on the pump thread, the instant the payload is delivered, then record the seed as received.
            ConcurrentDictionary<uint, byte> receivedSeeds = new();
            server.PacketReceived += args =>
            {
                byte[] copy = args.Payload.ToArray();
                string? violation = ValidatePattern(copy);
                if (violation is not null)
                    corruptions.Add($"cycle {cycle}: content {violation}");
                else
                    receivedSeeds[(uint)(copy[0] | (copy[1] << 8) | (copy[2] << 16) | (copy[3] << 24))] = 1;
            };

            server.Start();
            client.Start();

            SynapseConnection connection = client.Connect(new IPEndPoint(IPAddress.Loopback, port));
            TestHarness.PumpUntil(() => connection.State == ConnectionState.Connected, 2000, server, client);

            // Hold a batch of shared-pool canaries across this cycle's traffic. If the engine returns one of its
            // own buffers twice, a later rental can collide with a canary and overwrite its pattern.
            List<(byte[] buffer, int length, uint seed)> canaries = RentCanaries(cycle);

            List<uint> sentSeeds = [];

            for (int message = 0; message < MessagesPerCycle; message++)
            {
                uint seed = (uint)(cycle * 10_000 + message + 1);
                int length = PayloadSizes[message % PayloadSizes.Length];
                byte[] payload = MakePatternedPayload(seed, length);
                sentSeeds.Add(seed);

                client.Send(connection, payload, isReliable: true);
                Interlocked.Increment(ref totalSent);
            }

            bool all = TestHarness.PumpUntil(() => receivedSeeds.Count >= sentSeeds.Count, 6_000, server, client);

            VerifyCanaries(canaries, cycle, corruptions);
            ReturnCanaries(canaries);

            foreach (uint seed in sentSeeds)
            {
                if (receivedSeeds.ContainsKey(seed))
                    Interlocked.Increment(ref totalReceived);
                else
                    Interlocked.Increment(ref totalLost);
            }

            if (!all)
                corruptions.Add($"cycle {cycle}: only {receivedSeeds.Count}/{sentSeeds.Count} received (lost)");

            observer.AssertNoFailures();

            client.Disconnect(connection);
        }

        _output.WriteLine($"sent={totalSent} received={totalReceived} lost={totalLost} corruptions={corruptions.Count}");
        Assert.True(corruptions.IsEmpty, FormatCorruptions(corruptions));
    }

    [Fact]
    public void DeferredReadConsumer_ReliablePayloads_StayIntact()
    {
        // Mirrors how a transport consumes payloads: copy each delivered payload into a shared-pool rental on the
        // delivery callback, then read it LATER. Every copy is HELD for the whole cycle (alongside a batch of
        // canaries) and validated only at the end, so any buffer the engine hands to a second owner is caught as a
        // broken pattern. Each copy is also validated immediately on arrival to tell a corrupt-on-the-wire datagram
        // (ARRIVED-CORRUPT) apart from receive-side pool poisoning (DEFERRED-ALIASED). A separate drain thread
        // returns the held copies to the pool while the engine pump is running, widening the aliasing window.
        const int Cycles = 120;
        const int Bursts = 2;
        const int MessagesPerBurst = 16;

        ConcurrentBag<string> corruptions = [];

        void Tweak(SynapseConfig config)
        {
            config.ReceivedPayloadCopyEnabled = true;
            config.Reliable.MaximumPendingPackets = 1000;
        }

        for (int cycle = 0; cycle < Cycles && corruptions.IsEmpty; cycle++)
        {
            int port = TestHarness.GetFreePort();

            using SynapseManager server = new(TestHarness.ServerConfig(port, Tweak));
            using SynapseManager client = new(TestHarness.ClientConfig(Tweak));

            using TestHarness.FailureObserver observer = TestHarness.ObserveFailures(server, client);

            ConcurrentQueue<(byte[] copy, int length)> deferred = new();
            int receivedCount = 0;

            void DeferredConsumer(SynapseSocket.Core.Events.PacketReceivedEventArgs args)
            {
                ArraySegment<byte> source = args.Payload;
                byte[] copy = TrackedArrayPool<byte>.Rent(source.Count);
                if (source.Array is not null)
                    Array.Copy(source.Array, source.Offset, copy, 0, source.Count);

                string? arrived = ValidatePattern(copy, source.Count);
                if (arrived is not null)
                    corruptions.Add($"cycle {cycle}: ARRIVED-CORRUPT {arrived}");

                deferred.Enqueue((copy, source.Count));
                Interlocked.Increment(ref receivedCount);
            }

            SynapseConnection? toClient = null;
            server.ConnectionEstablished += args => toClient = args.Connection;
            server.PacketReceived += DeferredConsumer;
            client.PacketReceived += DeferredConsumer;

            server.Start();
            client.Start();

            SynapseConnection toServer = client.Connect(new IPEndPoint(IPAddress.Loopback, port));
            TestHarness.PumpUntil(() => toServer.State == ConnectionState.Connected && toClient is not null, 2000, server, client);

            List<(byte[] buffer, int length, uint seed)> canaries = RentCanaries(cycle);

            // Concurrent drain: a third thread reads each deferred copy and returns it to the pool while the engine
            // pump is running, widening the window in which an aliased buffer would be overwritten.
            using CancellationTokenSource drainCancellation = new();
            Task drainTask = Task.Run(() =>
            {
                while (!drainCancellation.IsCancellationRequested)
                {
                    while (deferred.TryDequeue(out (byte[] copy, int length) item))
                    {
                        string? violation = ValidatePattern(item.copy, item.length);
                        if (violation is not null)
                            corruptions.Add($"cycle {cycle}: DEFERRED-ALIASED {violation}");
                        TrackedArrayPool<byte>.Return(item.copy);
                    }
                    Thread.SpinWait(50);
                }
            });

            int expected = 0;
            for (int burst = 0; burst < Bursts; burst++)
            {
                for (int message = 0; message < MessagesPerBurst; message++)
                {
                    uint clientSeed = (uint)(cycle * 100_000 + burst * 1_000 + message + 1);
                    uint serverSeed = clientSeed + 500;
                    int length = PayloadSizes[message % PayloadSizes.Length];

                    client.Send(toServer, MakePatternedPayload(clientSeed, length), isReliable: true);
                    server.Send(toClient!, MakePatternedPayload(serverSeed, length), isReliable: true);
                    expected += 2;

                    server.Poll();
                    client.Poll();
                }
            }

            bool all = TestHarness.PumpUntil(() => Volatile.Read(ref receivedCount) >= expected, 8_000, server, client);
            TestHarness.PumpUntil(() => deferred.IsEmpty, 2_000, server, client);
            drainCancellation.Cancel();
            drainTask.Wait();

            VerifyCanaries(canaries, cycle, corruptions);
            ReturnCanaries(canaries);

            if (!all)
                corruptions.Add($"cycle {cycle}: only {receivedCount}/{expected} received (lost)");

            observer.AssertNoFailures();

            client.Disconnect(toServer);
        }

        Assert.True(corruptions.IsEmpty, FormatCorruptions(corruptions));
    }

    [Fact]
    public void TeardownWithPendingReliables_DoesNotPoisonSharedPool()
    {
        // Disconnect immediately after a reliable burst so teardown runs with reliables still pending. In the
        // single-threaded model teardown frees buffers inline (no in-flight retransmit on another thread), so this
        // is now a straightforward regression guard against any double-return.
        const int Cycles = 400;
        const int MessagesPerCycle = 12;

        ConcurrentBag<string> corruptions = [];

        for (int cycle = 0; cycle < Cycles && corruptions.IsEmpty; cycle++)
        {
            int port = TestHarness.GetFreePort();

            void Tweak(SynapseConfig config)
            {
                config.ReceivedPayloadCopyEnabled = true;
                config.Security.Enabled = false;
                config.Reliable.MaximumPendingPackets = 1000;
            }

            using SynapseManager server = new(TestHarness.ServerConfig(port, Tweak));
            using SynapseManager client = new(TestHarness.ClientConfig(Tweak));

            using TestHarness.FailureObserver observer = TestHarness.ObserveFailures(server, client);

            server.PacketReceived += args =>
            {
                byte[] copy = args.Payload.ToArray();
                string? violation = ValidatePattern(copy);
                if (violation is not null)
                    corruptions.Add($"cycle {cycle}: content {violation}");
            };

            server.Start();
            client.Start();

            SynapseConnection connection = client.Connect(new IPEndPoint(IPAddress.Loopback, port));
            TestHarness.PumpUntil(() => connection.State == ConnectionState.Connected, 2_000, server, client);

            List<(byte[] buffer, int length, uint seed)> canaries = RentCanaries(cycle);

            for (int message = 0; message < MessagesPerCycle; message++)
            {
                uint seed = (uint)(cycle * 10_000 + message + 1);
                int length = PayloadSizes[message % PayloadSizes.Length];
                byte[] payload = MakePatternedPayload(seed, length);
                client.Send(connection, payload, isReliable: true);
            }

            // No wait: tear down with reliables still pending.
            client.Disconnect(connection);

            VerifyCanaries(canaries, cycle, corruptions);
            ReturnCanaries(canaries);

            observer.AssertNoFailures();
        }

        Assert.True(corruptions.IsEmpty, FormatCorruptions(corruptions));
    }

    [Fact]
    public void ZeroCopyUnreliablePayloads_StayIntact_AcrossManyPackets()
    {
        // ReceivedPayloadCopyEnabled = false hands the ingress engine's own receive buffer straight to the callback on the
        // unreliable fast path. The engine keeps that buffer for every later datagram, so nothing downstream may
        // return it to the shared pool. Two detectors run here: each payload's pattern is validated the instant it is
        // delivered, and datagram-sized canaries are rented AFTER traffic has already flowed, so a receive buffer
        // wrongly handed back to the pool is rented out as a canary and then visibly overwritten by the datagrams
        // that keep arriving into it.
        const int Cycles = 8;
        const int WarmupMessages = 32;
        const int MessagesPerCycle = 400;
        const int DatagramCanaryCount = 8;

        ConcurrentBag<string> corruptions = [];
        int totalReceived = 0;

        for (int cycle = 0; cycle < Cycles && corruptions.IsEmpty; cycle++)
        {
            int port = TestHarness.GetFreePort();

            void Tweak(SynapseConfig config)
            {
                config.ReceivedPayloadCopyEnabled = false;
                config.Security.Enabled = false;
            }

            using SynapseManager server = new(TestHarness.ServerConfig(port, Tweak));
            using SynapseManager client = new(TestHarness.ClientConfig(Tweak));

            using TestHarness.FailureObserver observer = TestHarness.ObserveFailures(server, client);

            int receivedCount = 0;

            server.PacketReceived += args =>
            {
                byte[] copy = args.Payload.ToArray();
                string? violation = ValidatePattern(copy);

                if (violation is not null)
                    corruptions.Add($"cycle {cycle}: content {violation}");

                Interlocked.Increment(ref receivedCount);
            };

            server.Start();
            client.Start();

            SynapseConnection connection = client.Connect(new IPEndPoint(IPAddress.Loopback, port));
            TestHarness.PumpUntil(() => connection.State == ConnectionState.Connected, 2_000, server, client);

            // Warm up first. The receive buffer can only reach the pool once unreliable payloads have actually been
            // delivered, so the datagram canaries have to be rented after that has had a chance to happen.
            for (int message = 0; message < WarmupMessages; message++)
            {
                uint warmupSeed = (uint)(cycle * 1_000_000 + message + 1);
                client.Send(connection, MakePatternedPayload(warmupSeed, UnsegmentedPayloadSizes[message % UnsegmentedPayloadSizes.Length]), isReliable: false);

                server.Poll();
                client.Poll();
            }

            TestHarness.PumpUntil(() => Volatile.Read(ref receivedCount) >= WarmupMessages, 4_000, server, client);

            List<(byte[] buffer, int length, uint seed)> datagramCanaries = RentDatagramCanaries(cycle, DatagramCanaryCount);
            List<(byte[] buffer, int length, uint seed)> canaries = RentCanaries(cycle);

            for (int message = 0; message < MessagesPerCycle; message++)
            {
                uint seed = (uint)(cycle * 1_000_000 + WarmupMessages + message + 1);
                client.Send(connection, MakePatternedPayload(seed, UnsegmentedPayloadSizes[message % UnsegmentedPayloadSizes.Length]), isReliable: false);

                server.Poll();
                client.Poll();
            }

            int expected = WarmupMessages + MessagesPerCycle;
            TestHarness.PumpUntil(() => Volatile.Read(ref receivedCount) >= expected, 6_000, server, client);

            VerifyCanaries(datagramCanaries, cycle, corruptions);
            VerifyCanaries(canaries, cycle, corruptions);
            ReturnCanaries(datagramCanaries);
            ReturnCanaries(canaries);

            totalReceived += receivedCount;

            // Unreliable delivery is allowed to drop, but the fast path has to carry the overwhelming majority of
            // what was sent or the integrity check above proves nothing.
            if (receivedCount < expected * 9 / 10)
                corruptions.Add($"cycle {cycle}: only {receivedCount}/{expected} unreliable payloads delivered");

            observer.AssertNoFailures();

            client.Disconnect(connection);
        }

        _output.WriteLine($"received={totalReceived} corruptions={corruptions.Count}");
        Assert.True(corruptions.IsEmpty, FormatCorruptions(corruptions));
    }

    [Fact]
    public void ZeroCopyReceiveBuffer_IsNotReturnedToTheSharedPool()
    {
        // The ingress engine rents exactly one datagram-sized receive buffer at Start and returns it at Stop. On the
        // zero-copy fast path the delivery must not return it as well: a second return leaves the same array sitting
        // in the shared pool more than once, and the pool then hands that one array to two owners at the same time.
        const int Messages = 64;
        const int Rentals = 16;
        const int PayloadLength = 256;

        int port = TestHarness.GetFreePort();
        int receivedCount = 0;

        void Tweak(SynapseConfig config)
        {
            config.ReceivedPayloadCopyEnabled = false;
            config.Security.Enabled = false;
        }

        using (SynapseManager server = new(TestHarness.ServerConfig(port, Tweak)))
        using (SynapseManager client = new(TestHarness.ClientConfig(Tweak)))
        {
            using TestHarness.FailureObserver observer = TestHarness.ObserveFailures(server, client);

            server.PacketReceived += _ => Interlocked.Increment(ref receivedCount);

            server.Start();
            client.Start();

            SynapseConnection connection = client.Connect(new IPEndPoint(IPAddress.Loopback, port));
            Assert.True(TestHarness.PumpUntil(() => connection.State == ConnectionState.Connected, 2_000, server, client), "the client never connected");

            for (int message = 0; message < Messages; message++)
            {
                client.Send(connection, MakePatternedPayload((uint)(message + 1), PayloadLength), isReliable: false);

                server.Poll();
                client.Poll();
            }

            Assert.True(TestHarness.PumpUntil(() => Volatile.Read(ref receivedCount) >= Messages, 4_000, server, client), $"only {receivedCount}/{Messages} unreliable payloads were delivered");

            observer.AssertNoFailures();

            client.Disconnect(connection);
        }

        // Both engines have stopped and returned their receive buffers exactly once each. Draw from the datagram size
        // class: any reference the pool hands out twice is an array that was returned twice.
        List<byte[]> distinctRentals = new(Rentals);
        int duplicateCount = 0;

        for (int i = 0; i < Rentals; i++)
        {
            byte[] rental = TrackedArrayPool<byte>.Rent(MaximumUdpDatagramSize);
            bool isDuplicate = false;

            foreach (byte[] existingRental in distinctRentals)
            {
                if (ReferenceEquals(existingRental, rental))
                {
                    isDuplicate = true;
                    break;
                }
            }

            if (isDuplicate)
                duplicateCount++;
            else
                distinctRentals.Add(rental);
        }

        // Only the distinct references go back, so a failing run leaves the pool no worse than it already is.
        foreach (byte[] rental in distinctRentals)
            TrackedArrayPool<byte>.Return(rental);

        Assert.True(duplicateCount == 0, $"the shared pool handed out {duplicateCount} duplicate datagram buffer(s), so the ingress receive buffer was returned to it more than once");
    }

    /// <summary>
    /// Rents and patterns a batch of shared-pool buffers in size classes that overlap the engine's wire/payload buffers.
    /// </summary>
    private static List<(byte[] buffer, int length, uint seed)> RentCanaries(int cycle)
    {
        int[] sizes = [64, 256, 512, 1_200, 1_500, 2_048, 4_096];
        List<(byte[], int, uint)> canaries = new(sizes.Length * 4);

        for (int repeat = 0; repeat < 4; repeat++)
        {
            for (int s = 0; s < sizes.Length; s++)
            {
                int length = sizes[s];
                uint seed = (uint)(0xCA_00_00_00 + cycle * 100 + repeat * 10 + s);
                byte[] buffer = TrackedArrayPool<byte>.Rent(length);
                byte[] pattern = MakePatternedPayload(seed, length);
                Array.Copy(pattern, buffer, length);
                canaries.Add((buffer, length, seed));
            }
        }

        return canaries;
    }

    /// <summary>
    /// Rents and patterns buffers in the datagram size class the ingress engine's receive buffer occupies, so a
    /// receive buffer wrongly returned to the shared pool is handed back here and is then caught the moment the
    /// engine writes the next datagram into it.
    /// </summary>
    private static List<(byte[] buffer, int length, uint seed)> RentDatagramCanaries(int cycle, int count)
    {
        List<(byte[], int, uint)> canaries = new(count);

        for (int i = 0; i < count; i++)
        {
            uint seed = (uint)(0xDA_00_00_00 + cycle * 100 + i);
            byte[] buffer = TrackedArrayPool<byte>.Rent(MaximumUdpDatagramSize);
            FillPattern(buffer, seed, MaximumUdpDatagramSize);
            canaries.Add((buffer, MaximumUdpDatagramSize, seed));
        }

        return canaries;
    }

    /// <summary>
    /// Re-verifies each canary's pattern; a mismatch means another owner wrote into a buffer we still hold.
    /// </summary>
    private static void VerifyCanaries(List<(byte[] buffer, int length, uint seed)> canaries, int cycle, ConcurrentBag<string> corruptions)
    {
        foreach ((byte[] buffer, int length, uint seed) in canaries)
        {
            for (int i = 0; i < length; i++)
            {
                byte expected = i < 4 ? (byte)((seed >> (i * 8)) & 0xFF) : (byte)((seed + (uint)i) & 0xFF);
                if (buffer[i] != expected)
                {
                    corruptions.Add($"cycle {cycle}: CANARY seed={seed} len={length} byte[{i}]={buffer[i]} expected={expected}");
                    break;
                }
            }
        }
    }

    private static void ReturnCanaries(List<(byte[] buffer, int length, uint seed)> canaries)
    {
        foreach ((byte[] buffer, int _, uint _) in canaries)
            TrackedArrayPool<byte>.Return(buffer);
    }

    private static string FormatCorruptions(ConcurrentBag<string> corruptions)
    {
        string[] snapshot = [.. corruptions];
        int show = Math.Min(snapshot.Length, 15);
        return $"{snapshot.Length} corruption(s):" + Environment.NewLine + string.Join(Environment.NewLine, snapshot[..show]);
    }
}
