using System;
using System.Collections.Generic;
using System.Net.Sockets;
using System.Reflection;
using SynapseSocket.Connections;
using SynapseSocket.Core;
using SynapseSocket.Core.Configuration;
using Xunit;

namespace SynapseSocket.Tests.Transport;

/// <summary>
/// Real loopback coverage for opt-in synchronous UDP submission.
/// </summary>
public sealed class ParallelSendTests
{
    /// <summary>
    /// Ordinary callers never opt in implicitly, and excessive settings are bounded.
    /// </summary>
    [Fact]
    public void DisabledByDefault()
    {
        SynapseConfig synapseConfig = TestHarness.ClientConfig();
        Assert.Equal(0, synapseConfig.AdditionalSendThreads);
        synapseConfig.AdditionalSendThreads = 40;
        Assert.Equal(3, synapseConfig.AdditionalSendThreads);
        synapseConfig.AdditionalSendThreads = -1;
        using SynapseManager serverSynapseManager = new(synapseConfig);
        serverSynapseManager.Start();
        Assert.False(serverSynapseManager.CanSendParallel);
        Assert.False(serverSynapseManager.TrySendParallel(new UnreliableSend[2]));
    }

    /// <summary>
    /// Interleaved sends keep each receiver's order, offsets and token. Completion stays on the caller.
    /// </summary>
    /// <param name="threads">The number of additional send threads.</param>
    /// <param name="areTokensEnabled">Whether both ends use data session tokens.</param>
    [Theory]
    [InlineData(1, false)]
    [InlineData(2, true)]
    [InlineData(3, true)]
    public void SendsInOrder(int threads, bool areTokensEnabled)
    {
        using SynapseManager serverSynapseManager = Start(threads, areTokensEnabled);
        using SynapseManager first = Start(0, areTokensEnabled);
        using SynapseManager second = Start(0, areTokensEnabled);
        SynapseConnection firstSynapseConnection = Connect(serverSynapseManager, first);
        SynapseConnection secondSynapseConnection = Connect(serverSynapseManager, second);
        List<int> receivedLeft = [];
        List<int> receivedRight = [];
        List<int> completed = [];
        List<int> completionThreads = [];
        first.PacketReceived += packet => receivedLeft.Add(packet.Payload.Count == 0 ? -1 : packet.Payload[0]);
        second.PacketReceived += packet => receivedRight.Add(packet.Payload[0]);
        serverSynapseManager.PacketSent += packet =>
        {
            completed.Add(packet.Payload.Count == 0 ? -1 : packet.Payload[0]);
            completionThreads.Add(Environment.CurrentManagedThreadId);
        };
        long before = serverSynapseManager.Telemetry.PacketsOut;
        UnreliableSend[] sends = [new(firstSynapseConnection, new([9, 1, 9], 1, 1)), new(secondSynapseConnection, new([2])), new(firstSynapseConnection, new([3])), new(secondSynapseConnection, new([4])), new(firstSynapseConnection, Array.Empty<byte>())];
        Assert.True(serverSynapseManager.TrySendParallel(sends));
        Assert.True(serverSynapseManager.TrySendParallel(sends));
        Assert.Equal(before + 10, serverSynapseManager.Telemetry.PacketsOut);
        Assert.Equal(new[] { 1, 2, 3, 4, -1, 1, 2, 3, 4, -1 }, completed);
        foreach (int thread in completionThreads)
            Assert.Equal(Environment.CurrentManagedThreadId, thread);

        foreach (UnreliableSend send in sends)
            Assert.Null(send.Failure);

        Assert.True(TestHarness.PumpUntil(() => receivedLeft.Count == 6 && receivedRight.Count == 4, 3000, serverSynapseManager, first, second));
        Assert.Equal(new[] { 1, 3, -1, 1, 3, -1 }, receivedLeft);
        Assert.Equal(new[] { 2, 4, 2, 4 }, receivedRight);
    }

    /// <summary>
    /// Reject a whole submission before the first send on unsupported input or pending older messages.
    /// </summary>
    [Fact]
    public void RejectsWithoutSendingAPrefix()
    {
        using SynapseManager serverSynapseManager = Start(3, true);
        using SynapseManager clientSynapseManager = Start(0, true);
        SynapseConnection synapseConnection = Connect(serverSynapseManager, clientSynapseManager);
        UnreliableSend send = new(synapseConnection, new([1]));
        long before = serverSynapseManager.Telemetry.PacketsOut;
        Assert.False(serverSynapseManager.TrySendParallel([send]));
        Assert.False(serverSynapseManager.TrySendParallel([send, new(synapseConnection, new byte[2000])]));
        Assert.False(serverSynapseManager.TrySendParallel([send, new(clientSynapseManager.Connections.Connections[0], new([2]))]));
        Assert.False(serverSynapseManager.TrySendParallel(new UnreliableSend[SynapseManager.MaximumParallelSends + 1]));
        Assert.Equal(SendResult.Queued, serverSynapseManager.SendBatched(synapseConnection, new([3]), isReliable: false));
        Assert.False(serverSynapseManager.TrySendParallel([send, send]));
        Assert.Equal(before, serverSynapseManager.Telemetry.PacketsOut);
        serverSynapseManager.FlushBatches();
        Assert.True(serverSynapseManager.TrySendParallel([send, send]));
        serverSynapseManager.Stop();
        Assert.False(serverSynapseManager.TrySendParallel([send, send]));
    }

    /// <summary>
    /// A stop during the first completion cannot release the peer under the next notification.
    /// </summary>
    [Fact]
    public void StopDuringCompletion()
    {
        using SynapseManager serverSynapseManager = Start(3, false);
        using SynapseManager clientSynapseManager = Start(0, false);
        SynapseConnection synapseConnection = Connect(serverSynapseManager, clientSynapseManager);
        List<int> ports = [];
        serverSynapseManager.PacketSent += packet =>
        {
            ports.Add(packet.EndPoint.Port);
            if (ports.Count == 1)
                serverSynapseManager.Stop();
        };
        int port = synapseConnection.RemoteEndPoint.Port;
        Assert.True(serverSynapseManager.TrySendParallel([new(synapseConnection, new([1])), new(synapseConnection, new([2]))]));
        Assert.Equal(new[] { port, port }, ports);
        Assert.False(serverSynapseManager.CanSendParallel);
    }

    /// <summary>
    /// Throttle and simulator state must never be bypassed by worker sends.
    /// </summary>
    /// <param name="isThrottleEnabled">Whether to use a throttle instead of simulated latency.</param>
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void QueuedTransportsStaySerial(bool isThrottleEnabled)
    {
        SynapseConfig synapseConfig = TestHarness.ClientConfig();
        synapseConfig.AdditionalSendThreads = 3;
        synapseConfig.SendThrottle.Enabled = isThrottleEnabled;
        synapseConfig.LatencySimulator.Enabled = !isThrottleEnabled;
        synapseConfig.LatencySimulator.BaseLatencyMilliseconds = 5;
        using SynapseManager serverSynapseManager = new(synapseConfig);
        serverSynapseManager.Start();
        Assert.False(serverSynapseManager.CanSendParallel);
    }

    /// <summary>
    /// Close this fixture's only socket to force real failures without stopping the poll engine.
    /// </summary>
    [Fact]
    public void FailedCallsDoNotPublishSuccess()
    {
        using SynapseManager serverSynapseManager = Start(3, false);
        using SynapseManager clientSynapseManager = Start(0, false);
        SynapseConnection synapseConnection = Connect(serverSynapseManager, clientSynapseManager);
        int completed = 0;
        serverSynapseManager.PacketSent += _ => completed++;
        long before = serverSynapseManager.Telemetry.PacketsOut;
        FieldInfo sockets = typeof(SynapseManager).GetField("_sockets", BindingFlags.Instance | BindingFlags.NonPublic)!;
        Assert.Single((List<Socket>)sockets.GetValue(serverSynapseManager)!).Dispose();
        UnreliableSend[] sends = [new(synapseConnection, new([1])), new(synapseConnection, new([2]))];
        Assert.True(serverSynapseManager.TrySendParallel(sends));
        Assert.NotNull(sends[0].Failure);
        Assert.NotNull(sends[1].Failure);
        Assert.Equal(0, completed);
        Assert.Equal(before, serverSynapseManager.Telemetry.PacketsOut);
    }

    /// <summary>
    /// Start a loopback-only engine on an ephemeral port.
    /// </summary>
    /// <param name="threads">The number of additional send threads.</param>
    /// <param name="areTokensEnabled">Whether both ends use data session tokens.</param>
    /// <returns>The running loopback manager.</returns>
    private static SynapseManager Start(int threads, bool areTokensEnabled)
    {
        SynapseConfig synapseConfig = TestHarness.ClientConfig();
        synapseConfig.AdditionalSendThreads = threads;
        synapseConfig.Security.DataSessionTokenEnabled = areTokensEnabled;
        SynapseManager synapseManager = new(synapseConfig);
        synapseManager.Start();

        return synapseManager;
    }

    /// <summary>
    /// Wait until both sides are connected and return the server's peer.
    /// </summary>
    /// <param name="serverSynapseManager">The listening manager.</param>
    /// <param name="clientSynapseManager">The connecting manager.</param>
    /// <returns>The server connection after the handshake completes.</returns>
    private static SynapseConnection Connect(SynapseManager serverSynapseManager, SynapseManager clientSynapseManager)
    {
        int index = serverSynapseManager.Connections.Count;
        SynapseConnection clientSynapseConnection = clientSynapseManager.Connect(serverSynapseManager.BoundEndPoints[0]);
        Assert.True(TestHarness.PumpUntil(() => clientSynapseConnection.State == ConnectionState.Connected && serverSynapseManager.Connections.Count > index
            && serverSynapseManager.Connections.Connections[index].State == ConnectionState.Connected, 3000, serverSynapseManager, clientSynapseManager));

        return serverSynapseManager.Connections.Connections[index];
    }
}
