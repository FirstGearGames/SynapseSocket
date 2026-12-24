using System;
using System.Collections.Generic;
using SynapseSocket.Connections;
using SynapseSocket.Core;
using SynapseSocket.Core.Configuration;
using SynapseSocket.Packets;
using Xunit;

namespace SynapseSocket.Tests.Transport;

/// <summary>
/// Exercises application batching over live loopback sockets.
/// </summary>
public sealed class SendBatchTests
{
    /// <summary>
    /// Bounds connection and delivery waits on a busy machine.
    /// </summary>
    private const int WaitMilliseconds = 3000;

    /// <summary>
    /// Both flush paths preserve messages, empty payloads, offsets and the reliability flag.
    /// </summary>
    [Theory]
    [InlineData(false, false, true)]
    [InlineData(true, false, false)]
    [InlineData(false, true, false)]
    [InlineData(true, true, true)]
    public void Batches_Copy_On_Send_And_Deliver_Once(bool isReliable, bool isManual, bool isCopyEnabled)
    {
        using SynapseManager server = new(TestHarness.ClientConfig(config =>
        {
            config.Security.DataSessionTokenEnabled = true;
            config.ReceivedPayloadCopyEnabled = isCopyEnabled;
        }));
        using SynapseManager client = new(TestHarness.ClientConfig(config => config.Security.DataSessionTokenEnabled = true));
        SynapseConnection clientSynapseConnection = Connect(server, client);
        List<(int Length, int Value, bool IsReliable)> received = [];
        int accepted = 0;
        int clientReceivedCount = 0;
        client.PacketSent += _ => accepted++;
        client.PacketReceived += _ => clientReceivedCount++;
        server.PacketReceived += packet => received.Add((packet.Payload.Count, packet.Payload.Count == 0 ? -1 : packet.Payload[0], packet.IsReliable));
        long before = client.Telemetry.PacketsOut;
        byte[] message = [0, 7, 9];
        Assert.Equal(SendResult.Queued, client.SendBatched(clientSynapseConnection, new(message, 1, 1), isReliable));
        message[1] = 8;
        client.SendBatched(clientSynapseConnection, new(message, 1, 1), isReliable);
        client.SendBatched(clientSynapseConnection, Array.Empty<byte>(), isReliable);
        Assert.Equal(before, client.Telemetry.PacketsOut);
        Assert.Equal(3, accepted);
        server.Send(server.Connections.Connections[0], new([1]), isReliable: false);

        if (isManual)
        {
            client.FlushBatches();
            client.FlushBatches();
            Assert.Equal(0, clientReceivedCount);
        }
        else
        {
            client.Poll();
        }

        Assert.Equal(before + 1, client.Telemetry.PacketsOut);
        Assert.Equal(3, accepted);
        Assert.True(TestHarness.PumpUntil(() => received.Count >= 3 && clientReceivedCount == 1 && clientSynapseConnection.PendingReliableQueue.Count == 0, WaitMilliseconds, server, client));
        Assert.Equal([(1, 7, isReliable), (1, 8, isReliable), (0, -1, isReliable)], received);
    }

    /// <summary>
    /// An immediate send submits earlier messages and a singleton retains its ordinary wire size.
    /// </summary>
    [Fact]
    public void Immediate_Send_Flushes_Both_Modes_And_Respects_Sequence()
    {
        using SynapseManager server = new(TestHarness.ClientConfig());
        using SynapseManager client = new(TestHarness.ClientConfig());
        SynapseConnection clientSynapseConnection = Connect(server, client);
        List<byte> reliable = [];
        List<byte> unreliable = [];
        server.PacketReceived += packet => (packet.IsReliable ? reliable : unreliable).Add(packet.Payload[0]);
        long before = client.Telemetry.PacketsOut;
        long bytes = client.Telemetry.BytesOut;
        client.SendBatched(clientSynapseConnection, new([1]), isReliable: true);
        client.SendBatched(clientSynapseConnection, new([7]), isReliable: false);
        client.SendBatched(clientSynapseConnection, new([2]), isReliable: true);
        Assert.Equal(SendResult.Sent, client.Send(clientSynapseConnection, new([3]), isReliable: true));
        Assert.Equal(before + 3, client.Telemetry.PacketsOut);
        Assert.Equal(bytes + 9 + 2 + 4, client.Telemetry.BytesOut);
        Assert.True(TestHarness.PumpUntil(() => reliable.Count == 3 && unreliable.Count == 1, WaitMilliseconds, server, client));
        Assert.Equal([1, 2, 3], reliable);
        Assert.Equal([7], unreliable);
    }

    /// <summary>
    /// A full packet leaves when the next item cannot fit. A larger message retains segmentation.
    /// </summary>
    [Fact]
    public void Mtu_Overflow_And_Segmentation_Preserve_Message_Boundaries()
    {
        using SynapseManager server = new(TestHarness.ClientConfig());
        using SynapseManager client = new(TestHarness.ClientConfig());
        SynapseConnection clientSynapseConnection = Connect(server, client);
        List<int> lengths = [];
        server.PacketReceived += packet => lengths.Add(packet.Payload.Count);
        long before = client.Telemetry.PacketsOut;
        int remaining = client.MaximumPayloadSize - 4 - 500;
        client.SendBatched(clientSynapseConnection, new byte[500], isReliable: true);
        client.SendBatched(clientSynapseConnection, new byte[remaining], isReliable: true);
        Assert.Equal(before, client.Telemetry.PacketsOut);
        client.SendBatched(clientSynapseConnection, new([3]), isReliable: true);
        Assert.Equal(before + 1, client.Telemetry.PacketsOut);
        client.SendBatched(clientSynapseConnection, new byte[3000], isReliable: true);
        Assert.True(TestHarness.PumpUntil(() => lengths.Count == 4, WaitMilliseconds, server, client));
        Assert.Equal([500, remaining, 1, 3000], lengths);
    }

    /// <summary>
    /// A reliable batch held behind a missing sequence keeps its framing and shares one acknowledgement.
    /// </summary>
    [Fact]
    public void Reliable_Batch_Waits_For_Missing_Ordinary_Message()
    {
        using SynapseManager server = new(TestHarness.ClientConfig());
        using SynapseManager client = new(TestHarness.ClientConfig());
        SynapseConnection clientSynapseConnection = Connect(server, client);
        SynapseConnection serverSynapseConnection = server.Connections.Connections[0];
        List<byte> received = [];
        server.PacketReceived += packet => received.Add(packet.Payload[0]);
        clientSynapseConnection.NextOutgoingSequence = 1;
        client.SendBatched(clientSynapseConnection, new([2]), isReliable: true);
        client.SendBatched(clientSynapseConnection, new([3]), isReliable: true);
        client.FlushBatches();
        Assert.Single(clientSynapseConnection.PendingReliableQueue);
        Assert.True(TestHarness.PumpUntil(() => serverSynapseConnection.ReorderBuffer.Count == 1, WaitMilliseconds, server));
        Assert.Empty(received);
        clientSynapseConnection.NextOutgoingSequence = 0;
        client.Send(clientSynapseConnection, new([1]), isReliable: true);
        Assert.True(TestHarness.PumpUntil(() => received.Count >= 3 && clientSynapseConnection.PendingReliableQueue.Count == 0, WaitMilliseconds, server, client));
        Assert.Equal([1, 2, 3], received);
        Assert.Equal(0UL, serverSynapseConnection.ReorderBufferByteCount);
    }

    /// <summary>
    /// A truncated tail invalidates the entire batch before acknowledgement or delivery.
    /// </summary>
    [Fact]
    public void Malformed_Batch_Delivers_No_Prefix_And_Consumes_No_Sequence()
    {
        using SynapseManager server = new(TestHarness.ClientConfig());
        using SynapseManager client = new(TestHarness.ClientConfig());
        SynapseConnection clientSynapseConnection = Connect(server, client);
        List<byte> received = [];
        server.PacketReceived += packet => received.Add(packet.Payload[0]);
        long before = server.Telemetry.PacketsDroppedIn;
        long sent = server.Telemetry.PacketsOut;
        client.SendRaw(clientSynapseConnection.RemoteEndPoint, new([(byte)PacketType.ReliableBatch, 0, 0, 1, 0, 3, 2, 0, 4]));
        Assert.True(TestHarness.PumpUntil(() => server.Telemetry.PacketsDroppedIn > before, WaitMilliseconds, server));
        Assert.Empty(received);
        Assert.Equal(sent, server.Telemetry.PacketsOut);
        client.Send(clientSynapseConnection, new([5]), isReliable: true);
        Assert.True(TestHarness.PumpUntil(() => received.Count > 0, WaitMilliseconds, server, client));
        Assert.Equal([5], received);
    }

    /// <summary>
    /// The first full batch takes the last available sequence slot. Further messages are refused until its ACK.
    /// </summary>
    [Fact]
    public void Full_Reliable_Backlog_Rejects_A_New_Batch()
    {
        using SynapseManager server = new(TestHarness.ClientConfig());
        using SynapseManager client = new(TestHarness.ClientConfig(config => config.Reliable.MaximumPendingPackets = 1));
        SynapseConnection clientSynapseConnection = Connect(server, client);
        client.SendBatched(clientSynapseConnection, new byte[600], isReliable: true);
        Assert.Equal(SendResult.Dropped, client.SendBatched(clientSynapseConnection, new byte[600], isReliable: true));
        Assert.Single(clientSynapseConnection.PendingReliableQueue);
        Assert.True(TestHarness.PumpUntil(() => clientSynapseConnection.PendingReliableQueue.Count == 0, WaitMilliseconds, server, client));
        Assert.Equal(SendResult.Queued, client.SendBatched(clientSynapseConnection, new([1]), isReliable: true));
    }

    /// <summary>
    /// The two delivery modes share a throttle queue. An overflow must refuse the new message at the call site.
    /// </summary>
    [Fact]
    public void DropNewest_Accounts_For_Both_Open_Batches()
    {
        using SynapseManager server = new(TestHarness.ClientConfig());
        using SynapseManager client = new(TestHarness.ClientConfig(config =>
        {
            config.SendThrottle.Enabled = true;
            config.SendThrottle.MaximumBytesPerRelease = 1;
            config.SendThrottle.MinimumReleaseIntervalMilliseconds = 100;
            config.SendThrottle.MaximumQueuedBytes = config.MaximumTransmissionUnit;
            config.SendThrottle.QueueFullAction = SendQueueFullAction.DropNewest;
        }));
        SynapseConnection clientSynapseConnection = Connect(server, client);
        List<int> received = [];
        server.PacketReceived += packet => received.Add(packet.Payload.Count);
        Assert.Equal(SendResult.Sent, client.Send(clientSynapseConnection, new([1]), isReliable: false));
        Assert.Equal(SendResult.Queued, client.SendBatched(clientSynapseConnection, new byte[500], isReliable: true));
        Assert.Equal(SendResult.Queued, client.SendBatched(clientSynapseConnection, new byte[400], isReliable: false));
        Assert.Equal(SendResult.Dropped, client.SendBatched(clientSynapseConnection, new byte[350], isReliable: true));
        Assert.True(TestHarness.PumpUntil(() => received.Count == 3, WaitMilliseconds, server, client));
        Assert.Equal([1, 500, 400], received);
    }

    /// <summary>
    /// The reliable cap counts packets. Graceful close includes a buffered final packet.
    /// </summary>
    [Fact]
    public void Graceful_Close_Waits_For_The_Last_Batch()
    {
        using SynapseManager server = new(TestHarness.ClientConfig());
        using SynapseManager client = new(TestHarness.ClientConfig(config => config.Reliable.MaximumPendingPackets = 1));
        SynapseConnection clientSynapseConnection = Connect(server, client);
        List<byte> received = [];
        server.PacketReceived += packet => received.Add(packet.Payload[0]);
        client.SendBatched(clientSynapseConnection, new([1]), isReliable: true);
        client.SendBatched(clientSynapseConnection, new([2]), isReliable: true);
        client.DisconnectAfterDelivery(clientSynapseConnection);
        Assert.True(clientSynapseConnection.IsClosing);
        Assert.Single(clientSynapseConnection.PendingReliableQueue);
        Assert.True(TestHarness.PumpUntil(() => client.Connections.Count == 0 && received.Count == 2, WaitMilliseconds, server, client));
        Assert.Equal([1, 2], received);
    }

    /// <summary>
    /// Disconnecting inside a callback cancels the remaining deliveries on that session.
    /// </summary>
    [Fact]
    public void Disconnect_During_Batch_Stops_Delivery()
    {
        using SynapseManager server = new(TestHarness.ClientConfig());
        using SynapseManager client = new(TestHarness.ClientConfig());
        SynapseConnection clientSynapseConnection = Connect(server, client);
        List<byte> received = [];
        server.PacketReceived += packet =>
        {
            received.Add(packet.Payload[0]);
            server.Disconnect(packet.Connection);
        };

        client.SendBatched(clientSynapseConnection, new([1]), isReliable: true);
        client.SendBatched(clientSynapseConnection, new([2]), isReliable: true);
        Assert.True(TestHarness.PumpUntil(() => received.Count > 0, WaitMilliseconds, server, client));
        Assert.Equal([1], received);
    }

    /// <summary>
    /// Receiving an already delivered sequence again never repeats any of its callbacks.
    /// </summary>
    [Fact]
    public void Duplicate_Reliable_Batch_Delivers_Its_Messages_Once()
    {
        using SynapseManager server = new(TestHarness.ClientConfig());
        using SynapseManager client = new(TestHarness.ClientConfig());
        SynapseConnection clientSynapseConnection = Connect(server, client);
        List<byte> received = [];
        server.PacketReceived += packet => received.Add(packet.Payload[0]);
        byte[] batch = [(byte)PacketType.ReliableBatch, 0, 0, 1, 0, 1, 1, 0, 2];
        client.SendRaw(clientSynapseConnection.RemoteEndPoint, batch);
        client.SendRaw(clientSynapseConnection.RemoteEndPoint, batch);
        clientSynapseConnection.NextOutgoingSequence = 1;
        client.Send(clientSynapseConnection, new([3]), isReliable: true);
        Assert.True(TestHarness.PumpUntil(() => received.Count >= 3 && clientSynapseConnection.PendingReliableQueue.Count == 0, WaitMilliseconds, server, client));
        Assert.Equal([1, 2, 3], received);
    }

    /// <summary>
    /// An immediate close discards unsent messages and returns both rentals before the connection can be reused.
    /// </summary>
    [Fact]
    public void Immediate_Disconnect_Clears_Pending_Batches()
    {
        using SynapseManager server = new(TestHarness.ClientConfig());
        using SynapseManager client = new(TestHarness.ClientConfig());
        SynapseConnection clientSynapseConnection = Connect(server, client);
        bool isCleared = false;
        int received = 0;
        server.PacketReceived += _ => received++;
        client.ConnectionReleased += packet =>
        {
            SynapseConnection releasedSynapseConnection = packet.Connection;
            isCleared = releasedSynapseConnection.ReliableBatch.Length == 0 && releasedSynapseConnection.UnreliableBatch.Length == 0 && !releasedSynapseConnection.IsBatchingSupported;
        };

        client.SendBatched(clientSynapseConnection, new([1]), isReliable: true);
        client.SendBatched(clientSynapseConnection, new([2]), isReliable: false);
        client.Disconnect(clientSynapseConnection);
        client.FlushBatches();
        Assert.True(TestHarness.PumpUntil(() => isCleared && server.Connections.Count == 0, WaitMilliseconds, server, client));
        Assert.Equal(0, received);
    }

    /// <summary>
    /// Waits until both ends have completed the handshake.
    /// </summary>
    private static SynapseConnection Connect(SynapseManager serverSynapseManager, SynapseManager clientSynapseManager)
    {
        serverSynapseManager.Start();
        clientSynapseManager.Start();
        SynapseConnection clientSynapseConnection = clientSynapseManager.Connect(serverSynapseManager.BoundEndPoints[0]);
        Assert.True(TestHarness.PumpUntil(() => clientSynapseConnection.State is ConnectionState.Connected && serverSynapseManager.Connections.Count == 1, WaitMilliseconds, serverSynapseManager, clientSynapseManager));
        Assert.True(clientSynapseConnection.IsBatchingSupported);
        return clientSynapseConnection;
    }
}
