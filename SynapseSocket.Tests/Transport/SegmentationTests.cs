using System;
using System.Linq;
using System.Net;
using System.Net.Sockets;
using SynapseSocket.Connections;
using SynapseSocket.Packets;
using SynapseSocket.Core;
using Xunit;
using SynapseSocket.Core.Configuration;
using SynapseSocket.Core.Events;

namespace SynapseSocket.Tests.Transport;

public class SegmentationTests
{
    [Theory]
    [InlineData(PacketType.ReliableSegmented, 13, 0x1234)]
    [InlineData(PacketType.Segmented, 6, 0x5678)]
    public void Segment_Header_Carries_One_Identifier(PacketType packetType, byte typeByte, ushort identifier)
    {
        byte[] header = new byte[5];
        Assert.Equal(5, PacketHeader.MaximumHeaderSize);
        Assert.Equal(5, PacketHeader.ComputeHeaderSize(packetType));
        Assert.Equal(5, PacketHeader.Write(header, packetType, 0x1234, 0x5678, 254, 255));
        Assert.Equal(new byte[] { typeByte, (byte)identifier, (byte)(identifier >> 8), 254, 255 }, header);
        for (int length = 0; length < header.Length; length++)
            Assert.False(PacketHeader.TryRead(header.AsSpan(0, length), out _, out _, out _, out _, out _, out _));

        Assert.True(PacketHeader.TryRead(header, out int size, out PacketType readPacketType, out ushort sequence, out ushort segmentId, out byte index, out byte count));
        Assert.Equal(header.Length, size);
        Assert.Equal(packetType, readPacketType);
        Assert.Equal(packetType == PacketType.ReliableSegmented ? 0x1234 : 0, sequence);
        Assert.Equal(identifier, segmentId);
        Assert.Equal(254, index);
        Assert.Equal(255, count);
    }

    [Fact]
    public void Previous_Reliable_Segment_Header_Is_Refused()
    {
        byte[] legacyHeader = [7, 1, 0, 2, 0, 0, 2];
        Assert.False(PacketHeader.TryRead(legacyHeader, out _, out _, out _, out _, out _, out _));
    }

    [Theory]
    [InlineData(true, false)]
    [InlineData(false, true)]
    public void Rejected_Reliable_Split_Preserves_Delivery(bool isReliable, bool isTokenEnabled)
    {
        int port = TestHarness.GetFreePort();
        using SynapseManager server = new(TestHarness.ServerConfig(port, Configure));
        using SynapseManager client = new(TestHarness.ClientConfig(Configure));
        server.Start();
        client.Start();
        SynapseConnection clientSynapseConnection = client.Connect(new IPEndPoint(IPAddress.Loopback, port));
        Assert.True(TestHarness.PumpUntil(() => clientSynapseConnection.State == ConnectionState.Connected && server.Connections.Count == 1, 2000, server, client));
        SynapseConnection serverSynapseConnection = server.Connections.Connections[0];
        clientSynapseConnection.NextOutgoingSequence = ushort.MaxValue;
        serverSynapseConnection.NextExpectedSequence = ushort.MaxValue;
        int delivered = 0;
        int faultCount = 0;
        ushort faultSequence = 0;
        SynapseConnection? faultSynapseConnection = null;
        server.RemoteSplitFailed += (synapseConnection, sequence) =>
        {
            faultCount++;
            faultSynapseConnection = synapseConnection;
            faultSequence = sequence;
        };
        byte[]? received = null;
        server.PacketReceived += packet =>
        {
            delivered++;
            received = packet.Payload.ToArray();
        };

        int capacity = (int)client.MaximumTransmissionUnit - PacketHeader.MaximumHeaderSize - clientSynapseConnection.DataSessionTokenReservedSize;
        byte[] payload = new byte[capacity * 2];
        new Random(42).NextBytes(payload);
        Assert.Throws<InvalidOperationException>(() => client.Send(clientSynapseConnection, new byte[payload.Length + 1], isReliable));
        Assert.Equal(0, clientSynapseConnection.NextOutgoingSequence);
        Assert.True(clientSynapseConnection.PendingReliableQueue.ContainsKey(ushort.MaxValue));
        Assert.True(TestHarness.PumpUntil(() => faultCount == 1 && clientSynapseConnection.PendingReliableQueue.Count == 0, 3000, server, client));
        Assert.Same(serverSynapseConnection, faultSynapseConnection);
        Assert.Equal(ushort.MaxValue, faultSequence);
        Assert.Equal(0, serverSynapseConnection.NextExpectedSequence);
        Assert.Equal(0, delivered);
        Assert.Equal(0, clientSynapseConnection.PendingReliableQueue.Count);

        client.Send(clientSynapseConnection, payload, isReliable);
        Assert.True(TestHarness.PumpUntil(() => delivered == 1 && clientSynapseConnection.PendingReliableQueue.Count == 0, 3000, server, client));
        Assert.Equal(payload, received);
        Assert.Equal(1, serverSynapseConnection.NextExpectedSequence);
        Assert.Equal(1, faultCount);

        void Configure(SynapseConfig synapseConfig)
        {
            synapseConfig.Segment.MaximumSegments = 2;
            synapseConfig.Segment.UnreliableMode = UnreliableSegmentMode.SegmentReliable;
            synapseConfig.Security.DataSessionTokenEnabled = isTokenEnabled;
        }
    }

    /// <summary>
    /// A rejected payload occupies exactly one ordered position between two normal messages.
    /// </summary>
    [Fact]
    public void Split_Fault_Takes_One_Sequence_Between_Reliable_Messages()
    {
        int port = TestHarness.GetFreePort();
        using SynapseManager server = new(TestHarness.ServerConfig(port));
        using SynapseManager client = new(TestHarness.ClientConfig(config => config.Segment.MaximumSegments = 2));
        server.Start();
        client.Start();
        SynapseConnection clientSynapseConnection = client.Connect(new IPEndPoint(IPAddress.Loopback, port));
        Assert.True(TestHarness.PumpUntil(() => clientSynapseConnection.State == ConnectionState.Connected && server.Connections.Count == 1, 2000, server, client));
        SynapseConnection serverSynapseConnection = server.Connections.Connections[0];
        clientSynapseConnection.NextOutgoingSequence = 10;
        serverSynapseConnection.NextExpectedSequence = 10;
        System.Collections.Generic.List<string> received = [];
        server.PacketReceived += packet => received.Add($"data {packet.Payload[0]}");
        server.RemoteSplitFailed += (_, sequence) => received.Add($"fault {sequence}");

        client.Send(clientSynapseConnection, new byte[] { 10 }, isReliable: true);
        Assert.Throws<InvalidOperationException>(() => client.Send(clientSynapseConnection, new byte[4096], isReliable: true));
        client.Send(clientSynapseConnection, new byte[] { 12 }, isReliable: true);

        Assert.Equal(13, clientSynapseConnection.NextOutgoingSequence);
        Assert.Equal(3, clientSynapseConnection.PendingReliableQueue.Count);
        Assert.True(TestHarness.PumpUntil(() => received.Count >= 3 && clientSynapseConnection.PendingReliableQueue.Count == 0, 3000, server, client));
        Assert.Equal(new[] { "data 10", "fault 11", "data 12" }, received);
        Assert.Equal(13, serverSynapseConnection.NextExpectedSequence);
        Assert.Empty(serverSynapseConnection.ReorderBuffer);
    }

    [Fact]
    public void Ordered_Fault_Leaves_The_Next_Assembly_Intact()
    {
        int port = TestHarness.GetFreePort();
        using SynapseManager server = new(TestHarness.ServerConfig(port));
        using SynapseManager client = new(TestHarness.ClientConfig());
        server.Start();
        client.Start();
        SynapseConnection clientSynapseConnection = client.Connect(new IPEndPoint(IPAddress.Loopback, port));
        Assert.True(TestHarness.PumpUntil(() => clientSynapseConnection.State == ConnectionState.Connected && server.Connections.Count == 1, 2000, server, client));
        SynapseConnection serverSynapseConnection = server.Connections.Connections[0];
        int faultCount = 0;
        int delivered = 0;
        byte[]? received = null;
        ushort faultSequence = 0;
        server.RemoteSplitFailed += (_, sequence) =>
        {
            faultSequence = sequence;
            faultCount++;
        };
        server.PacketReceived += packet =>
        {
            delivered++;
            received = packet.Payload.ToArray();
        };

        byte[] first = [(byte)PacketType.ReliableSegmented, 2, 0, 0, 2, 42];
        byte[] fault = [(byte)PacketType.ReliableSegmented, 1, 0, byte.MaxValue, 0];
        byte[] last = [(byte)PacketType.ReliableSegmented, 2, 0, 1, 2, 43];
        client.SendRaw(clientSynapseConnection.RemoteEndPoint, first);
        client.SendRaw(clientSynapseConnection.RemoteEndPoint, fault);
        Assert.True(TestHarness.PumpUntil(() => serverSynapseConnection.SplitMessageCount == 1 && serverSynapseConnection.ReorderBuffer.Count == 1, 2000, server, client));
        Assert.Equal(0, faultCount);
        Assert.Equal(0, serverSynapseConnection.NextExpectedSequence);
        client.SendRaw(clientSynapseConnection.RemoteEndPoint, fault);
        client.SendRaw(clientSynapseConnection.RemoteEndPoint, new byte[] { (byte)PacketType.Reliable, 0, 0 });
        Assert.True(TestHarness.PumpUntil(() => faultCount == 1, 2000, server, client));
        Assert.Equal(1, faultSequence);
        Assert.Equal(1, delivered);
        Assert.Empty(received!);
        Assert.Equal(2, serverSynapseConnection.NextExpectedSequence);
        Assert.Equal(1, serverSynapseConnection.SplitMessageCount);
        client.SendRaw(clientSynapseConnection.RemoteEndPoint, fault);
        client.SendRaw(clientSynapseConnection.RemoteEndPoint, last);
        Assert.True(TestHarness.PumpUntil(() => delivered == 2, 2000, server, client));
        Assert.Equal(new byte[] { 42, 43 }, received);
        Assert.Equal(1, faultCount);
        Assert.Equal(3, serverSynapseConnection.NextExpectedSequence);
        Assert.Equal(0, serverSynapseConnection.SplitMessageCount);
    }

    [Fact]
    public void Reliable_Segments_Deliver_Across_Sequence_Wrap()
    {
        int port = TestHarness.GetFreePort();
        using SynapseManager server = new(TestHarness.ServerConfig(port));
        using SynapseManager client = new(TestHarness.ClientConfig());
        server.Start();
        client.Start();
        SynapseConnection clientSynapseConnection = client.Connect(new IPEndPoint(IPAddress.Loopback, port));
        Assert.True(TestHarness.PumpUntil(() => clientSynapseConnection.State == ConnectionState.Connected && server.Connections.Count == 1, 2000, server, client));
        clientSynapseConnection.NextOutgoingSequence = ushort.MaxValue;
        server.Connections.Connections[0].NextExpectedSequence = ushort.MaxValue;
        System.Collections.Generic.List<byte[]> received = [];
        server.PacketReceived += packet => received.Add(packet.Payload.ToArray());
        byte[] first = new byte[2390];
        byte[] second = new byte[2391];
        new Random(42).NextBytes(first);
        new Random(43).NextBytes(second);
        client.Send(clientSynapseConnection, first, isReliable: true);
        client.Send(clientSynapseConnection, second, isReliable: true);
        Assert.True(TestHarness.PumpUntil(() => received.Count == 2 && clientSynapseConnection.PendingReliableQueue.Count == 0, 3000, server, client));
        Assert.Equal(first, received[0]);
        Assert.Equal(second, received[1]);
    }

    [Fact]
    public void Large_Unreliable_Payload_Is_Segmented_And_Reassembled()
    {
        int port = TestHarness.GetFreePort();
        using SynapseManager server = new(TestHarness.ServerConfig(port, c =>
        {
            c.MaximumTransmissionUnit = 200;  // very small MTU to force many segments
            c.MaximumPacketSize = 400;
            c.Segment.MaximumSegments = 128;
        }));
        using SynapseManager client = new(TestHarness.ClientConfig(c =>
        {
            c.MaximumTransmissionUnit = 200;
            c.MaximumPacketSize = 400;
            c.Segment.MaximumSegments = 128;
        }));

        byte[]? receivedPayload = null;
        server.PacketReceived += (packetReceivedEventArgs) => receivedPayload = packetReceivedEventArgs.Payload.ToArray();

        server.Start();
        client.Start();

        SynapseConnection synapseConnection = client.Connect(new IPEndPoint(IPAddress.Loopback, port));
        TestHarness.PumpUntil(() => synapseConnection.State == ConnectionState.Connected, 2000, server, client);

        byte[] payload = new byte[4096];
        new Random(42).NextBytes(payload);

        client.Send(synapseConnection, payload, isReliable: false);
        Assert.True(TestHarness.PumpUntil(() => receivedPayload != null, 5000, server, client),
            "server never reassembled the segmented payload");
        Assert.Equal(payload, receivedPayload);
    }

    [Theory]
    [InlineData(false, UnreliableSegmentMode.Disabled, true, null)]
    [InlineData(false, UnreliableSegmentMode.Disabled, false, null)]
    [InlineData(false, UnreliableSegmentMode.SegmentUnreliable, true, null)]
    [InlineData(false, UnreliableSegmentMode.SegmentUnreliable, false, false)]
    [InlineData(false, UnreliableSegmentMode.SegmentReliable, true, null)]
    [InlineData(false, UnreliableSegmentMode.SegmentReliable, false, null)]
    [InlineData(true, UnreliableSegmentMode.Disabled, true, true)]
    [InlineData(true, UnreliableSegmentMode.Disabled, false, null)]
    [InlineData(true, UnreliableSegmentMode.SegmentUnreliable, true, true)]
    [InlineData(true, UnreliableSegmentMode.SegmentUnreliable, false, false)]
    [InlineData(true, UnreliableSegmentMode.SegmentReliable, true, true)]
    [InlineData(true, UnreliableSegmentMode.SegmentReliable, false, true)]
    public void Oversized_Payload_Requires_Enabled_Segmentation(bool isReliableEnabled, UnreliableSegmentMode unreliableSegmentMode, bool isReliable, bool? isReliableExpected)
    {
        int port = TestHarness.GetFreePort();
        using SynapseManager server = new(TestHarness.ServerConfig(port, Configure));
        using SynapseManager client = new(TestHarness.ClientConfig(Configure));
        byte[]? receivedPayload = null;
        bool isReceivedReliable = false;
        server.PacketReceived += packetReceivedEventArgs =>
        {
            receivedPayload = packetReceivedEventArgs.Payload.ToArray();
            isReceivedReliable = packetReceivedEventArgs.IsReliable;
        };

        server.Start();
        client.Start();
        SynapseConnection synapseConnection = client.Connect(new IPEndPoint(IPAddress.Loopback, port));
        Assert.True(TestHarness.PumpUntil(() => synapseConnection.State == ConnectionState.Connected, 2000, server, client));

        int capacity = client.MaximumPayloadSize - synapseConnection.DataSessionTokenReservedSize;
        byte[] payload = new byte[capacity + 1];
        new Random(42).NextBytes(payload);

        // A rejected send must leave the next ordinary packet deliverable on the same channel.
        if (isReliableExpected is null)
        {
            Assert.Throws<InvalidOperationException>(() => client.Send(synapseConnection, payload, isReliable));
            Assert.Throws<InvalidOperationException>(() => client.SendBatched(synapseConnection, payload, isReliable));
            payload = payload[..capacity];
        }

        client.Send(synapseConnection, payload, isReliable);
        Assert.True(TestHarness.PumpUntil(() => receivedPayload != null, 2000, server, client));
        Assert.Equal(payload, receivedPayload);
        Assert.Equal(isReliableExpected ?? isReliable, isReceivedReliable);

        void Configure(SynapseConfig synapseConfig)
        {
            synapseConfig.Segment.ReliableEnabled = isReliableEnabled;
            synapseConfig.Segment.UnreliableMode = unreliableSegmentMode;
        }
    }

    [Fact]
    public void Declared_Segment_Assembly_Exceeding_MaximumReassembledPacketSize_Is_Rejected()
    {
        int port = TestHarness.GetFreePort();
        using SynapseManager server = new(TestHarness.ServerConfig(port, c =>
        {
            c.MaximumTransmissionUnit = 200;
            c.Segment.MaximumSegments = 64;
            // 5 * 200 = 1000 > 500, so a packet claiming segmentCount=5 is rejected
            c.Security.MaximumReassembledPacketBytes = 500;
        }));

        TestHarness.EventRecorder eventRecorder = new();
        eventRecorder.Attach(server);
        server.Start();

        // Establish a connection first so the server has a known peer.
        using Socket socket = TestHarness.CreateRawSocket();
        IPEndPoint serverEndPoint = new(IPAddress.Loopback, port);
        // PacketType.Handshake followed by the 8-byte nonce the wire format requires.
        socket.SendTo(new byte[] { 0x03, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88 }, serverEndPoint);
        Assert.True(TestHarness.PumpUntil(() => eventRecorder.ConnectionsEstablished >= 1, 2000, server),
            "connection should have been established");

        // Craft a raw segmented packet:
        // PacketType.Segmented = 6 = 0x06
        // Header: [type=0x06, segmentId_lo=0x01, segmentId_hi=0x00, segmentIndex=0x00, segmentCount=0x05]
        // segmentCount=5, MTU=200 => 5*200=1000 > MaximumReassembledPacketBytes=500 => blacklist
        byte[] segmentedPacket = [0x06, 0x01, 0x00, 0x00, 0x05, 0xAA, 0xBB, 0xCC];
        socket.SendTo(segmentedPacket, serverEndPoint);

        Assert.True(TestHarness.PumpUntil(
                () => eventRecorder.ViolationReasons.Contains(ViolationReason.Oversized), 3000, server),
            "expected an Oversized violation for a segment assembly exceeding MaximumReassembledPacketBytes");
    }
}
