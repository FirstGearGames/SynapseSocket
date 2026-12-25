using System;
using System.Net;
using System.Net.Sockets;
using SynapseSocket.Connections;
using SynapseSocket.Core;
using SynapseSocket.Packets;
using Xunit;

namespace SynapseSocket.Tests.Lifecycle;

/// <summary>
/// Checks event order and reliable delivery when the handshake needs another attempt.
/// </summary>
public sealed class HandshakeAckTests
{
    /// <summary>
    /// A lost answer or acknowledgement must leave the responder pending and preserve the first reliable message in each direction.
    /// </summary>
    /// <param name="isHandshakeAckLost">Drops the acknowledgement when true or the server's first answer otherwise.</param>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void LostHandshakePacket_EstablishesOnceAndDeliversBothFirstMessages(bool isHandshakeAckLost)
    {
        HandshakeLossTransform transform = new(isHandshakeAckLost);
        using SynapseManager server = new(TestHarness.ClientConfig(config => config.PacketTransform = transform));
        using SynapseManager client = new(TestHarness.ClientConfig(config => config.PacketTransform = transform));
        TestHarness.EventRecorder serverEvents = new();
        TestHarness.EventRecorder clientEvents = new();
        serverEvents.Attach(server);
        clientEvents.Attach(client);
        server.ConnectionEstablished += args => server.Send(args.Connection, new([1]), isReliable: true);
        client.ConnectionEstablished += args => client.Send(args.Connection, new([2]), isReliable: true);
        server.Start();
        client.Start();
        client.Connect(server.BoundEndPoints[0]);

        Assert.True(TestHarness.PumpUntil(() => transform.HasDroppedPacket, 2000, server, client));
        server.Poll();
        Assert.Equal(ConnectionState.Pending, Assert.Single(server.Connections.Connections).State);
        Assert.Equal(0, serverEvents.ConnectionsEstablished);
        Assert.Equal(isHandshakeAckLost ? 1 : 0, clientEvents.ConnectionsEstablished);
        Assert.Empty(serverEvents.Payloads);
        Assert.Empty(clientEvents.Payloads);

        Assert.True(TestHarness.PumpUntil(() => serverEvents.PacketsReceived > 0 && clientEvents.PacketsReceived > 0, 3000, server, client));
        TestHarness.PumpFor(400, server, client);
        Assert.Equal(1, serverEvents.ConnectionsEstablished);
        Assert.Equal(1, clientEvents.ConnectionsEstablished);
        Assert.Equal(0, serverEvents.ConnectionsClosed);
        Assert.Equal(0, clientEvents.ConnectionsClosed);
        Assert.Equal(new byte[] { 2 }, Assert.Single(serverEvents.Payloads));
        Assert.Equal(new byte[] { 1 }, Assert.Single(clientEvents.Payloads));
    }

    /// <summary>
    /// Acknowledgement must name both peers. A delayed retry of the same session never triggers a reconnect challenge,
    /// even after the legacy answer window has elapsed.
    /// </summary>
    [Fact]
    public void HandshakeAck_RequiresBothTokensAndIgnoresDelayedDuplicates()
    {
        using SynapseManager server = new(TestHarness.ClientConfig());
        using Socket peer = TestHarness.CreateRawSocket();
        TestHarness.EventRecorder serverEvents = new();
        serverEvents.Attach(server);
        server.Start();
        IPEndPoint target = server.BoundEndPoints[0];
        byte[] request = [(byte)PacketType.Handshake, 1, 2, 3, 4, 5, 6, 7, 8, 0x21];
        peer.SendTo(request, target);
        Assert.True(TestHarness.PumpUntil(() => peer.Available > 0, 2000, server));
        byte[] answer = new byte[64];
        int answerLength = peer.Receive(answer);
        Assert.Equal(PacketHeader.TypeSize + PacketHeader.HandshakeNonceSize + PacketHeader.SessionTokenSize + PacketHeader.HandshakeVersionSize, answerLength);
        byte[] handshakeAck = answer[..(answerLength - PacketHeader.HandshakeVersionSize)];
        int tokenOffset = PacketHeader.TypeSize + PacketHeader.HandshakeNonceSize;
        Assert.True(handshakeAck.AsSpan(tokenOffset).SequenceEqual(request.AsSpan(PacketHeader.TypeSize, PacketHeader.SessionTokenSize)));
        handshakeAck[PacketHeader.TypeSize] ^= 1;
        peer.SendTo(handshakeAck, target);
        handshakeAck[PacketHeader.TypeSize] ^= 1;
        handshakeAck[tokenOffset] ^= 1;
        peer.SendTo(handshakeAck, target);
        handshakeAck[tokenOffset] ^= 1;
        TestHarness.PumpFor(50, server);
        Assert.Equal(0, serverEvents.ConnectionsEstablished);

        peer.SendTo(handshakeAck, target);
        Assert.True(TestHarness.PumpUntil(() => serverEvents.ConnectionsEstablished == 1, 2000, server));
        TestHarness.PumpFor(1100, server);
        request[PacketHeader.TypeSize + PacketHeader.SessionTokenSize]++;
        peer.SendTo(request, target);
        peer.SendTo(handshakeAck, target);
        TestHarness.PumpFor(100, server);
        Assert.Equal(0, peer.Available);
        Assert.Equal(1, serverEvents.ConnectionsEstablished);
        Assert.Equal(0, serverEvents.ConnectionsClosed);
    }

    /// <summary>
    /// A fresh connect from the same socket can replace a lost attempt without waiting for its timeout.
    /// The first answer already in flight must not establish the second attempt.
    /// </summary>
    [Fact]
    public void ReconnectBeforeHandshakeAck_OnlyEstablishesTheNewAttempt()
    {
        using SynapseManager server = new(TestHarness.ClientConfig());
        using SynapseManager client = new(TestHarness.ClientConfig());
        TestHarness.EventRecorder serverEvents = new();
        TestHarness.EventRecorder clientEvents = new();
        serverEvents.Attach(server);
        clientEvents.Attach(client);
        server.Start();
        client.Start();
        client.Connect(server.BoundEndPoints[0]);
        Assert.True(TestHarness.PumpUntil(() => server.Connections.Count == 1, 2000, server));
        Assert.Equal(0, serverEvents.ConnectionsEstablished);

        SynapseConnection newSynapseConnection = client.Connect(server.BoundEndPoints[0]);
        client.Poll();
        Assert.Equal(ConnectionState.Pending, newSynapseConnection.State);
        Assert.True(TestHarness.PumpUntil(() => serverEvents.ConnectionsEstablished > 0 && clientEvents.ConnectionsEstablished > 0, 2000, server, client));
        Assert.Equal(1, serverEvents.ConnectionsEstablished);
        Assert.Equal(1, clientEvents.ConnectionsEstablished);
        Assert.Equal(ConnectionState.Connected, newSynapseConnection.State);
    }

    /// <summary>
    /// When both endpoints initiate, their requests cross and each must still complete the handshake once.
    /// </summary>
    [Fact]
    public void SimultaneousConnect_EstablishesBothPeersOnce()
    {
        using SynapseManager first = new(TestHarness.ClientConfig());
        using SynapseManager second = new(TestHarness.ClientConfig());
        TestHarness.EventRecorder firstEvents = new();
        TestHarness.EventRecorder secondEvents = new();
        firstEvents.Attach(first);
        secondEvents.Attach(second);
        first.Start();
        second.Start();
        first.Connect(second.BoundEndPoints[0]);
        second.Connect(first.BoundEndPoints[0]);

        Assert.True(TestHarness.PumpUntil(() => firstEvents.ConnectionsEstablished > 0 && secondEvents.ConnectionsEstablished > 0, 2000, first, second));
        TestHarness.PumpFor(100, first, second);
        Assert.Equal(1, firstEvents.ConnectionsEstablished);
        Assert.Equal(1, secondEvents.ConnectionsEstablished);
    }

    /// <summary>
    /// Drops exactly one outbound handshake of the selected length and passes all other traffic unchanged.
    /// </summary>
    private sealed class HandshakeLossTransform : IPacketTransform
    {
        /// <summary>
        /// Payload length of the handshake to drop.
        /// </summary>
        private readonly int _payloadLength;
        /// <summary>
        /// Whether the selected packet has been dropped.
        /// </summary>
        public bool HasDroppedPacket { get; private set; }
        /// <inheritdoc/>
        public uint ReservedBytes => 0;

        /// <summary>
        /// Selects the acknowledgement or the answer, which also carries the version.
        /// </summary>
        /// <param name="isHandshakeAckLost">Whether to drop the acknowledgement.</param>
        public HandshakeLossTransform(bool isHandshakeAckLost)
        {
            _payloadLength = PacketHeader.HandshakeNonceSize + PacketHeader.SessionTokenSize + (isHandshakeAckLost ? 0 : PacketHeader.HandshakeVersionSize);
        }

        /// <inheritdoc/>
        public bool TryTransform(PacketTransformDirection packetTransformDirection, PacketType packetType, IPEndPoint endPoint, ReadOnlySpan<byte> source, Span<byte> destination, out int writtenLength)
        {
            writtenLength = source.Length;

            if (!HasDroppedPacket && packetTransformDirection == PacketTransformDirection.Outbound && packetType == PacketType.Handshake && source.Length == _payloadLength)
            {
                HasDroppedPacket = true;

                return false;
            }

            source.CopyTo(destination);

            return true;
        }
    }
}
