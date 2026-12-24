using System;
using System.Diagnostics;
using System.IO;
using System.Net;
using System.Threading;
using LiteNetLib;
using SynapseSocket.Connections;
using SynapseSocket.Core;
using SynapseSocket.Core.Configuration;

/// <summary>
/// Measures an in-process loopback client group and one server on the same thread.
/// </summary>
internal sealed partial class Compare : IDisposable
{
    /// <summary>
    /// The SynapseSocket managers include the server in slot zero.
    /// </summary>
    private readonly SynapseManager[] _managers = new SynapseManager[ClientCount + 1];
    /// <summary>
    /// The client connections target the same server.
    /// </summary>
    private readonly SynapseConnection[] _connections = new SynapseConnection[ClientCount];
    /// <summary>
    /// The LiteNetLib managers include the server in slot zero.
    /// </summary>
    private readonly NetManager[] _hosts = new NetManager[ClientCount + 1];
    /// <summary>
    /// The client peers target the same server.
    /// </summary>
    private readonly NetPeer[] _peers = new NetPeer[ClientCount];
    /// <summary>
    /// Each send reuses the same payload.
    /// </summary>
    private readonly byte[] _payload = new byte[3000];
    /// <summary>
    /// The next expected sequence is tracked for each client.
    /// </summary>
    private readonly int[] _sequences = new int[ClientCount];
    /// <summary>
    /// The test uses SynapseSocket when this value is true.
    /// </summary>
    private readonly bool _isSynapse;
    /// <summary>
    /// Selects the send path without changing the number of messages in each round.
    /// </summary>
    private readonly Mode _mode;
    /// <summary>
    /// Persists callback failures even when a transport catches a subscriber exception.
    /// </summary>
    private Exception _failure;
    /// <summary>
    /// The number of connected endpoints includes both roles.
    /// </summary>
    private int _connected;
    /// <summary>
    /// The number of verified messages advances in the receive callback.
    /// </summary>
    private int _received;
    /// <summary>
    /// The number of sent messages includes every client.
    /// </summary>
    private int _sent;
    /// <summary>
    /// The current payload size excludes the test framing.
    /// </summary>
    private int _size;
    /// <summary>
    /// The previous manual update provides the elapsed time.
    /// </summary>
    private long _lastUpdateTicks;

    /// <summary>
    /// Ten clients send in each round.
    /// </summary>
    private const int ClientCount = 10;

    /// <summary>
    /// Builds independent IPv4 loopback peers and waits for both sides of each connection.
    /// </summary>
    private Compare(Mode mode, bool isCountingEnabled)
    {
        _mode = mode;
        _isSynapse = mode is Mode.SynapseSend or Mode.SynapseBatched;

        for (int i = 5; i < _payload.Length; i++)
            _payload[i] = (byte)(i * 41 + 17);

        for (int i = 0; i <= ClientCount; i++)
        {
            if (_isSynapse)
            {
                SynapseConfig synapseConfig = new() { BindEndPoints = { new IPEndPoint(IPAddress.Loopback, 0) } };
                synapseConfig.TelemetryEnabled = isCountingEnabled;
                synapseConfig.Reliable.AckBatchingEnabled = true;
                synapseConfig.Security.MaximumBytesPerSecond = 0;
                synapseConfig.Security.MaximumPacketsPerSecond = 0;
                synapseConfig.Security.MaximumOutOfOrderReliablePackets = 0;
                SynapseManager synapseManager = new(synapseConfig);
                _managers[i] = synapseManager;
                synapseManager.ConnectionEstablished += _ => _connected++;
                synapseManager.UnhandledException += error => _failure = error;

                if (i == 0)
                    synapseManager.PacketReceived += packet => Receive(packet.Payload);

                synapseManager.Start();

                if (i > 0)
                    _connections[i - 1] = synapseManager.Connect(_managers[0].BoundEndPoints[0]);
            }
            else
            {
                EventBasedNetListener listener = new();
                listener.ConnectionRequestEvent += request => request.Accept();
                listener.PeerConnectedEvent += _ => _connected++;

                if (i == 0)
                    listener.NetworkReceiveEvent += (peer, reader, channel, method) => Receive(new ArraySegment<byte>(reader.RawData, reader.Position, reader.AvailableBytes));

                NetManager host = new(listener) { AutoRecycle = true, MtuOverride = NetConstants.InitialMtu, EnableStatistics = isCountingEnabled, IPv6Enabled = false };
                _hosts[i] = host;

                if (!host.StartInManualMode(IPAddress.Loopback, IPAddress.IPv6Loopback, 0))
                    throw new InvalidOperationException("LiteNetLib failed to start.");

                if (i > 0)
                    _peers[i - 1] = host.Connect(new IPEndPoint(IPAddress.Loopback, _hosts[0].LocalPort), "benchmark");
            }
        }

        _lastUpdateTicks = Stopwatch.GetTimestamp();
        long limit = _lastUpdateTicks + 10 * Stopwatch.Frequency;

        while (_connected < ClientCount * 2)
        {
            Poll();
            Thread.Sleep(1);

            if (Stopwatch.GetTimestamp() > limit)
                throw new TimeoutException($"Connection timed out with [{_connected}] endpoints connected.");
        }
    }

    /// <inheritdoc/>
    public void Dispose()
    {
        for (int i = ClientCount; i >= 0; i--)
        {
            _managers[i]?.Dispose();
            _hosts[i]?.Stop();
        }
    }

    /// <summary>
    /// Checks the source, sequence, payload length and contents of each delivered message.
    /// </summary>
    private void Receive(ArraySegment<byte> segment)
    {
        ReadOnlySpan<byte> data = segment.AsSpan();
        int client = data[0];
        int sequence = data[1] | data[2] << 8 | data[3] << 16 | data[4] << 24;

        if (data.Length != _size || client >= ClientCount || sequence != _sequences[client]++ || !data.Slice(5).SequenceEqual(_payload.AsSpan(5, _size - 5)))
            throw new InvalidDataException($"Message [{_received}] did not match for client [{client}], sequence [{sequence}], size [{data.Length}] bytes.");

        _received++;
    }

    /// <summary>
    /// Pumps clients first, then the server, using the actual elapsed time.
    /// </summary>
    private void Poll()
    {
        if (_isSynapse)
        {
            for (int i = ClientCount; i >= 0; i--)
                _managers[i].Poll();

            return;
        }

        long now = Stopwatch.GetTimestamp();
        float elapsedMilliseconds = (float)((now - _lastUpdateTicks) * 1000d / Stopwatch.Frequency);
        _lastUpdateTicks = now;

        for (int i = ClientCount; i >= 0; i--)
        {
            _hosts[i].PollEvents();
            _hosts[i].ManualUpdate(elapsedMilliseconds);
        }
    }

    /// <summary>
    /// Times complete batches through verified delivery.
    /// </summary>
    private void Send(int size, int batch, bool isReliable, int rounds)
    {
        _size = size;
        DeliveryMethod method = isReliable ? DeliveryMethod.ReliableOrdered : DeliveryMethod.Unreliable;
        long limit = Stopwatch.GetTimestamp() + 10 * Stopwatch.Frequency;

        for (int round = 0; round < rounds; round++)
        {
            for (int entry = 0; entry < batch; entry++)
            {
                int sequence = _sent / ClientCount;

                for (int i = 0; i < ClientCount; i++)
                {
                    _payload[0] = (byte)i;
                    _payload[1] = (byte)sequence;
                    _payload[2] = (byte)(sequence >> 8);
                    _payload[3] = (byte)(sequence >> 16);
                    _payload[4] = (byte)(sequence >> 24);

                    if (_isSynapse)
                    {
                        SendResult sendResult = _mode is Mode.SynapseBatched
                            ? _managers[i + 1].SendBatched(_connections[i], new(_payload, 0, size), isReliable)
                            : _managers[i + 1].Send(_connections[i], new(_payload, 0, size), isReliable);

                        if (sendResult is SendResult.Dropped)
                            throw new InvalidOperationException("SynapseSocket refused the send.");
                    }
                    else
                    {
                        _peers[i].Send(_payload, 0, size, method);

                        // An ordinary end-of-round update sends the last message. Earlier updates must not advance time twice.
                        if (_mode is Mode.LiteNetLibSingle && entry + 1 < batch)
                            _hosts[i + 1].ManualUpdate(0);
                    }

                    _sent++;
                }
            }

            do
            {
                Poll();

                if (_failure != null)
                    throw new InvalidDataException("The transport callback failed.", _failure);

                if (Stopwatch.GetTimestamp() > limit)
                    throw new TimeoutException($"Received [{_received}] of [{_sent}] messages.");
            } while (_received != _sent);
        }
    }
}
