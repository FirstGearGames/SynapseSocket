using System;
using System.Diagnostics;
using System.IO;

/// <summary>
/// Compares immediate and batched sends. Counter runs are separate from timing runs.
/// </summary>
internal sealed partial class Compare
{
    /// <summary>
    /// Number of messages per client per measured case.
    /// </summary>
    private const int MessageCount = 1600;
    /// <summary>
    /// Number of messages per client used to warm each case.
    /// </summary>
    private const int WarmupCount = 128;

    /// <summary>
    /// Counts server traffic in both directions, including acknowledgements.
    /// </summary>
    private (long Received, long Sent, long BytesIn, long BytesOut) GetCounts() => _isSynapse
        ? (_managers[0].Telemetry.PacketsIn, _managers[0].Telemetry.PacketsOut, _managers[0].Telemetry.BytesIn, _managers[0].Telemetry.BytesOut)
        : (_hosts[0].Statistics.PacketsReceived, _hosts[0].Statistics.PacketsSent, _hosts[0].Statistics.BytesReceived, _hosts[0].Statistics.BytesSent);

    /// <summary>
    /// Measures through verified delivery of the final message. The connection setup and warmup are excluded.
    /// </summary>
    private void Measure(TextWriter output, int repeat, int size, int batch, bool isReliable, bool isCountingEnabled)
    {
        Send(size, batch, isReliable, rounds: WarmupCount / batch);
        int before = _received;
        (long received, long sent, long bytesIn, long bytesOut) = GetCounts();
#if !UNITY_5_3_OR_NEWER
        long allocation = GC.GetAllocatedBytesForCurrentThread();
#else
        long allocation = -1;
#endif
        long start = Stopwatch.GetTimestamp();
        Send(size, batch, isReliable, rounds: MessageCount / batch);
        long elapsedTicks = Stopwatch.GetTimestamp() - start;
#if !UNITY_5_3_OR_NEWER
        allocation = GC.GetAllocatedBytesForCurrentThread() - allocation;
#endif
        (long totalReceived, long totalSent, long totalBytesIn, long totalBytesOut) = GetCounts();
        int count = _received - before;

        if (count != MessageCount * ClientCount)
            throw new InvalidDataException($"Only [{count}] messages arrived.");

        double cost = elapsedTicks * 1e9 / Stopwatch.Frequency / count;
        string row = FormattableString.Invariant($"{repeat},{_mode},{(isReliable ? "reliable" : "unreliable")},{size},{batch},{count}");

        if (isCountingEnabled)
            output.WriteLine(FormattableString.Invariant($"{row},{totalReceived - received},{totalSent - sent},{totalBytesIn - bytesIn},{totalBytesOut - bytesOut}"));
        else
            output.WriteLine(FormattableString.Invariant($"{row},{cost:F3},{allocation}"));
    }

    /// <summary>
    /// Rotates the four send modes, keeping the original single-send, burst and fragmentation workloads.
    /// </summary>
    private static void Run(string path, int repeats, bool isCountingEnabled)
    {
        using StreamWriter output = new(path);
        output.AutoFlush = true;
        output.Write("repeat,mode,delivery,size,batch,delivered,");
        output.WriteLine(isCountingEnabled ? "packetsIn,packetsOut,bytesIn,bytesOut" : "nsPerMessage,allocatedBytes");
        Mode[] modes = { Mode.SynapseSend, Mode.LiteNetLibSingle, Mode.SynapseBatched, Mode.LiteNetLibBatched };
        int[] sizes = { 16, 200, 1000, 3000 };
        int[] batches = { 1, 8 };
        bool[] deliveries = { false, true };

        for (int repeat = 0; repeat < repeats; repeat++)
        {
            for (int i = 0; i < modes.Length; i++)
            {
                Mode mode = modes[(i + repeat) % modes.Length];
                using Compare test = new(mode, isCountingEnabled);

                for (int length = 10; length <= 500; length += 10)
                    test.Send(length, batch: 1, isReliable: true, rounds: 2);

                foreach (bool isReliable in deliveries)
                {
                    foreach (int size in sizes)
                    {
                        foreach (int batch in batches)
                        {
                            if (size > 1000 && (!isReliable || batch > 1))
                                continue;

                            test.Measure(output, repeat, size, batch, isReliable, isCountingEnabled);
                        }
                    }
                }
            }
        }
    }

#if UNITY_5_3_OR_NEWER
    /// <summary>
    /// Runs only in a dedicated release player and saves results beside the executable.
    /// </summary>
    [UnityEngine.RuntimeInitializeOnLoadMethod(UnityEngine.RuntimeInitializeLoadType.AfterSceneLoad)]
    private static void RunPlayer()
    {
        string folder = Path.GetDirectoryName(UnityEngine.Application.dataPath);

        try
        {
#if !ENABLE_IL2CPP || DEVELOPMENT_BUILD
            throw new InvalidOperationException("The benchmark requires a release IL2CPP player.");
#endif
            int frame = UnityEngine.Time.frameCount;
            Run(Path.Combine(folder, "unity-timing.csv"), 8, false);
            Run(Path.Combine(folder, "unity-counts.csv"), 1, true);

            if (frame != UnityEngine.Time.frameCount)
                throw new InvalidOperationException("The frame advanced during the benchmark.");

            File.WriteAllText(Path.Combine(folder, "passed.txt"), $"IL2CPP {UnityEngine.Application.unityVersion} frame {frame}");
            UnityEngine.Application.Quit();
        }
        catch (Exception error)
        {
            File.WriteAllText(Path.Combine(folder, "failed.txt"), error.ToString());
            UnityEngine.Application.Quit(1);
        }
    }
#else
    /// <summary>
    /// Takes an output directory and an optional repeat count.
    /// </summary>
    public static void Main(string[] args)
    {
        string directory = args.Length > 0 ? args[0] : ".";
        Directory.CreateDirectory(directory);
        Run(Path.Combine(directory, "timing.csv"), args.Length > 1 ? int.Parse(args[1]) : 8, false);
        Run(Path.Combine(directory, "counts.csv"), 1, true);
    }
#endif

    /// <summary>
    /// The four public send paths under test.
    /// </summary>
    private enum Mode : byte
    {
        /// <summary>
        /// Send each application payload immediately.
        /// </summary>
        SynapseSend,
        /// <summary>
        /// Hold each payload until Poll or a batch overflow.
        /// </summary>
        SynapseBatched,
        /// <summary>
        /// Update the sending client after each message.
        /// </summary>
        LiteNetLibSingle,
        /// <summary>
        /// Update each client once per round.
        /// </summary>
        LiteNetLibBatched
    }
}
