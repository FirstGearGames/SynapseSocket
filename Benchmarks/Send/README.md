# Send benchmark

Run a Release build from this directory with the .NET 9 SDK. The default build uses LiteNetLib 2.1.6. To use the source revision from the reported measurements, point `LiteNetLibProject` at its project file from commit `9a9308eb9c5ad7bbc23bb4f7d55948236b0393e6`.

```powershell
dotnet build Send.csproj -c Release -p:LiteNetLibProject="D:/path/to/LiteNetLib/LiteNetLib/LiteNetLib.csproj"
dotnet bin/Release/net9.0/Send.dll results 8
```

The first argument selects the results directory. The second selects the number of timing repeats. Use a multiple of four for a balanced rotation. The runner writes `timing.csv` and `counts.csv` separately. Each timed row covers 16,000 verified messages after a 1,280-message warmup.

Ten clients and one server share one thread on IPv4 loopback. Each client sends one or eight messages per round. Every mode polls all clients, then the server. Each receiver checks the embedded client number, per-client sequence, length and remaining bytes. SynapseSocket uses its default MTU and ACK batching with rate limits relaxed for local throughput. LiteNetLib uses its initial MTU and manual mode.

| Mode | How outgoing messages leave each client |
| --- | --- |
| SynapseSend | Call `Send` per message. |
| LiteNetLibSingle | Call `Send` per message and `ManualUpdate(0)` after each except the last. The normal end-of-round update sends the last. |
| SynapseBatched | Call `SendBatched` per message. The normal `Poll` sends the remainder after any capacity flushes. |
| LiteNetLibBatched | Call `Send` per message. The normal `ManualUpdate(elapsed)` sends the group. |

LiteNetLib has no separate immediate send in this test. Its single-message burst includes the seven additional sender updates. The two LiteNetLib modes take the same path with one message per round. Elapsed time advances once per round for both modes. Server counters include control traffic and exclude IP and UDP headers.

For a separate .NET Standard 2.1 run, copy the Release runner to a new directory and replace the transport DLLs there with both libraries' netstandard2.1 Release builds. Use the same CodeBoost dependency and invoke the copied runner with a new output directory. Both runs use .NET 9.

For a dedicated Unity release player, use only the two Compare files with the netstandard2.1 assemblies. The Unity entry point runs automatically and quits the player, so keep it out of application projects.
