using System;
using System.Reflection;
using System.Threading;
using Xunit.Sdk;

namespace SynapseSocket.Tests;

/// <summary>
/// Opts a stress fixture or individual test into a cooldown between socket workloads.
/// </summary>
[AttributeUsage(AttributeTargets.Class | AttributeTargets.Method)]
public sealed class SettleAfterTestAttribute : BeforeAfterTestAttribute
{
    /// <summary>
    /// Delay before the workload starts, in milliseconds.
    /// </summary>
    private readonly int _beforeMs;

    /// <summary>
    /// Delay after the workload finishes, in milliseconds.
    /// </summary>
    private readonly int _afterMs;

    /// <summary>
    /// Configures the delays for each selected test case.
    /// </summary>
    /// <param name="afterMs">Milliseconds to wait after each case.</param>
    /// <param name="beforeMs">Milliseconds to wait before each case.</param>
    public SettleAfterTestAttribute(int afterMs = 300, int beforeMs = 0)
    {
        _afterMs = afterMs;
        _beforeMs = beforeMs;
    }

    /// <inheritdoc/>
    public override void Before(MethodInfo methodUnderTest)
    {
        if (_beforeMs > 0)
            Thread.Sleep(_beforeMs);
    }

    /// <inheritdoc/>
    public override void After(MethodInfo methodUnderTest)
    {
        if (_afterMs > 0)
            Thread.Sleep(_afterMs);
    }
}
