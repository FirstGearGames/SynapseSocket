using System.Collections.Generic;
using System.Net;
using System.Diagnostics.CodeAnalysis;

namespace SynapseSocket.Core;

/// <summary>
/// Compares IP endpoints by address and port.
/// </summary>
public class IPEndPointComparer : IEqualityComparer<IPEndPoint>
{
    /// <summary>
    /// The shared comparer for IP endpoints.
    /// </summary>
    public static readonly IPEndPointComparer Default = new();
    
    /// <inheritdoc/>
    public bool Equals(IPEndPoint? x, IPEndPoint? y)
    {
        if (x is null || y is null)
            return ReferenceEquals(x, y);

        return x.Port == y.Port && x.Address.Equals(y.Address);
    }

    /// <inheritdoc/>
    public int GetHashCode([DisallowNull] IPEndPoint obj)
    {
        return unchecked(obj.Address.GetHashCode() * 397) ^ obj.Port;
    }
}