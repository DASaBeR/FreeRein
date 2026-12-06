namespace FreeRein.Connectivity.Protocol;

/// <summary>Version rules of protocol doc section 8. Pure functions, no I/O.</summary>
public static class VersionNegotiator
{
    /// <summary>True when <paramref name="major"/> is the major version this implementation speaks.</summary>
    public static bool IsSupportedMajor(int major) => major == ProtocolConstants.MajorVersion;

    /// <summary>
    /// Negotiates the minor version: both sides use <c>min(local, remote)</c>, and a peer whose minor version is below the local
    /// configured minimum is refused (no silent downgrade). Each side applies its own minimum to the other's announced minor.
    /// </summary>
    /// <param name="localMinor">Highest minor version the local side speaks.</param>
    /// <param name="localMinimumMinor">Lowest peer minor version the local side accepts. Must not exceed <paramref name="localMinor"/>.</param>
    /// <param name="remoteMinor">Minor version announced by the peer in <c>hello</c> or the handshake payload.</param>
    /// <param name="agreedMinor">The version both sides will use when negotiation succeeds.</param>
    /// <param name="error">The failure when negotiation is refused.</param>
    public static bool TryNegotiate(int localMinor, int localMinimumMinor, int remoteMinor, out int agreedMinor, out ProtocolError error)
    {
        agreedMinor = 0;

        if (localMinor < 0 || localMinimumMinor < 0 || localMinimumMinor > localMinor)
        {
            throw new ArgumentOutOfRangeException(nameof(localMinimumMinor), "minimum minor must be between 0 and the local minor version");
        }

        if (remoteMinor < 0)
        {
            error = new ProtocolError(ProtocolErrorCode.InvalidMessage, "negative minor version");
            return false;
        }

        if (remoteMinor < localMinimumMinor)
        {
            error = new ProtocolError(ProtocolErrorCode.ProtocolVersion, "peer minor version is below the configured minimum");
            return false;
        }

        agreedMinor = Math.Min(localMinor, remoteMinor);
        error = default;
        return true;
    }
}
