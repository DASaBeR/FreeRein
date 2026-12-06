namespace FreeRein.Connectivity.Protocol;

/// <summary>The role of a device in the protocol. It decides which message kinds a device may receive.</summary>
public enum PeerRole
{
    /// <summary>The phone.</summary>
    Mobile = 1,

    /// <summary>The PC Companion.</summary>
    Pc = 2,
}
