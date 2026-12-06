using System.Net;

namespace FreeRein.Connectivity;

/// <summary>Non-VPN physical network transport kind observed by the OS (ADR-013).</summary>
public enum NetworkTransportKind
{
    /// <summary>No usable non-VPN network is up.</summary>
    None = 0,

    /// <summary>Wi-Fi or wired Ethernet (direct LAN endpoints may be reachable).</summary>
    WifiOrEthernet,

    /// <summary>Cellular data (LAN endpoints are not reachable).</summary>
    Cellular,

    /// <summary>A non-VPN network is available, transport kind unknown.</summary>
    Unknown,
}

/// <summary>Snapshot of non-VPN network availability.</summary>
/// <param name="IsAvailable">Whether at least one usable non-VPN network is up.</param>
/// <param name="Transport">The active non-VPN transport kind.</param>
public readonly record struct NetworkAvailability(bool IsAvailable, NetworkTransportKind Transport);

/// <summary>
/// Tracks underlying non-VPN OS networks (ADR-013). On Android, <c>registerDefaultNetworkCallback</c> follows the VPN and
/// misses Wi-Fi/cellular switches underneath it, so platform implementations must observe non-VPN networks.
/// </summary>
public interface INonVpnNetworkMonitor : IAsyncDisposable
{
    /// <summary>Current non-VPN network availability.</summary>
    NetworkAvailability Current { get; }

    /// <summary>Raised when a non-VPN network becomes available, switches transport, or is lost.</summary>
    event EventHandler<NetworkAvailability>? AvailabilityChanged;
}

/// <summary>
/// Public, non-secret metadata advertised over mDNS for service type <c>_freerein._tcp</c> (ADR-006).
/// Contains no secrets, private keys, or user content (device ID and short public fingerprint prefix at most).
/// </summary>
public sealed record MdnsServiceRecord
{
    /// <summary>Service type advertised on the LAN.</summary>
    public const string ServiceType = "_freerein._tcp";

    /// <summary>DNS-SD instance name (for example <c>FreeRein-&lt;shortId&gt;</c>).</summary>
    public required string InstanceName { get; init; }

    /// <summary>PC device ID (or opaque random instance ID, 1..63 ASCII identifier characters).</summary>
    public required string DeviceId { get; init; }

    /// <summary>Protocol major version advertised in TXT <c>v</c>.</summary>
    public int ProtocolVersion { get; init; } = 1;

    /// <summary>Optional first 8 uppercase hex characters of the static key fingerprint (TXT <c>fp</c>).</summary>
    public string? FingerprintPrefix { get; init; }

    /// <summary>TCP listener port.</summary>
    public required int Port { get; init; }

    /// <summary>Resolved IP addresses (populated by browsing/resolution, or explicit IP for advertising).</summary>
    public IReadOnlyList<IPAddress> Addresses { get; init; } = [];
}

/// <summary>Advertises a <c>_freerein._tcp</c> mDNS service on the local network.</summary>
public interface IMdnsAdvertiser : IAsyncDisposable
{
    /// <summary>Starts advertising <paramref name="record"/> until disposed or stopped.</summary>
    ValueTask StartAsync(MdnsServiceRecord record, CancellationToken cancellationToken);

    /// <summary>Stops advertising.</summary>
    ValueTask StopAsync(CancellationToken cancellationToken);
}

/// <summary>Discovers <c>_freerein._tcp</c> services on the local network.</summary>
public interface IMdnsBrowser : IAsyncDisposable
{
    /// <summary>Raised when a service is discovered and resolved.</summary>
    event EventHandler<MdnsServiceRecord>? ServiceDiscovered;

    /// <summary>Raised when a previously discovered instance is removed.</summary>
    event EventHandler<string>? ServiceRemoved;

    /// <summary>Starts browsing until <see cref="StopAsync"/> or cancellation.</summary>
    ValueTask StartAsync(CancellationToken cancellationToken);

    /// <summary>Stops browsing.</summary>
    ValueTask StopAsync(CancellationToken cancellationToken);
}
