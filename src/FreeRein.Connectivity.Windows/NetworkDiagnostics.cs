using System.Diagnostics;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Runtime.Versioning;

namespace FreeRein.Connectivity.Windows;

/// <summary>Heuristic classification of a local OS network adapter/address (ADR-011: hint only, never authorization).</summary>
public enum NetworkAdapterKind
{
    /// <summary>Loopback interface (<c>127.0.0.1</c> or <c>::1</c>).</summary>
    Loopback = 0,

    /// <summary>Physical LAN interface (Ethernet or Wi-Fi).</summary>
    Lan,

    /// <summary>Tailscale interface (<c>100.64.0.0/10</c> or <c>fd7a:115c:a1e0::/48</c>).</summary>
    Tailscale,

    /// <summary>WireGuard or WireSock tunnel interface.</summary>
    WireGuard,

    /// <summary>ZeroTier virtual Ethernet interface.</summary>
    ZeroTier,

    /// <summary>Other VPN / tunnel interface.</summary>
    OtherVpn,

    /// <summary>Local virtualization adapter (Hyper-V, vEthernet, VirtualBox, VMware, Docker).</summary>
    Virtual,

    /// <summary>Unclassified interface.</summary>
    Unknown,
}

/// <summary>Usability state of a detected adapter address.</summary>
public enum AdapterOperationalState
{
    /// <summary>Usable as a candidate bind/endpoint address.</summary>
    Usable = 0,

    /// <summary>Adapter is installed but not connected (for example Tailscale with only <c>169.254.x.x</c>).</summary>
    InstalledNotConnected,

    /// <summary>Excluded local virtual/hypervisor adapter.</summary>
    ExcludedVirtual,

    /// <summary>Excluded loopback address.</summary>
    ExcludedLoopback,
}

/// <summary>Read-only snapshot of one OS network interface returned by <see cref="INetworkInterfaceProbe"/>.</summary>
public sealed record NetworkInterfaceSnapshot(
    string Name,
    string Description,
    NetworkInterfaceType InterfaceType,
    bool IsUp,
    IReadOnlyList<(IPAddress Address, IPAddress? IPv4Mask)> UnicastAddresses);

/// <summary>Read-only probe of OS network interfaces (ADR-011).</summary>
public interface INetworkInterfaceProbe
{
    /// <summary>Reads current OS interfaces without modifying any network, route, VPN, or firewall state.</summary>
    IReadOnlyList<NetworkInterfaceSnapshot> InspectInterfaces();
}

/// <summary>Live <see cref="INetworkInterfaceProbe"/> using <see cref="NetworkInterface.GetAllNetworkInterfaces"/>.</summary>
public sealed class SystemNetworkInterfaceProbe : INetworkInterfaceProbe
{
    /// <inheritdoc />
    public IReadOnlyList<NetworkInterfaceSnapshot> InspectInterfaces()
    {
        var list = new List<NetworkInterfaceSnapshot>();
        foreach (NetworkInterface ni in NetworkInterface.GetAllNetworkInterfaces())
        {
            var addresses = new List<(IPAddress Address, IPAddress? IPv4Mask)>();
            if (ni.OperationalStatus == OperationalStatus.Up)
            {
                foreach (UnicastIPAddressInformation ua in ni.GetIPProperties().UnicastAddresses)
                {
                    if (ua.Address.AddressFamily is AddressFamily.InterNetwork or AddressFamily.InterNetworkV6)
                    {
                        addresses.Add((ua.Address, ua.IPv4Mask));
                    }
                }
            }

            list.Add(new NetworkInterfaceSnapshot(
                ni.Name,
                ni.Description,
                ni.NetworkInterfaceType,
                ni.OperationalStatus == OperationalStatus.Up,
                addresses));
        }

        return list;
    }
}

/// <summary>Classified interface address shown in the PC "Network environment" diagnostics panel.</summary>
public sealed record NetworkInterfaceAddressInfo(
    string InterfaceName,
    string Description,
    NetworkInterfaceType InterfaceType,
    IPAddress Address,
    IPAddress? IPv4Mask,
    NetworkAdapterKind Kind,
    AdapterOperationalState State,
    EndpointKind? EndpointKind,
    string? StatusNote);

/// <summary>Diagnostic hint surfaced to the user without modifying any system configuration.</summary>
public sealed record NetworkDiagnosticHint(
    string Code,
    string Title,
    string Message,
    string SuggestedAction);

/// <summary>Firewall correlation for one currently bound listener endpoint.</summary>
public sealed record BoundEndpointDiagnostic(
    IPEndPoint Endpoint,
    NetworkAdapterKind? AdapterKind,
    string? InterfaceName,
    FirewallDiagnosticReport? Firewall);

/// <summary>Result of probing one bound listener endpoint locally.</summary>
public sealed record ReachabilitySelfTestResult(
    IPEndPoint Endpoint,
    bool Reachable,
    TimeSpan Elapsed,
    string? Error,
    FirewallDiagnosticReport? Firewall);

/// <summary>Full read-only network environment diagnostic report for the PC Companion.</summary>
public sealed record NetworkDiagnosticsReport(
    IReadOnlyList<NetworkInterfaceAddressInfo> Interfaces,
    IReadOnlyList<BoundEndpointDiagnostic> BoundEndpoints,
    IReadOnlyList<IPAddress> RecommendedBindAddresses,
    bool HasUsableLan,
    bool HasUsablePrivateNetwork,
    IReadOnlyList<NetworkDiagnosticHint> Hints);

/// <summary>
/// Read-only PC network diagnostics (ADR-011, roadmap section 3A):
/// interface list, bound addresses, Tailscale/WireGuard adapter state hints, mesh-VPN unavailability hint,
/// firewall heuristics (including tunnel adapters on Public profiles), and a local reachability self-test.
/// </summary>
public sealed class NetworkDiagnostics
{
    private static readonly (IPAddress Net, int Prefix) TailscaleV4 = (IPAddress.Parse("100.64.0.0"), 10);
    private static readonly (IPAddress Net, int Prefix) TailscaleV6 = (IPAddress.Parse("fd7a:115c:a1e0::"), 48);

    private readonly INetworkInterfaceProbe interfaceProbe;
    private readonly WindowsFirewallDiagnostic? firewallDiagnostic;

    /// <summary>Creates a diagnostics service with explicit probes.</summary>
    public NetworkDiagnostics(
        INetworkInterfaceProbe interfaceProbe,
        WindowsFirewallDiagnostic? firewallDiagnostic = null)
    {
        ArgumentNullException.ThrowIfNull(interfaceProbe);
        this.interfaceProbe = interfaceProbe;
        this.firewallDiagnostic = firewallDiagnostic;
    }

    /// <summary>Creates a Windows diagnostics service using live OS probes.</summary>
    [SupportedOSPlatform("windows")]
    public static NetworkDiagnostics CreateDefault() =>
        new(new SystemNetworkInterfaceProbe(), new WindowsFirewallDiagnostic(new WindowsFirewallComProbe()));

    /// <summary>Classifies one address on an adapter (ADR-011: heuristic hint only).</summary>
    public static NetworkAdapterKind ClassifyAdapter(string name, string description, NetworkInterfaceType interfaceType, IPAddress address)
    {
        ArgumentNullException.ThrowIfNull(address);
        if (IPAddress.IsLoopback(address) || interfaceType == NetworkInterfaceType.Loopback)
        {
            return NetworkAdapterKind.Loopback;
        }

        string text = $"{name} {description}".ToLowerInvariant();
        if (text.Contains("tailscale", StringComparison.Ordinal) || InRange(address, TailscaleV4) || InRange(address, TailscaleV6))
        {
            return NetworkAdapterKind.Tailscale;
        }

        if (text.Contains("wireguard", StringComparison.Ordinal) || text.Contains("wiresock", StringComparison.Ordinal))
        {
            return NetworkAdapterKind.WireGuard;
        }

        if (text.Contains("zerotier", StringComparison.Ordinal))
        {
            return NetworkAdapterKind.ZeroTier;
        }

        if (text.Contains("hyper-v", StringComparison.Ordinal) ||
            text.Contains("vethernet", StringComparison.Ordinal) ||
            text.Contains("virtualbox", StringComparison.Ordinal) ||
            text.Contains("vmware", StringComparison.Ordinal) ||
            text.Contains("docker", StringComparison.Ordinal))
        {
            return NetworkAdapterKind.Virtual;
        }

        if (text.Contains("vpn", StringComparison.Ordinal) ||
            text.Contains("wintun", StringComparison.Ordinal) ||
            text.Contains("tap-windows", StringComparison.Ordinal) ||
            interfaceType is NetworkInterfaceType.Ppp or NetworkInterfaceType.Tunnel)
        {
            return NetworkAdapterKind.OtherVpn;
        }

        if (interfaceType is NetworkInterfaceType.Ethernet or
            NetworkInterfaceType.Wireless80211 or
            NetworkInterfaceType.GigabitEthernet or
            NetworkInterfaceType.FastEthernetT)
        {
            return NetworkAdapterKind.Lan;
        }

        return NetworkAdapterKind.Unknown;
    }

    /// <summary>Scans and classifies all currently up interfaces without modifying system state.</summary>
    public IReadOnlyList<NetworkInterfaceAddressInfo> InspectInterfaces()
    {
        IReadOnlyList<NetworkInterfaceSnapshot> snapshots = interfaceProbe.InspectInterfaces();
        var results = new List<NetworkInterfaceAddressInfo>();

        foreach (NetworkInterfaceSnapshot ni in snapshots)
        {
            if (!ni.IsUp || ni.UnicastAddresses.Count == 0)
            {
                continue;
            }

            bool hasTailscaleAddress = ni.UnicastAddresses.Any(u =>
                InRange(u.Address, TailscaleV4) || InRange(u.Address, TailscaleV6));

            foreach ((IPAddress addr, IPAddress? mask) in ni.UnicastAddresses)
            {
                if (addr.AddressFamily is not (AddressFamily.InterNetwork or AddressFamily.InterNetworkV6))
                {
                    continue;
                }

                NetworkAdapterKind kind = ClassifyAdapter(ni.Name, ni.Description, ni.InterfaceType, addr);
                (AdapterOperationalState state, EndpointKind? endpointKind, string? note) = EvaluateState(kind, addr, hasTailscaleAddress);

                results.Add(new NetworkInterfaceAddressInfo(
                    ni.Name,
                    ni.Description,
                    ni.InterfaceType,
                    addr,
                    mask,
                    kind,
                    state,
                    endpointKind,
                    note));
            }
        }

        return results
            .OrderBy(r => r.State)
            .ThenBy(r => r.Kind)
            .ThenBy(r => r.Address.AddressFamily)
            .ToList();
    }

    /// <summary>
    /// Evaluates the full PC network environment: interfaces, bound addresses, firewall heuristics (for LAN and tunnel
    /// adapters alike), and user-facing VPN/firewall hints.
    /// </summary>
    public NetworkDiagnosticsReport DiagnoseEnvironment(
        IReadOnlyList<IPEndPoint> boundEndpoints,
        bool userReportsMeshVpnSignInFailure = false)
    {
        ArgumentNullException.ThrowIfNull(boundEndpoints);

        IReadOnlyList<NetworkInterfaceAddressInfo> interfaces = InspectInterfaces();
        var recommended = new List<IPAddress>();
        bool hasLan = false;
        bool hasPrivate = false;
        bool hasInstalledNotConnectedVpn = false;

        foreach (NetworkInterfaceAddressInfo info in interfaces)
        {
            if (info.State == AdapterOperationalState.Usable)
            {
                if (info.EndpointKind == EndpointKind.Lan)
                {
                    hasLan = true;
                    recommended.Add(info.Address);
                }
                else if (info.EndpointKind == EndpointKind.PrivateNetwork)
                {
                    hasPrivate = true;
                    recommended.Add(info.Address);
                }
            }
            else if (info.State == AdapterOperationalState.InstalledNotConnected)
            {
                hasInstalledNotConnectedVpn = true;
            }
        }

        // Order recommended addresses: LAN first, then PrivateNetwork (ADR-013: prefer LAN over hub-and-spoke VPN).
        recommended = interfaces
            .Where(i => i.State == AdapterOperationalState.Usable && i.EndpointKind is EndpointKind.Lan or EndpointKind.PrivateNetwork)
            .OrderBy(i => i.EndpointKind)
            .ThenBy(i => i.Address.AddressFamily)
            .Select(i => i.Address)
            .Distinct()
            .ToList();

        var boundDiagnostics = new List<BoundEndpointDiagnostic>(boundEndpoints.Count);
        var hints = new List<NetworkDiagnosticHint>();

        foreach (IPEndPoint ep in boundEndpoints)
        {
            NetworkInterfaceAddressInfo? match = interfaces.FirstOrDefault(i => i.Address.Equals(ep.Address));
            FirewallDiagnosticReport? fwReport = firewallDiagnostic?.Diagnose(ep.Address, ep.Port);
            boundDiagnostics.Add(new BoundEndpointDiagnostic(ep, match?.Kind, match?.InterfaceName, fwReport));

            if (fwReport is { Status: FirewallDiagnosticStatus.BlockedByPublicProfile or FirewallDiagnosticStatus.NoAllowRule })
            {
                string adapterLabel = match?.Kind is NetworkAdapterKind.WireGuard or NetworkAdapterKind.Tailscale or NetworkAdapterKind.ZeroTier or NetworkAdapterKind.OtherVpn
                    ? $"tunnel adapter '{match.InterfaceName}' ({match.Kind})"
                    : $"interface '{match?.InterfaceName ?? ep.Address.ToString()}'";

                hints.Add(new NetworkDiagnosticHint(
                    Code: "FIREWALL_BLOCKING_BOUND_ENDPOINT",
                    Title: $"Inbound port {ep.Port} may be blocked on {adapterLabel}",
                    Message: fwReport.UserSummary,
                    SuggestedAction: fwReport.OptionA?.AddCommandText ?? "Allow the FreeRein listener port in Windows Firewall."));
            }
        }

        if (!hasPrivate || hasInstalledNotConnectedVpn || userReportsMeshVpnSignInFailure)
        {
            string reason = userReportsMeshVpnSignInFailure
                ? "Your mesh VPN could not sign in."
                : hasInstalledNotConnectedVpn
                    ? "A mesh VPN adapter (such as Tailscale) is installed on this PC, but it is not connected."
                    : "No connected private-network / VPN address was detected on this PC.";

            hints.Add(new NetworkDiagnosticHint(
                Code: "MESH_VPN_UNAVAILABLE",
                Title: "Private network / mesh VPN unavailable",
                Message: $"{reason} Some networks and ISPs block vendor mesh-VPN control servers (observed with Tailscale). FreeRein never modifies or configures VPN clients.",
                SuggestedAction: "Use the self-hosted Relay (Mode C) or a self-hosted WireGuard server (which does not rely on a third-party control plane)."));
        }

        if (hasLan && hasPrivate)
        {
            hints.Add(new NetworkDiagnosticHint(
                Code: "PREFER_LAN_OVER_VPN",
                Title: "LAN preferred over hub-and-spoke VPN",
                Message: "Both LAN and private-network interfaces are available. FreeRein tries LAN endpoints first so same-Wi-Fi traffic avoids routing through a remote VPN hub.",
                SuggestedAction: "Keep LAN enabled on trusted local networks; private-network and Relay endpoints serve as automatic fallbacks."));
        }

        return new NetworkDiagnosticsReport(
            interfaces,
            boundDiagnostics,
            recommended,
            hasLan,
            hasPrivate,
            hints);
    }

    /// <summary>
    /// Probes each bound endpoint with a local TCP connect check (never sends traffic off-machine or modifies OS state).
    /// </summary>
    public async Task<IReadOnlyList<ReachabilitySelfTestResult>> RunReachabilitySelfTestAsync(
        IReadOnlyList<IPEndPoint> boundEndpoints,
        TimeSpan? timeout = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(boundEndpoints);
        TimeSpan probeTimeout = timeout ?? TimeSpan.FromSeconds(2);
        var results = new List<ReachabilitySelfTestResult>(boundEndpoints.Count);

        foreach (IPEndPoint ep in boundEndpoints)
        {
            var sw = Stopwatch.StartNew();
            using var client = new TcpClient(ep.AddressFamily);
            using var timeoutCts = new CancellationTokenSource(probeTimeout);
            using var linked = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken, timeoutCts.Token);

            try
            {
                await client.ConnectAsync(ep.Address, ep.Port, linked.Token).ConfigureAwait(false);
                sw.Stop();
                results.Add(new ReachabilitySelfTestResult(
                    ep,
                    Reachable: true,
                    sw.Elapsed,
                    Error: null,
                    Firewall: firewallDiagnostic?.Diagnose(ep.Address, ep.Port)));
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
            {
                throw;
            }
            catch (Exception ex)
            {
                sw.Stop();
                string errMsg = timeoutCts.IsCancellationRequested
                    ? $"Timed out after {probeTimeout.TotalSeconds:0.#} s."
                    : ex.Message;

                results.Add(new ReachabilitySelfTestResult(
                    ep,
                    Reachable: false,
                    sw.Elapsed,
                    errMsg,
                    firewallDiagnostic?.Diagnose(ep.Address, ep.Port)));
            }
        }

        return results;
    }

    private static (AdapterOperationalState State, EndpointKind? EndpointKind, string? Note) EvaluateState(
        NetworkAdapterKind kind,
        IPAddress addr,
        bool adapterHasTailscaleAddress)
    {
        if (kind == NetworkAdapterKind.Loopback)
        {
            return (AdapterOperationalState.ExcludedLoopback, null, "Loopback address");
        }

        if (kind == NetworkAdapterKind.Virtual)
        {
            return (AdapterOperationalState.ExcludedVirtual, null, "Virtualization adapter excluded from auto-bind");
        }

        bool isApipa = IsLinkLocalIpv4(addr);
        if (kind == NetworkAdapterKind.Tailscale)
        {
            if (isApipa && !adapterHasTailscaleAddress)
            {
                return (
                    AdapterOperationalState.InstalledNotConnected,
                    null,
                    "Installed, not connected (only 169.254.x.x link-local address; no 100.64.0.0/10 Tailscale address)");
            }

            if (isApipa)
            {
                return (AdapterOperationalState.InstalledNotConnected, null, "Link-local 169.254.x.x address ignored");
            }

            if (InRange(addr, TailscaleV4) || InRange(addr, TailscaleV6))
            {
                return (AdapterOperationalState.Usable, EndpointKind.PrivateNetwork, "Tailscale address");
            }

            return (
                AdapterOperationalState.InstalledNotConnected,
                null,
                "Tailscale adapter has no 100.64.0.0/10 or fd7a:115c:a1e0::/48 address");
        }

        if (isApipa)
        {
            return (AdapterOperationalState.InstalledNotConnected, null, "APIPA 169.254.x.x address (no DHCP/link)");
        }

        if (kind is NetworkAdapterKind.WireGuard or NetworkAdapterKind.ZeroTier or NetworkAdapterKind.OtherVpn)
        {
            return (AdapterOperationalState.Usable, EndpointKind.PrivateNetwork, "Private-network tunnel address");
        }

        if (kind == NetworkAdapterKind.Lan)
        {
            return (AdapterOperationalState.Usable, EndpointKind.Lan, null);
        }

        return (AdapterOperationalState.Usable, null, "Unclassified interface");
    }

    /// <summary>Checks whether <paramref name="address"/> falls inside a CIDR prefix.</summary>
    public static bool InRange(IPAddress address, (IPAddress Network, int PrefixLength) cidr)
    {
        ArgumentNullException.ThrowIfNull(address);
        if (address.AddressFamily != cidr.Network.AddressFamily)
        {
            return false;
        }

        byte[] addrBytes = address.GetAddressBytes();
        byte[] netBytes = cidr.Network.GetAddressBytes();
        int fullBytes = cidr.PrefixLength / 8;
        int remBits = cidr.PrefixLength % 8;

        for (int i = 0; i < fullBytes; i++)
        {
            if (addrBytes[i] != netBytes[i])
            {
                return false;
            }
        }

        if (remBits == 0)
        {
            return true;
        }

        int mask = (0xFF << (8 - remBits)) & 0xFF;
        return (addrBytes[fullBytes] & mask) == (netBytes[fullBytes] & mask);
    }

    private static bool IsLinkLocalIpv4(IPAddress addr)
    {
        if (addr.AddressFamily != AddressFamily.InterNetwork)
        {
            return false;
        }

        byte[] bytes = addr.GetAddressBytes();
        return bytes[0] == 169 && bytes[1] == 254;
    }
}

