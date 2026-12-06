using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Runtime.Versioning;

namespace FreeRein.Connectivity.Windows;

/// <summary>
/// Read-only Windows implementation of <see cref="INonVpnNetworkMonitor"/> using <see cref="NetworkChange"/> and
/// <see cref="NetworkInterface"/>. Filters out VPN, virtual, and loopback adapters so physical network changes are
/// reported accurately (ADR-011, ADR-013).
/// </summary>
[SupportedOSPlatform("windows")]
public sealed class WindowsNonVpnNetworkMonitor : INonVpnNetworkMonitor
{
    private readonly object gate = new();
    private NetworkAvailability current;
    private bool disposed;

    /// <summary>Starts monitoring non-VPN network interfaces.</summary>
    public WindowsNonVpnNetworkMonitor()
    {
        current = ProbeCurrent();
        NetworkChange.NetworkAddressChanged += OnOsNetworkChanged;
        NetworkChange.NetworkAvailabilityChanged += OnOsAvailabilityChanged;
    }

    /// <inheritdoc />
    public NetworkAvailability Current
    {
        get
        {
            lock (gate)
            {
                return current;
            }
        }
    }

    /// <inheritdoc />
    public event EventHandler<NetworkAvailability>? AvailabilityChanged;

    /// <summary>Pure helper that determines whether an interface is a non-VPN physical/LAN adapter.</summary>
    public static bool IsNonVpnPhysicalAdapter(NetworkInterface adapter)
    {
        ArgumentNullException.ThrowIfNull(adapter);
        if (adapter.OperationalStatus != OperationalStatus.Up ||
            adapter.NetworkInterfaceType is NetworkInterfaceType.Loopback or NetworkInterfaceType.Tunnel or NetworkInterfaceType.Ppp)
        {
            return false;
        }

        string text = $"{adapter.Name} {adapter.Description}".ToLowerInvariant();
        if (text.Contains("tailscale", StringComparison.Ordinal) ||
            text.Contains("wireguard", StringComparison.Ordinal) ||
            text.Contains("wiresock", StringComparison.Ordinal) ||
            text.Contains("zerotier", StringComparison.Ordinal) ||
            text.Contains("wintun", StringComparison.Ordinal) ||
            text.Contains("tap-windows", StringComparison.Ordinal) ||
            text.Contains("vpn", StringComparison.Ordinal) ||
            text.Contains("hyper-v", StringComparison.Ordinal) ||
            text.Contains("vethernet", StringComparison.Ordinal) ||
            text.Contains("virtualbox", StringComparison.Ordinal) ||
            text.Contains("vmware", StringComparison.Ordinal) ||
            text.Contains("docker", StringComparison.Ordinal))
        {
            return false;
        }

        return adapter.NetworkInterfaceType is
            NetworkInterfaceType.Ethernet or
            NetworkInterfaceType.Wireless80211 or
            NetworkInterfaceType.GigabitEthernet or
            NetworkInterfaceType.FastEthernetT;
    }

    /// <inheritdoc />
    public ValueTask DisposeAsync()
    {
        if (disposed)
        {
            return ValueTask.CompletedTask;
        }

        disposed = true;
        NetworkChange.NetworkAddressChanged -= OnOsNetworkChanged;
        NetworkChange.NetworkAvailabilityChanged -= OnOsAvailabilityChanged;
        return ValueTask.CompletedTask;
    }

    private static NetworkAvailability ProbeCurrent()
    {
        foreach (NetworkInterface ni in NetworkInterface.GetAllNetworkInterfaces())
        {
            if (!IsNonVpnPhysicalAdapter(ni))
            {
                continue;
            }

            foreach (UnicastIPAddressInformation ua in ni.GetIPProperties().UnicastAddresses)
            {
                IPAddress addr = ua.Address;
                if (addr.AddressFamily is not (AddressFamily.InterNetwork or AddressFamily.InterNetworkV6))
                {
                    continue;
                }

                if (IPAddress.IsLoopback(addr) || IsLinkLocalIpv4(addr))
                {
                    continue;
                }

                return new NetworkAvailability(true, NetworkTransportKind.WifiOrEthernet);
            }
        }

        return new NetworkAvailability(false, NetworkTransportKind.None);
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

    private void OnOsNetworkChanged(object? sender, EventArgs e) => Refresh();

    private void OnOsAvailabilityChanged(object? sender, NetworkAvailabilityEventArgs e) => Refresh();

    private void Refresh()
    {
        if (disposed)
        {
            return;
        }

        NetworkAvailability next = ProbeCurrent();
        bool changed;
        lock (gate)
        {
            changed = next != current;
            current = next;
        }

        if (changed)
        {
            AvailabilityChanged?.Invoke(this, next);
        }
    }
}
