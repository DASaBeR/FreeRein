using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;

namespace FreeRein.Spike.PcListener;

/// <summary>
/// Read-only view of the OS network interfaces.
/// Detection rule (ADR-011): FreeRein only *reads* interfaces with standard APIs and labels them.
/// It never installs, configures, starts or queries VPN software (no Tailscale/WireGuard CLI or API),
/// never creates interfaces, and never changes routes, DNS or firewall rules.
/// Labels are hints for the user, never authorization decisions.
/// </summary>
public static class NetInfo
{
    public enum Kind { Loopback, Lan, Tailscale, WireGuard, OtherVpn, Virtual, Unknown }

    public sealed record Candidate(IPAddress Address, string InterfaceName, string Description, Kind Kind)
    {
        public override string ToString() =>
            $"{FormatAddress(Address),-42} {Kind,-10} {InterfaceName} ({Description})";
    }

    // Tailscale's documented address ranges (CGNAT space for IPv4, ULA prefix for IPv6).
    private static readonly (IPAddress Net, int Prefix) TailscaleV4 = (IPAddress.Parse("100.64.0.0"), 10);
    private static readonly (IPAddress Net, int Prefix) TailscaleV6 = (IPAddress.Parse("fd7a:115c:a1e0::"), 48);

    public static List<Candidate> Scan()
    {
        var list = new List<Candidate>();
        foreach (var ni in NetworkInterface.GetAllNetworkInterfaces())
        {
            if (ni.OperationalStatus != OperationalStatus.Up) continue;
            foreach (var ua in ni.GetIPProperties().UnicastAddresses)
            {
                var a = ua.Address;
                if (a.AddressFamily is not (AddressFamily.InterNetwork or AddressFamily.InterNetworkV6)) continue;
                list.Add(new Candidate(a, ni.Name, ni.Description, Classify(ni, a)));
            }
        }
        return list.OrderBy(c => c.Kind).ThenBy(c => c.Address.AddressFamily).ToList();
    }

    public static Kind Classify(NetworkInterface ni, IPAddress a)
    {
        if (IPAddress.IsLoopback(a)) return Kind.Loopback;
        var text = (ni.Name + " " + ni.Description).ToLowerInvariant();
        if (text.Contains("tailscale") || InRange(a, TailscaleV4) || InRange(a, TailscaleV6)) return Kind.Tailscale;
        if (text.Contains("wireguard") || text.Contains("wiresock")) return Kind.WireGuard;
        if (text.Contains("hyper-v") || text.Contains("vethernet") || text.Contains("virtualbox") ||
            text.Contains("vmware") || text.Contains("docker"))
            return Kind.Virtual;
        if (text.Contains("vpn") || text.Contains("zerotier") || text.Contains("tap-windows") ||
            text.Contains("wintun") || ni.NetworkInterfaceType == NetworkInterfaceType.Ppp)
            return Kind.OtherVpn;
        if (ni.NetworkInterfaceType is NetworkInterfaceType.Ethernet or NetworkInterfaceType.Wireless80211
            or NetworkInterfaceType.GigabitEthernet or NetworkInterfaceType.FastEthernetT)
            return Kind.Lan;
        return Kind.Unknown;
    }

    public static bool InRange(IPAddress a, (IPAddress Net, int Prefix) range)
    {
        if (a.AddressFamily != range.Net.AddressFamily) return false;
        var ab = a.GetAddressBytes();
        var nb = range.Net.GetAddressBytes();
        int full = range.Prefix / 8, rem = range.Prefix % 8;
        for (int i = 0; i < full; i++) if (ab[i] != nb[i]) return false;
        if (rem == 0) return true;
        int mask = 0xFF << (8 - rem) & 0xFF;
        return (ab[full] & mask) == (nb[full] & mask);
    }

    public static string FormatAddress(IPAddress a) => a.ToString();

    public static void Print()
    {
        Console.WriteLine("Network interfaces (read-only scan):");
        foreach (var c in Scan()) Console.WriteLine("  " + c);
        Console.WriteLine();
        Console.WriteLine("FreeRein does not install, configure or manage VPNs. Labels are detection hints only.");
    }
}
