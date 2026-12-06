using System.Globalization;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;

namespace FreeRein.Connectivity.Windows;

/// <summary>Windows network profile category for an interface.</summary>
public enum WindowsNetworkProfile
{
    /// <summary>Profile could not be determined.</summary>
    Unknown = 0,

    /// <summary>Public network: Windows Firewall blocks inbound LAN connections by default.</summary>
    Public,

    /// <summary>Private network.</summary>
    Private,

    /// <summary>Domain-authenticated network.</summary>
    Domain,
}

/// <summary>Overall result of the read-only Windows Firewall and network-profile check.</summary>
public enum FirewallDiagnosticStatus
{
    /// <summary>An enabled inbound allow rule covers the port on the active profile.</summary>
    Allowed = 0,

    /// <summary>The interface/system is on a Public profile and no matching inbound allow rule was found.</summary>
    BlockedByPublicProfile,

    /// <summary>The profile is Private or Domain, but no matching inbound allow rule was found.</summary>
    NoAllowRule,

    /// <summary>The firewall or network-profile probe was unavailable (for example COM/service disabled).</summary>
    ProbeUnavailable,

    /// <summary>Profile or rule state could not be determined.</summary>
    Unknown,
}

/// <summary>Read-only snapshot of an active network interface and its Windows network profile.</summary>
public sealed record InterfaceProfileInfo(
    string AdapterName,
    Guid? AdapterId,
    WindowsNetworkProfile Profile,
    IPAddress? Address,
    IPAddress? SubnetMask);

/// <summary>Read-only snapshot of one Windows Firewall inbound rule.</summary>
public sealed record FirewallRuleSnapshot(
    string Name,
    bool Enabled,
    bool IsInbound,
    bool IsAllow,
    int Protocol,
    string LocalPorts,
    int ProfileMask,
    string RemoteAddresses);

/// <summary>Read-only snapshot returned by <see cref="IFirewallEnvironmentProbe"/>.</summary>
public sealed record FirewallEnvironmentSnapshot(
    bool ProbeAvailable,
    int ActiveProfileMask,
    bool PublicFirewallEnabled,
    bool PrivateFirewallEnabled,
    bool DomainFirewallEnabled,
    IReadOnlyList<InterfaceProfileInfo> Interfaces,
    IReadOnlyList<FirewallRuleSnapshot> InboundRules,
    string? ProbeError = null);

/// <summary>Read-only probe for Windows network profiles and Windows Firewall rules.</summary>
public interface IFirewallEnvironmentProbe
{
    /// <summary>Reads the current network profiles and firewall rules without modifying any system state.</summary>
    FirewallEnvironmentSnapshot Inspect();
}

/// <summary>Suggested user-consent remediation option (never executed automatically).</summary>
public sealed record FirewallRemediationOption(
    string Title,
    string Description,
    string ScopeSummary,
    string? AddCommandText,
    string? RemoveCommandText,
    string TradeOffs);

/// <summary>Structured read-only diagnostic report for Windows Firewall and network profile state.</summary>
public sealed record FirewallDiagnosticReport(
    FirewallDiagnosticStatus Status,
    WindowsNetworkProfile EffectiveProfile,
    bool HasMatchingAllowRule,
    DiagnosticCode? DiagnosticCode,
    string UserSummary,
    string LocalSubnetCaveat,
    FirewallRemediationOption? OptionA,
    FirewallRemediationOption? OptionB);

/// <summary>
/// Read-only Windows Firewall and network-profile diagnostic (ADR-011, roadmap section 2A).
/// Detects the active profile and whether an inbound TCP allow rule covers the listener port, and produces structured
/// Option A / Option B hint text with exact scope and <c>LocalSubnet</c> caveats.
/// Never creates, modifies, or deletes firewall rules or network profiles.
/// </summary>
public sealed class WindowsFirewallDiagnostic
{
    private const int ProfileDomain = 1;
    private const int ProfilePrivate = 2;
    private const int ProfilePublic = 4;
    private const int ProtocolAny = 256;
    private const int ProtocolTcp = 6;

    private readonly IFirewallEnvironmentProbe probe;

    /// <summary>Creates a diagnostic evaluator using <paramref name="probe"/>.</summary>
    public WindowsFirewallDiagnostic(IFirewallEnvironmentProbe probe)
    {
        ArgumentNullException.ThrowIfNull(probe);
        this.probe = probe;
    }

    /// <summary>Inspects the firewall and profile state for <paramref name="listenerAddress"/> and <paramref name="port"/>.</summary>
    public FirewallDiagnosticReport Diagnose(IPAddress? listenerAddress, int port)
    {
        if (port is <= 0 or > 65535)
        {
            throw new ArgumentOutOfRangeException(nameof(port), "Port must be in 1..65535.");
        }

        FirewallEnvironmentSnapshot snap = probe.Inspect();
        const string localSubnetCaveat =
            "Note: '-RemoteAddress LocalSubnet' covers the subnet of EVERY adapter on the PC " +
            "(including VPN, WSL, and Hyper-V virtual adapters as well as the LAN), so a rule using LocalSubnet " +
            "also admits traffic from those adapters. Prefer an explicit CIDR range or interface.";

        if (!snap.ProbeAvailable)
        {
            return new FirewallDiagnosticReport(
                FirewallDiagnosticStatus.ProbeUnavailable,
                WindowsNetworkProfile.Unknown,
                HasMatchingAllowRule: false,
                DiagnosticCode: DiagnosticCode.FirewallSuspected,
                UserSummary: "Could not read Windows Firewall or network profile status automatically.",
                LocalSubnetCaveat: localSubnetCaveat,
                OptionA: BuildOptionA(port, adapterName: null, cidrScope: null, WindowsNetworkProfile.Unknown, localSubnetCaveat),
                OptionB: BuildOptionB(adapterName: null, ruleOnTrustedProfile: false));
        }

        InterfaceProfileInfo? matchedIface = FindMatchingInterface(snap.Interfaces, listenerAddress);
        WindowsNetworkProfile effectiveProfile = matchedIface?.Profile ?? ProfileFromMask(snap.ActiveProfileMask);

        if (effectiveProfile == WindowsNetworkProfile.Unknown)
        {
            return new FirewallDiagnosticReport(
                FirewallDiagnosticStatus.Unknown,
                WindowsNetworkProfile.Unknown,
                HasMatchingAllowRule: false,
                DiagnosticCode: null,
                UserSummary: "Network profile could not be determined.",
                LocalSubnetCaveat: localSubnetCaveat,
                OptionA: BuildOptionA(port, matchedIface?.AdapterName, ComputeCidr(matchedIface), WindowsNetworkProfile.Unknown, localSubnetCaveat),
                OptionB: BuildOptionB(matchedIface?.AdapterName, ruleOnTrustedProfile: false));
        }

        int profileBit = effectiveProfile switch
        {
            WindowsNetworkProfile.Domain => ProfileDomain,
            WindowsNetworkProfile.Private => ProfilePrivate,
            WindowsNetworkProfile.Public => ProfilePublic,
            _ => 0,
        };

        bool firewallEnabledForProfile = effectiveProfile switch
        {
            WindowsNetworkProfile.Domain => snap.DomainFirewallEnabled,
            WindowsNetworkProfile.Private => snap.PrivateFirewallEnabled,
            WindowsNetworkProfile.Public => snap.PublicFirewallEnabled,
            _ => true,
        };

        bool hasRule = snap.InboundRules.Any(r => RuleAllows(r, profileBit, port));

        if (!firewallEnabledForProfile || hasRule)
        {
            return new FirewallDiagnosticReport(
                FirewallDiagnosticStatus.Allowed,
                effectiveProfile,
                HasMatchingAllowRule: hasRule,
                DiagnosticCode: null,
                UserSummary: $"Windows Firewall permits inbound TCP port {port} on the {effectiveProfile} profile.",
                LocalSubnetCaveat: localSubnetCaveat,
                OptionA: null,
                OptionB: null);
        }

        string? cidr = ComputeCidr(matchedIface);
        FirewallRemediationOption optionA = BuildOptionA(port, matchedIface?.AdapterName, cidr, effectiveProfile, localSubnetCaveat);

        if (effectiveProfile == WindowsNetworkProfile.Public)
        {
            // Marking the network Private only helps when an allow rule already exists for the Private or Domain profile.
            bool ruleOnTrustedProfile = snap.InboundRules.Any(r => RuleAllows(r, ProfilePrivate | ProfileDomain, port));
            return new FirewallDiagnosticReport(
                FirewallDiagnosticStatus.BlockedByPublicProfile,
                effectiveProfile,
                HasMatchingAllowRule: false,
                DiagnosticCode: DiagnosticCode.FirewallSuspected,
                UserSummary: $"Your network is marked Public and no inbound allow rule exists for TCP port {port}. Windows Firewall blocks LAN connections by default on Public networks.",
                LocalSubnetCaveat: localSubnetCaveat,
                OptionA: optionA,
                OptionB: BuildOptionB(matchedIface?.AdapterName, ruleOnTrustedProfile));
        }

        // Private or Domain already: "mark as Private" cannot help, only a rule can.
        return new FirewallDiagnosticReport(
            FirewallDiagnosticStatus.NoAllowRule,
            effectiveProfile,
            HasMatchingAllowRule: false,
            DiagnosticCode: DiagnosticCode.FirewallSuspected,
            UserSummary: $"Your network profile is {effectiveProfile}, but no inbound allow rule exists for TCP port {port}.",
            LocalSubnetCaveat: localSubnetCaveat,
            OptionA: optionA,
            OptionB: null);
    }

    private static bool RuleAllows(FirewallRuleSnapshot r, int profileMask, int port) =>
        r.Enabled &&
        r.IsInbound &&
        r.IsAllow &&
        (r.Protocol == ProtocolTcp || r.Protocol == ProtocolAny) &&
        (r.ProfileMask & profileMask) != 0 &&
        PortMatches(r.LocalPorts, port);

    internal static bool PortMatches(string? spec, int port)
    {
        if (string.IsNullOrWhiteSpace(spec))
        {
            return false;
        }

        string trimmed = spec.Trim();
        if (trimmed == "*")
        {
            return true;
        }

        foreach (string token in trimmed.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
        {
            int dash = token.IndexOf('-', StringComparison.Ordinal);
            if (dash > 0)
            {
                if (int.TryParse(token[..dash], NumberStyles.Integer, CultureInfo.InvariantCulture, out int start) &&
                    int.TryParse(token[(dash + 1)..], NumberStyles.Integer, CultureInfo.InvariantCulture, out int end) &&
                    port >= start && port <= end)
                {
                    return true;
                }
            }
            else if (int.TryParse(token, NumberStyles.Integer, CultureInfo.InvariantCulture, out int single) && single == port)
            {
                return true;
            }
        }

        return false;
    }

    private static InterfaceProfileInfo? FindMatchingInterface(
        IReadOnlyList<InterfaceProfileInfo> interfaces,
        IPAddress? listenerAddress)
    {
        if (listenerAddress is not null)
        {
            // A known bind address either identifies its adapter or we do not guess: a wrong adapter name or subnet in a
            // command the user will paste is worse than a placeholder.
            return interfaces.FirstOrDefault(i => i.Address is not null && i.Address.Equals(listenerAddress));
        }

        return interfaces.Count == 1
            ? interfaces[0]
            : interfaces.FirstOrDefault(i => i.Profile == WindowsNetworkProfile.Public);
    }

    private static WindowsNetworkProfile ProfileFromMask(int mask)
    {
        if ((mask & ProfilePublic) != 0)
        {
            return WindowsNetworkProfile.Public;
        }

        if ((mask & ProfilePrivate) != 0)
        {
            return WindowsNetworkProfile.Private;
        }

        if ((mask & ProfileDomain) != 0)
        {
            return WindowsNetworkProfile.Domain;
        }

        return WindowsNetworkProfile.Unknown;
    }

    private static string? ComputeCidr(InterfaceProfileInfo? iface)
    {
        if (iface?.Address is null || iface.SubnetMask is null ||
            iface.Address.AddressFamily != AddressFamily.InterNetwork ||
            iface.SubnetMask.AddressFamily != AddressFamily.InterNetwork)
        {
            return null;
        }

        byte[] addr = iface.Address.GetAddressBytes();
        byte[] mask = iface.SubnetMask.GetAddressBytes();
        byte[] net = new byte[4];
        int prefix = 0;

        for (int i = 0; i < 4; i++)
        {
            net[i] = (byte)(addr[i] & mask[i]);
            prefix += int.PopCount(mask[i]);
        }

        return $"{new IPAddress(net)}/{prefix}";
    }

    private static FirewallRemediationOption BuildOptionA(
        int port,
        string? adapterName,
        string? cidrScope,
        WindowsNetworkProfile profile,
        string caveat)
    {
        string remoteRange = cidrScope ?? "<your-lan-subnet-cidr>";
        string ifaceClause = string.IsNullOrWhiteSpace(adapterName)
            ? string.Empty
            : $" -InterfaceAlias {QuotePowerShell(adapterName)}";
        string profileClause = profile == WindowsNetworkProfile.Unknown ? string.Empty : $" -Profile {profile}";
        string ruleName = $"FreeRein LAN TCP {port}";
        string scope = (cidrScope is not null
            ? $"TCP inbound port {port} from {cidrScope}"
            : $"TCP inbound port {port} from the explicit range you enter") +
            (adapterName is not null ? $" on interface '{adapterName}'" : string.Empty) +
            (profile == WindowsNetworkProfile.Unknown ? string.Empty : $", {profile} profile only");

        string addCmd =
            $"New-NetFirewallRule -DisplayName {QuotePowerShell(ruleName)} -Direction Inbound -Action Allow -Protocol TCP -LocalPort {port} -RemoteAddress {remoteRange}{ifaceClause}{profileClause}";
        string removeCmd =
            $"Remove-NetFirewallRule -DisplayName {QuotePowerShell(ruleName)}";

        return new FirewallRemediationOption(
            Title: "Option A (Recommended): Allow only the FreeRein port from an explicit range or interface",
            Description: $"Add a narrow Windows Firewall rule allowing TCP port {port} only from {remoteRange}. Remove it when LAN mode is turned off. {caveat}",
            ScopeSummary: scope,
            AddCommandText: addCmd,
            RemoveCommandText: removeCmd,
            TradeOffs: "Requires one-time administrator approval and leaves all other ports blocked. The rule matches any network that uses the same address range on that profile (for example another Wi-Fi that also uses 192.168.1.x), so remove it when you no longer use LAN mode.");
    }

    private static FirewallRemediationOption BuildOptionB(string? adapterName, bool ruleOnTrustedProfile)
    {
        string alias = string.IsNullOrWhiteSpace(adapterName) ? "<InterfaceAlias>" : QuotePowerShell(adapterName);
        string cmd = $"Set-NetConnectionProfile -InterfaceAlias {alias} -NetworkCategory Private";
        string needsRule = ruleOnTrustedProfile
            ? string.Empty
            : " There is no inbound allow rule for the Private profile yet, so this alone will not open the port: you would also need Option A, or to approve the Windows Firewall prompt the next time FreeRein starts listening.";
        return new FirewallRemediationOption(
            Title: "Option B: Mark this trusted network as Private",
            Description: "Change the Windows network profile from Public to Private if you trust every device on this network (for example, your home Wi-Fi or LAN)." + needsRule,
            ScopeSummary: $"Interface {alias} set to Private",
            AddCommandText: cmd,
            RemoveCommandText: null,
            TradeOffs: "Simpler for trusted home networks, but exposes any Windows services configured to listen on Private networks to other devices on the same network. Never use on public Wi-Fi.");
    }

    /// <summary>
    /// Quotes a value as a PowerShell single-quoted string literal. Single quotes never expand <c>$(...)</c> or backticks, so an
    /// adapter name cannot run code when the user pastes the command. PowerShell also treats the typographic single quotes
    /// U+2018 to U+201B as quote characters, so those are doubled as well.
    /// </summary>
    internal static string QuotePowerShell(string value)
    {
        var sb = new System.Text.StringBuilder(value.Length + 2);
        sb.Append('\'');
        foreach (char c in value)
        {
            if (c is '\'' or '\u2018' or '\u2019' or '\u201A' or '\u201B')
            {
                sb.Append(c);
            }
            else if (char.IsControl(c))
            {
                continue; // a newline inside a pasted command would start a second command
            }

            sb.Append(c);
        }

        return sb.Append('\'').ToString();
    }
}

/// <summary>
/// Read-only Windows COM probe using <c>HNetCfg.FwPolicy2</c> and <c>NetworkListManager</c> (no subprocesses, no modifications).
/// </summary>
[SupportedOSPlatform("windows")]
public sealed class WindowsFirewallComProbe : IFirewallEnvironmentProbe
{
    private static readonly Guid NetworkListManagerClsid = new("DCB00C01-570F-4A9B-8D69-199FDBA5723B");
    private static readonly Guid FwPolicy2Clsid = new("E2B3C97F-6AE1-41AC-817A-F6F92166D7DD");

    /// <inheritdoc />
    public FirewallEnvironmentSnapshot Inspect()
    {
        try
        {
            Type? fwType = Type.GetTypeFromCLSID(FwPolicy2Clsid);
            if (fwType is null)
            {
                return Unavailable("HNetCfg.FwPolicy2 COM class not found.");
            }

            object fwPolicy = Activator.CreateInstance(fwType)
                ?? throw new InvalidOperationException("Could not create FwPolicy2.");

            int activeMask = Convert.ToInt32(GetProp(fwPolicy, "CurrentProfileTypes"), CultureInfo.InvariantCulture);
            bool domainEnabled = GetIndexedBool(fwPolicy, "FirewallEnabled", 1);
            bool privateEnabled = GetIndexedBool(fwPolicy, "FirewallEnabled", 2);
            bool publicEnabled = GetIndexedBool(fwPolicy, "FirewallEnabled", 4);

            var rules = new List<FirewallRuleSnapshot>();
            object? rulesObj = GetProp(fwPolicy, "Rules");
            if (rulesObj is System.Collections.IEnumerable enumerable)
            {
                foreach (object? rule in enumerable)
                {
                    if (rule is null)
                    {
                        continue;
                    }

                    bool enabled = Convert.ToBoolean(GetProp(rule, "Enabled"), CultureInfo.InvariantCulture);
                    int direction = Convert.ToInt32(GetProp(rule, "Direction"), CultureInfo.InvariantCulture);
                    int action = Convert.ToInt32(GetProp(rule, "Action"), CultureInfo.InvariantCulture);
                    if (!enabled || direction != 1 || action != 1)
                    {
                        continue;
                    }

                    rules.Add(new FirewallRuleSnapshot(
                        Name: Convert.ToString(GetProp(rule, "Name"), CultureInfo.InvariantCulture) ?? string.Empty,
                        Enabled: enabled,
                        IsInbound: true,
                        IsAllow: true,
                        Protocol: Convert.ToInt32(GetProp(rule, "Protocol"), CultureInfo.InvariantCulture),
                        LocalPorts: Convert.ToString(GetProp(rule, "LocalPorts"), CultureInfo.InvariantCulture) ?? string.Empty,
                        ProfileMask: Convert.ToInt32(GetProp(rule, "Profiles"), CultureInfo.InvariantCulture),
                        RemoteAddresses: Convert.ToString(GetProp(rule, "RemoteAddresses"), CultureInfo.InvariantCulture) ?? string.Empty));
                }
            }

            List<InterfaceProfileInfo> interfaces = ReadInterfaceProfiles();
            return new FirewallEnvironmentSnapshot(
                ProbeAvailable: true,
                ActiveProfileMask: activeMask,
                PublicFirewallEnabled: publicEnabled,
                PrivateFirewallEnabled: privateEnabled,
                DomainFirewallEnabled: domainEnabled,
                Interfaces: interfaces,
                InboundRules: rules);
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            // A diagnostic must never break the connection path: any failure to read the firewall means "unknown".
            return Unavailable(ex.GetType().Name);
        }
    }

    private static List<InterfaceProfileInfo> ReadInterfaceProfiles()
    {
        var adapterProfiles = new Dictionary<Guid, WindowsNetworkProfile>();
        try
        {
            Type? nlmType = Type.GetTypeFromCLSID(NetworkListManagerClsid);
            if (nlmType is not null && Activator.CreateInstance(nlmType) is { } nlm)
            {
                object? connectionsObj = Invoke(nlm, "GetNetworkConnections");
                if (connectionsObj is System.Collections.IEnumerable connections)
                {
                    foreach (object? conn in connections)
                    {
                        if (conn is null)
                        {
                            continue;
                        }

                        Guid adapterId = (Guid)Invoke(conn, "GetAdapterId")!;
                        object? network = Invoke(conn, "GetNetwork");
                        if (network is null)
                        {
                            continue;
                        }

                        int category = Convert.ToInt32(Invoke(network, "GetCategory"), CultureInfo.InvariantCulture);
                        adapterProfiles[adapterId] = category switch
                        {
                            0 => WindowsNetworkProfile.Public,
                            1 => WindowsNetworkProfile.Private,
                            2 => WindowsNetworkProfile.Domain,
                            _ => WindowsNetworkProfile.Unknown,
                        };
                    }
                }
            }
        }
        catch
        {
            // Fall back to active profile mask when NLM is unavailable.
        }

        var result = new List<InterfaceProfileInfo>();
        foreach (NetworkInterface ni in NetworkInterface.GetAllNetworkInterfaces())
        {
            if (ni.OperationalStatus != OperationalStatus.Up)
            {
                continue;
            }

            Guid? adapterId = Guid.TryParse(ni.Id, out Guid g) ? g : null;
            WindowsNetworkProfile profile = adapterId.HasValue && adapterProfiles.TryGetValue(adapterId.Value, out WindowsNetworkProfile p)
                ? p
                : WindowsNetworkProfile.Unknown;

            foreach (UnicastIPAddressInformation ua in ni.GetIPProperties().UnicastAddresses)
            {
                if (ua.Address.AddressFamily is AddressFamily.InterNetwork or AddressFamily.InterNetworkV6)
                {
                    result.Add(new InterfaceProfileInfo(ni.Name, adapterId, profile, ua.Address, ua.IPv4Mask));
                }
            }
        }

        return result;
    }

    private static FirewallEnvironmentSnapshot Unavailable(string error) =>
        new(
            ProbeAvailable: false,
            ActiveProfileMask: 0,
            PublicFirewallEnabled: false,
            PrivateFirewallEnabled: false,
            DomainFirewallEnabled: false,
            Interfaces: [],
            InboundRules: [],
            ProbeError: error);

    private static object? GetProp(object target, string name) =>
        target.GetType().InvokeMember(name, BindingFlags.GetProperty, null, target, null, CultureInfo.InvariantCulture);

    private static bool GetIndexedBool(object target, string name, int index) =>
        Convert.ToBoolean(
            target.GetType().InvokeMember(name, BindingFlags.GetProperty, null, target, [index], CultureInfo.InvariantCulture),
            CultureInfo.InvariantCulture);

    private static object? Invoke(object target, string name) =>
        target.GetType().InvokeMember(name, BindingFlags.InvokeMethod, null, target, null, CultureInfo.InvariantCulture);
}
