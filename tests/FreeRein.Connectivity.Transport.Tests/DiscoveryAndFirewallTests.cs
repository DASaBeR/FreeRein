using System.Net;
using FreeRein.Connectivity.Windows;

namespace FreeRein.Connectivity.Transport.Tests;

public sealed class DiscoveryAndFirewallTests
{
    private sealed class FakeFirewallProbe : IFirewallEnvironmentProbe
    {
        private readonly FirewallEnvironmentSnapshot snapshot;

        public FakeFirewallProbe(FirewallEnvironmentSnapshot snapshot) => this.snapshot = snapshot;

        public FirewallEnvironmentSnapshot Inspect() => snapshot;
    }

    [Theory]
    [InlineData("192.168.1.10:47321", EndpointKind.Lan, "ws://192.168.1.10:47321/ws")]
    [InlineData("[fe80::1]:47321", EndpointKind.Lan, "ws://[fe80::1]:47321/ws")]
    [InlineData("ws://10.66.66.2:47321/ws", EndpointKind.PrivateNetwork, "ws://10.66.66.2:47321/ws")]
    [InlineData("wss://relay.example:443/ws", EndpointKind.Lan, "wss://relay.example/ws")]
    public void EndpointParser_Accepts_Valid_Endpoints(string input, EndpointKind defaultKind, string expectedUri)
    {
        ConnectionEndpoint ep = EndpointParser.Parse(input, defaultKind);
        Assert.Equal(expectedUri, ep.Uri.ToString());
    }

    [Theory]
    [InlineData("")]
    [InlineData("192.168.1.10")]
    [InlineData("0.0.0.0:47321")]
    [InlineData("[::]:47321")]
    [InlineData("http://192.168.1.10:47321")]
    [InlineData("user:pass@192.168.1.10:47321")]
    [InlineData("192.168.1.10:99999")]
    public void EndpointParser_Rejects_Invalid_Endpoints(string input)
    {
        Assert.False(EndpointParser.TryParse(input, EndpointKind.Lan, out _, out _));
    }

    [Fact]
    public void MdnsAdvertisementRules_Validates_And_Excludes_Secrets_And_UserContent()
    {
        var valid = new MdnsServiceRecord
        {
            InstanceName = "FreeRein-PC01",
            DeviceId = "ABCDEFGHIJKLMNOPQRSTUVWXYZ",
            ProtocolVersion = 1,
            FingerprintPrefix = "0123ABCD",
            Port = 47321,
        };

        IReadOnlyDictionary<string, string> txt = MdnsAdvertisementRules.BuildValidatedTxt(valid);
        Assert.Equal("1", txt["v"]);
        Assert.Equal("ABCDEFGHIJKLMNOPQRSTUVWXYZ", txt["id"]);
        Assert.Equal("0123ABCD", txt["fp"]);
        Assert.Equal(3, txt.Count);

        // Rejects invalid fingerprint / user text / disallowed version / bad port.
        Assert.Throws<ArgumentException>(() => MdnsAdvertisementRules.BuildValidatedTxt(valid with { FingerprintPrefix = "not-hex!" }));
        Assert.Throws<ArgumentException>(() => MdnsAdvertisementRules.BuildValidatedTxt(valid with { DeviceId = "user secret prompt!" }));
        Assert.Throws<ArgumentOutOfRangeException>(() => MdnsAdvertisementRules.BuildValidatedTxt(valid with { ProtocolVersion = 2 }));
        Assert.Throws<ArgumentOutOfRangeException>(() => MdnsAdvertisementRules.BuildValidatedTxt(valid with { Port = 0 }));
    }

    [Fact]
    public void FirewallDiagnostic_Maps_Public_Without_Rule_With_LocalSubnet_Caveat()
    {
        IPAddress ip = IPAddress.Parse("192.168.1.42");
        var probe = new FakeFirewallProbe(new FirewallEnvironmentSnapshot(
            ProbeAvailable: true,
            ActiveProfileMask: 4,
            PublicFirewallEnabled: true,
            PrivateFirewallEnabled: true,
            DomainFirewallEnabled: true,
            Interfaces: [new InterfaceProfileInfo("Wi-Fi", Guid.NewGuid(), WindowsNetworkProfile.Public, ip, IPAddress.Parse("255.255.255.0"))],
            InboundRules: []));

        FirewallDiagnosticReport report = new WindowsFirewallDiagnostic(probe).Diagnose(ip, 47321);

        Assert.Equal(FirewallDiagnosticStatus.BlockedByPublicProfile, report.Status);
        Assert.Equal(WindowsNetworkProfile.Public, report.EffectiveProfile);
        Assert.False(report.HasMatchingAllowRule);
        Assert.Equal(DiagnosticCode.FirewallSuspected, report.DiagnosticCode);
        Assert.Contains("LocalSubnet", report.LocalSubnetCaveat, StringComparison.Ordinal);
        Assert.Contains("VPN", report.LocalSubnetCaveat, StringComparison.Ordinal);
        Assert.Contains("WSL", report.LocalSubnetCaveat, StringComparison.Ordinal);
        Assert.Contains("Hyper-V", report.LocalSubnetCaveat, StringComparison.Ordinal);
        Assert.NotNull(report.OptionA);
        Assert.Contains("192.168.1.0/24", report.OptionA!.AddCommandText, StringComparison.Ordinal);
        Assert.Contains("Remove-NetFirewallRule", report.OptionA.RemoveCommandText, StringComparison.Ordinal);
        Assert.NotNull(report.OptionB);
        Assert.Contains("Private", report.OptionB!.AddCommandText, StringComparison.Ordinal);
    }

    [Fact]
    public void FirewallDiagnostic_Maps_Public_With_Allow_Rule_To_Allowed()
    {
        IPAddress ip = IPAddress.Parse("192.168.1.42");
        var probe = new FakeFirewallProbe(new FirewallEnvironmentSnapshot(
            ProbeAvailable: true,
            ActiveProfileMask: 4,
            PublicFirewallEnabled: true,
            PrivateFirewallEnabled: true,
            DomainFirewallEnabled: true,
            Interfaces: [new InterfaceProfileInfo("Ethernet", Guid.NewGuid(), WindowsNetworkProfile.Public, ip, IPAddress.Parse("255.255.255.0"))],
            InboundRules: [new FirewallRuleSnapshot("FreeRein", true, true, true, 6, "47321", 4, "192.168.1.0/24")]));

        FirewallDiagnosticReport report = new WindowsFirewallDiagnostic(probe).Diagnose(ip, 47321);

        Assert.Equal(FirewallDiagnosticStatus.Allowed, report.Status);
        Assert.True(report.HasMatchingAllowRule);
        Assert.Null(report.DiagnosticCode);
    }

    [Fact]
    public void FirewallDiagnostic_Maps_Private_Without_And_With_Rule()
    {
        IPAddress ip = IPAddress.Parse("192.168.1.42");
        var noRuleProbe = new FakeFirewallProbe(new FirewallEnvironmentSnapshot(
            ProbeAvailable: true,
            ActiveProfileMask: 2,
            PublicFirewallEnabled: true,
            PrivateFirewallEnabled: true,
            DomainFirewallEnabled: true,
            Interfaces: [new InterfaceProfileInfo("Ethernet", Guid.NewGuid(), WindowsNetworkProfile.Private, ip, IPAddress.Parse("255.255.255.0"))],
            InboundRules: []));

        FirewallDiagnosticReport noRule = new WindowsFirewallDiagnostic(noRuleProbe).Diagnose(ip, 47321);
        Assert.Equal(FirewallDiagnosticStatus.NoAllowRule, noRule.Status);
        Assert.Equal(WindowsNetworkProfile.Private, noRule.EffectiveProfile);
        Assert.Equal(DiagnosticCode.FirewallSuspected, noRule.DiagnosticCode);

        var withRuleProbe = new FakeFirewallProbe(new FirewallEnvironmentSnapshot(
            ProbeAvailable: true,
            ActiveProfileMask: 2,
            PublicFirewallEnabled: true,
            PrivateFirewallEnabled: true,
            DomainFirewallEnabled: true,
            Interfaces: [new InterfaceProfileInfo("Ethernet", Guid.NewGuid(), WindowsNetworkProfile.Private, ip, IPAddress.Parse("255.255.255.0"))],
            InboundRules: [new FirewallRuleSnapshot("FreeRein", true, true, true, 6, "47320-47325", 2, "*")]));

        FirewallDiagnosticReport allowed = new WindowsFirewallDiagnostic(withRuleProbe).Diagnose(ip, 47321);
        Assert.Equal(FirewallDiagnosticStatus.Allowed, allowed.Status);
        Assert.Null(allowed.DiagnosticCode);
    }

    [Fact]
    public void FirewallDiagnostic_Maps_Unknown_And_Unavailable_Probe()
    {
        var unknownProbe = new FakeFirewallProbe(new FirewallEnvironmentSnapshot(
            ProbeAvailable: true,
            ActiveProfileMask: 0,
            PublicFirewallEnabled: true,
            PrivateFirewallEnabled: true,
            DomainFirewallEnabled: true,
            Interfaces: [],
            InboundRules: []));

        FirewallDiagnosticReport unknown = new WindowsFirewallDiagnostic(unknownProbe).Diagnose(null, 47321);
        Assert.Equal(FirewallDiagnosticStatus.Unknown, unknown.Status);
        Assert.Equal(WindowsNetworkProfile.Unknown, unknown.EffectiveProfile);

        var unavailableProbe = new FakeFirewallProbe(new FirewallEnvironmentSnapshot(
            ProbeAvailable: false,
            ActiveProfileMask: 0,
            PublicFirewallEnabled: false,
            PrivateFirewallEnabled: false,
            DomainFirewallEnabled: false,
            Interfaces: [],
            InboundRules: [],
            ProbeError: "COMException"));

        FirewallDiagnosticReport unavailable = new WindowsFirewallDiagnostic(unavailableProbe).Diagnose(null, 47321);
        Assert.Equal(FirewallDiagnosticStatus.ProbeUnavailable, unavailable.Status);
        Assert.Equal(DiagnosticCode.FirewallSuspected, unavailable.DiagnosticCode);
    }

    [Fact]
    public async Task Windows_ReadOnly_FirewallProbe_DnsSd_And_NetworkMonitor_Smoke()
    {
        if (!OperatingSystem.IsWindows())
        {
            return;
        }

        FirewallEnvironmentSnapshot snap = new WindowsFirewallComProbe().Inspect();
        Assert.True(snap.ProbeAvailable, snap.ProbeError);
        FirewallDiagnosticReport report = new WindowsFirewallDiagnostic(new WindowsFirewallComProbe()).Diagnose(null, 47321);
        Assert.NotEqual(FirewallDiagnosticStatus.ProbeUnavailable, report.Status);

        await using var monitor = new WindowsNonVpnNetworkMonitor();
        _ = monitor.Current;

        await using var advertiser = new WindowsDnsSdAdvertiser();
        await advertiser.StartAsync(new MdnsServiceRecord
        {
            InstanceName = "FreeRein-Test",
            DeviceId = "ABCDEFGHIJKLMNOPQRSTUVWXYZ",
            Port = 47321,
            Addresses = [IPAddress.Loopback],
        }, CancellationToken.None);
        await advertiser.StopAsync(CancellationToken.None);

        await using var browser = new WindowsDnsSdBrowser();
        await browser.StartAsync(CancellationToken.None);
        await browser.StopAsync(CancellationToken.None);
    }
}
