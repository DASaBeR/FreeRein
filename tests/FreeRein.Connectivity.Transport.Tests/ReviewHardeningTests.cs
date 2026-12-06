using System.Net;
using System.Net.Sockets;
using FreeRein.Connectivity.Listener;
using FreeRein.Connectivity.Windows;

namespace FreeRein.Connectivity.Transport.Tests;

/// <summary>Claude review of 2A: pre-authentication limits and the firewall hint text.</summary>
public sealed class ReviewHardeningTests
{
    private static readonly IPAddress Lan = IPAddress.Parse("192.168.1.42");
    private static readonly IPAddress Mask = IPAddress.Parse("255.255.255.0");

    [Fact]
    public void PreHandshakeGate_Limits_A_Whole_IPv6_Slash64_As_One_Source()
    {
        var gate = new PreHandshakeGate(timeProvider: new ManualTimeProvider());

        Assert.True(gate.TryAcquire(IPAddress.Parse("2001:db8:1:2::1"), out _));
        // Another address of the same /64 is the same source: its token is already spent.
        Assert.False(gate.TryAcquire(IPAddress.Parse("2001:db8:1:2:aaaa:bbbb:cccc:dddd"), out PreHandshakeRejection rej));
        Assert.Equal(PreHandshakeRejection.RateLimited, rej);
        // The scope id does not make a new source.
        Assert.True(gate.TryAcquire(IPAddress.Parse("fe80::1%12"), out _));
        Assert.False(gate.TryAcquire(IPAddress.Parse("fe80::2%13"), out _));
        // A different /64 is a different source.
        Assert.True(gate.TryAcquire(IPAddress.Parse("2001:db8:1:3::1"), out _));
        // IPv4-mapped IPv6 is the same source as the IPv4 address.
        Assert.True(gate.TryAcquire(IPAddress.Parse("192.168.1.9"), out _));
        Assert.False(gate.TryAcquire(IPAddress.Parse("192.168.1.9").MapToIPv6(), out _));
    }

    [Fact]
    public void PreHandshakeGate_Has_A_Global_Cap_That_Does_Not_Spend_Tokens()
    {
        var gate = new PreHandshakeGate(maxConcurrentPerIp: 2, timeProvider: new ManualTimeProvider(), maxConcurrentTotal: 3);
        IPAddress a = IPAddress.Parse("10.0.0.1"), b = IPAddress.Parse("10.0.0.2"), c = IPAddress.Parse("10.0.0.3"), d = IPAddress.Parse("10.0.0.4");

        Assert.True(gate.TryAcquire(a, out _));
        Assert.True(gate.TryAcquire(b, out _));
        Assert.True(gate.TryAcquire(c, out _));
        Assert.False(gate.TryAcquire(d, out PreHandshakeRejection rej));
        Assert.Equal(PreHandshakeRejection.GlobalLimitExceeded, rej);

        gate.Release(a);
        // d was refused by the global cap without spending its token, so it gets in at once.
        Assert.True(gate.TryAcquire(d, out _));
        Assert.Throws<ArgumentOutOfRangeException>(() => new PreHandshakeGate(maxConcurrentPerIp: 10, maxConcurrentTotal: 5));
    }

    [Fact]
    public async Task Listener_Drops_A_Connection_That_Never_Sends_An_HTTP_Request_And_Hides_The_Server_Header()
    {
        await using var listener = new KestrelWebSocketListener(
            new WebSocketListenerOptions { BindAddresses = [IPAddress.Loopback], Port = 0, HttpRequestTimeout = TimeSpan.FromMilliseconds(400) },
            (_, _) => Task.CompletedTask);
        await listener.StartAsync(CancellationToken.None);
        IPEndPoint ep = Assert.Single(listener.ListeningEndpoints);

        // Slow-loris: connect and say nothing. Kestrel must hang up on its own.
        using var silent = new TcpClient();
        await silent.ConnectAsync(ep.Address, ep.Port);
        var buffer = new byte[256];
        int n;
        try
        {
            n = await silent.GetStream().ReadAsync(buffer).AsTask().WaitAsync(TimeSpan.FromSeconds(8));
        }
        catch (IOException)
        {
            n = 0;
        }

        Assert.True(n == 0 || System.Text.Encoding.ASCII.GetString(buffer, 0, n).StartsWith("HTTP/1.1 408", StringComparison.Ordinal));

        using var http = new HttpClient();
        using HttpResponseMessage response = await http.GetAsync($"http://{ep.Address}:{ep.Port}/ws");
        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.False(response.Headers.Contains("Server"), "the server must not announce what it is");
    }

    [Fact]
    public void Hello_Minor_Above_Int32_Is_Clamped_Not_A_FormatException()
    {
        using var small = System.Text.Json.JsonDocument.Parse("{\"minor\":3}");
        using var huge = System.Text.Json.JsonDocument.Parse("{\"minor\":4294967295}");
        Assert.Equal(3, NoiseSecureChannel.ReadMinor(small.RootElement));
        Assert.Equal(int.MaxValue, NoiseSecureChannel.ReadMinor(huge.RootElement));

        // A newer peer then negotiates down to the local minor, which is the correct outcome.
        Assert.True(FreeRein.Connectivity.Protocol.VersionNegotiator.TryNegotiate(1, 0, NoiseSecureChannel.ReadMinor(huge.RootElement), out int agreed, out _));
        Assert.Equal(1, agreed);
    }

    [Fact]
    public void Firewall_Hint_Commands_Cannot_Run_Code_Through_An_Adapter_Name()
    {
        // $( ) and a backtick expand inside double quotes; a typographic quote ends a single-quoted string; a newline starts a second command.
        const string evil = "Wi-Fi $(Start-Process calc) `whoami` \u2019; Remove-Item C:\\x '";
        var snap = Snapshot([new InterfaceProfileInfo(evil, Guid.NewGuid(), WindowsNetworkProfile.Public, Lan, Mask)], 4);

        FirewallDiagnosticReport report = new WindowsFirewallDiagnostic(new FixedFirewallProbe(snap)).Diagnose(Lan, 47321);

        const string expectedLiteral = "'Wi-Fi $(Start-Process calc) `whoami` \u2019\u2019; Remove-Item C:\\x '''";
        foreach (string? cmd in new[] { report.OptionA!.AddCommandText, report.OptionB!.AddCommandText })
        {
            Assert.DoesNotContain("\"", cmd, StringComparison.Ordinal);
            Assert.Contains(expectedLiteral, cmd, StringComparison.Ordinal);
        }

        Assert.Equal("'a'' b'", WindowsFirewallDiagnostic.QuotePowerShell("a' b"));
        Assert.Equal("'ab'", WindowsFirewallDiagnostic.QuotePowerShell("a\r\nb"));
    }

    [Fact]
    public void Firewall_Hint_Does_Not_Suggest_Marking_Private_When_Already_Private_Or_When_It_Would_Not_Help()
    {
        var privateIf = new InterfaceProfileInfo("Ethernet", Guid.NewGuid(), WindowsNetworkProfile.Private, Lan, Mask);
        FirewallDiagnosticReport alreadyPrivate = new WindowsFirewallDiagnostic(new FixedFirewallProbe(Snapshot([privateIf], 2))).Diagnose(Lan, 47321);
        Assert.Equal(FirewallDiagnosticStatus.NoAllowRule, alreadyPrivate.Status);
        Assert.Null(alreadyPrivate.OptionB);
        Assert.Contains("-Profile Private", alreadyPrivate.OptionA!.AddCommandText, StringComparison.Ordinal);

        var publicIf = new InterfaceProfileInfo("Wi-Fi", Guid.NewGuid(), WindowsNetworkProfile.Public, Lan, Mask);
        FirewallDiagnosticReport noRuleAnywhere = new WindowsFirewallDiagnostic(new FixedFirewallProbe(Snapshot([publicIf], 4))).Diagnose(Lan, 47321);
        Assert.Contains("will not open the port", noRuleAnywhere.OptionB!.Description, StringComparison.Ordinal);
        Assert.Contains("-Profile Public", noRuleAnywhere.OptionA!.AddCommandText, StringComparison.Ordinal);

        var privateRule = new FirewallRuleSnapshot("FreeRein", true, true, true, 6, "47321", 2, "*");
        FirewallDiagnosticReport ruleOnPrivate = new WindowsFirewallDiagnostic(new FixedFirewallProbe(Snapshot([publicIf], 4, privateRule))).Diagnose(Lan, 47321);
        Assert.DoesNotContain("will not open the port", ruleOnPrivate.OptionB!.Description, StringComparison.Ordinal);
    }

    [Fact]
    public void Firewall_Hint_Uses_Placeholders_Instead_Of_Guessing_An_Adapter()
    {
        var a = new InterfaceProfileInfo("Ethernet", Guid.NewGuid(), WindowsNetworkProfile.Public, IPAddress.Parse("10.1.1.5"), Mask);
        var b = new InterfaceProfileInfo("VPN", Guid.NewGuid(), WindowsNetworkProfile.Private, IPAddress.Parse("10.9.9.9"), Mask);

        // The listener address matches neither adapter, so naming one would put a wrong adapter into a command the user pastes.
        FirewallDiagnosticReport report = new WindowsFirewallDiagnostic(new FixedFirewallProbe(Snapshot([a, b], 4))).Diagnose(Lan, 47321);

        Assert.DoesNotContain("Ethernet", report.OptionA!.AddCommandText, StringComparison.Ordinal);
        Assert.DoesNotContain("VPN", report.OptionA.AddCommandText, StringComparison.Ordinal);
        Assert.Contains("<your-lan-subnet-cidr>", report.OptionA.AddCommandText, StringComparison.Ordinal);
    }

    private static FirewallEnvironmentSnapshot Snapshot(
        IReadOnlyList<InterfaceProfileInfo> interfaces,
        int activeMask,
        params FirewallRuleSnapshot[] rules) =>
        new(true, activeMask, true, true, true, interfaces, rules);

    private sealed class FixedFirewallProbe(FirewallEnvironmentSnapshot snapshot) : IFirewallEnvironmentProbe
    {
        public FirewallEnvironmentSnapshot Inspect() => snapshot;
    }
}
