using System.Security.Cryptography;
using FreeRein.Connectivity.Protocol;
using Xunit;

namespace FreeRein.Connectivity.Security.Tests;

/// <summary>Remote access plan 10B: the pairing QR's relay certificate pin (<c>rp</c>) and phone invite (<c>ri</c>).</summary>
public sealed class PairingUriRelayFieldsTests
{
    private const string Relay = "wss://203.0.113.7:8443/ws";
    private const string Rv = "rv-abc_123";
    private static readonly DateTimeOffset Now = new(2026, 12, 17, 12, 0, 0, TimeSpan.Zero);
    private static readonly string Pin = "sha256/" + Convert.ToBase64String(SHA256.HashData("relay"u8));
    private static readonly string Invite = Base64Url.Encode(RandomNumberGenerator.GetBytes(32));

    [Fact]
    public void RoundTrip_CarriesPinAndInvite_AndRedactsInvite()
    {
        using var pc = DeviceIdentity.Generate();
        using PairingQrPayload payload = Create(pc, Relay, Rv, Pin, Invite, lan: ["192.168.1.10:47321", "[fe80::1]:47321"]);

        string uri = PairingUri.Encode(payload);
        Assert.Contains("&rp=sha256%2F", uri, StringComparison.Ordinal);
        Assert.Contains("&ri=" + Invite, uri, StringComparison.Ordinal);

        Assert.True(PairingUri.TryParse(uri, new FixedClock(Now), out PairingQrPayload? parsed, out _));
        using (parsed!)
        {
            Assert.Equal(Relay, parsed!.RelayUrl);
            Assert.Equal(Rv, parsed.RendezvousId);
            Assert.Equal(Pin, parsed.RelaySpkiPin);
            Assert.Equal(Invite, parsed.RelayInvite);
            Assert.DoesNotContain(Invite, parsed.ToString(), StringComparison.Ordinal);
        }

        Assert.DoesNotContain(Invite, payload.ToString(), StringComparison.Ordinal);
    }

    [Fact]
    public void RoundTrip_WithoutPinOrInvite_StaysCompatible()
    {
        using var pc = DeviceIdentity.Generate();
        using PairingQrPayload payload = Create(pc, Relay, Rv, pin: null, invite: null);
        string uri = PairingUri.Encode(payload);
        Assert.DoesNotContain("&rp=", uri, StringComparison.Ordinal);
        Assert.DoesNotContain("&ri=", uri, StringComparison.Ordinal);

        Assert.True(PairingUri.TryParse(uri, new FixedClock(Now), out PairingQrPayload? parsed, out _));
        using (parsed!)
        {
            Assert.Null(parsed!.RelaySpkiPin);
            Assert.Null(parsed.RelayInvite);
        }
    }

    [Fact]
    public void Constructor_RejectsPinOrInviteWithoutRelay_AndMalformedValues()
    {
        using var pc = DeviceIdentity.Generate();
        Assert.Throws<ArgumentException>(() => Create(pc, null, null, Pin, null));
        Assert.Throws<ArgumentException>(() => Create(pc, null, null, null, Invite));
        Assert.Throws<ArgumentException>(() => Create(pc, Relay, Rv, "sha1/abc", null));
        Assert.Throws<ArgumentException>(() => Create(pc, Relay, Rv, null, "too-short"));
        Assert.Throws<ArgumentException>(() => Create(pc, Relay, Rv, null, Base64Url.Encode(new byte[31])));
    }

    [Fact]
    public void TryParse_RejectsPinOrInviteWithoutRelay_MalformedAndDuplicate()
    {
        using var pc = DeviceIdentity.Generate();
        var clock = new FixedClock(Now);
        using PairingQrPayload lanOnly = Create(pc, null, null, null, null, lan: ["192.168.1.10:47321"]);
        string lanUri = PairingUri.Encode(lanOnly);
        string encodedPin = Uri.EscapeDataString(Pin);

        Assert.False(PairingUri.TryParse(lanUri + "&rp=" + encodedPin, clock, out _, out ProtocolError e1));
        Assert.Equal(ProtocolErrorCode.MalformedFrame, e1.Code);
        Assert.False(PairingUri.TryParse(lanUri + "&ri=" + Invite, clock, out _, out _));

        using PairingQrPayload relayOnly = Create(pc, Relay, Rv, null, null);
        string relayUri = PairingUri.Encode(relayOnly);
        Assert.True(PairingUri.TryParse(relayUri + "&rp=" + encodedPin + "&ri=" + Invite, clock, out PairingQrPayload? ok, out _));
        ok!.Dispose();

        Assert.False(PairingUri.TryParse(relayUri + "&rp=sha256%2Fnot-a-hash", clock, out _, out _));
        Assert.False(PairingUri.TryParse(relayUri + "&rp=%ZZ", clock, out _, out _));
        Assert.False(PairingUri.TryParse(relayUri + "&ri=AAAA", clock, out _, out _));
        Assert.False(PairingUri.TryParse(relayUri + "&ri=" + Invite + "&ri=" + Invite, clock, out _, out _));
        Assert.False(PairingUri.TryParse(relayUri + "&rp=" + encodedPin + "&rp=" + encodedPin, clock, out _, out _));
    }

    private static PairingQrPayload Create(
        DeviceIdentity pc,
        string? relay,
        string? rv,
        string? pin,
        string? invite,
        IReadOnlyList<string>? lan = null) =>
        new(
            1,
            pc.DeviceId,
            pc.StaticPublicKey.Span,
            pc.SigningPublicKey.Span,
            RandomNumberGenerator.GetBytes(32),
            Now.AddSeconds(120).ToUnixTimeSeconds(),
            lan,
            relay,
            rv,
            pin,
            invite);

    private sealed class FixedClock(DateTimeOffset now) : TimeProvider
    {
        public override DateTimeOffset GetUtcNow() => now;
    }
}
