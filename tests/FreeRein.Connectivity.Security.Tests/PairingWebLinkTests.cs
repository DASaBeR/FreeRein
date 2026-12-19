using System.Security.Cryptography;
using Xunit;

namespace FreeRein.Connectivity.Security.Tests;

/// <summary>Remote access plan 11: the https form of the pairing QR that opens the browser app.</summary>
public sealed class PairingWebLinkTests
{
    [Theory]
    [InlineData("wss://relay.example.com/ws", "https://relay.example.com/pair#")]
    [InlineData("wss://Relay.Example.com:8443/ws", "https://relay.example.com:8443/pair#")]
    [InlineData("wss://203.0.113.7:443/ws", "https://203.0.113.7/pair#")]
    public void ToWebLink_MovesThePayloadIntoTheFragment(string relayUrl, string expectedPrefix)
    {
        using var pc = DeviceIdentity.Generate();
        using var payload = new PairingQrPayload(
            1, pc.DeviceId, pc.StaticPublicKey.Span, pc.SigningPublicKey.Span, RandomNumberGenerator.GetBytes(32),
            DateTimeOffset.UtcNow.AddSeconds(120).ToUnixTimeSeconds(), relayUrl: relayUrl, rendezvousId: "rv-1");
        string qr = PairingUri.Encode(payload);

        string web = PairingUri.ToWebLink(qr, relayUrl);
        Assert.StartsWith(expectedPrefix, web, StringComparison.Ordinal);
        Assert.Equal(qr["freerein://pair?".Length..], web[expectedPrefix.Length..]);
        Assert.DoesNotContain("?", web[..web.IndexOf('#', StringComparison.Ordinal)], StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("https://relay.example.com/ws")]
    [InlineData("ws://relay.example.com/ws")]
    [InlineData("wss://user@relay.example.com/ws")]
    [InlineData("wss://[2001:db8::1]/ws")]
    [InlineData("not a url")]
    public void ToWebLink_RejectsUnsuitableRelayUrls(string relayUrl)
    {
        Assert.Throws<ArgumentException>(() => PairingUri.ToWebLink("freerein://pair?v=1", relayUrl));
    }

    [Fact]
    public void ToWebLink_RejectsNonPairingInput()
    {
        Assert.Throws<ArgumentException>(() => PairingUri.ToWebLink("https://evil.test/pair#v=1", "wss://r.test/ws"));
        Assert.Throws<ArgumentException>(() => PairingUri.ToWebLink("freerein://pair?", "wss://r.test/ws"));
    }
}
