using System.Security.Cryptography;
using FreeRein.Connectivity.Security;
using Xunit;

namespace FreeRein.Connectivity.Security.Tests;

/// <summary><c>freerein+server://</c> enrollment links (remote access plan 10A).</summary>
public sealed class EnrollmentLinkTests
{
    private static readonly string Token = Base64Url.Encode(RandomNumberGenerator.GetBytes(32));
    private static readonly string Pin = "sha256/" + Convert.ToBase64String(RandomNumberGenerator.GetBytes(32));

    [Theory]
    [InlineData("wss://relay.example.com/ws", "relay.example.com")]
    [InlineData("wss://relay.example.com:8443/ws", "relay.example.com:8443")]
    [InlineData("wss://203.0.113.7/ws", "203.0.113.7")]
    [InlineData("wss://[2001:db8::1]:9443/ws", "[2001:db8::1]:9443")]
    public void Build_Then_TryParse_RoundTrips(string relayUrl, string expectedAuthority)
    {
        string link = EnrollmentLink.Build(relayUrl, Token, Pin);

        Assert.StartsWith($"freerein+server://{expectedAuthority}/?v=1&", link, StringComparison.Ordinal);
        Assert.True(EnrollmentLink.TryParse(link, out ServerEnrollment? parsed, out string? error), error);
        Assert.Equal(relayUrl, parsed!.RelayUrl);
        Assert.Equal(Token, parsed.InviteToken);
        Assert.Equal(Pin, parsed.SpkiPin);
    }

    [Fact]
    public void Pin_IsOptional_AndSurroundingWhitespaceIsIgnored()
    {
        string link = EnrollmentLink.Build("wss://relay.example.com/ws", Token);

        Assert.True(EnrollmentLink.TryParse("  " + link + "\n", out ServerEnrollment? parsed, out _));
        Assert.Null(parsed!.SpkiPin);
    }

    [Fact]
    public void ToString_NeverContainsTheInvite()
    {
        Assert.True(EnrollmentLink.TryParse(EnrollmentLink.Build("wss://r.example/ws", Token, Pin), out ServerEnrollment? parsed, out _));
        Assert.DoesNotContain(Token, parsed!.ToString(), StringComparison.Ordinal);
    }

    public static TheoryData<string, string> MalformedLinks()
    {
        string url = Uri.EscapeDataString("wss://relay.example.com/ws");
        string pin = Uri.EscapeDataString(Pin);
        return new TheoryData<string, string>
        {
            { $"https://relay.example.com/?v=1&url={url}&invite={Token}", "wrong scheme" },
            { $"freerein://relay.example.com/?v=1&url={url}&invite={Token}", "pairing scheme, not server" },
            { $"freerein+server://relay.example.com/?url={url}&invite={Token}", "missing version" },
            { $"freerein+server://relay.example.com/?v=2&url={url}&invite={Token}", "unknown version" },
            { $"freerein+server://relay.example.com/?v=x&url={url}&invite={Token}", "non-numeric version" },
            { $"freerein+server://relay.example.com/?v=1&invite={Token}", "missing url" },
            { $"freerein+server://relay.example.com/?v=1&url={url}", "missing invite" },
            { $"freerein+server://relay.example.com/?v=1&url={Uri.EscapeDataString("ws://relay.example.com/ws")}&invite={Token}", "plain ws" },
            { $"freerein+server://relay.example.com/?v=1&url={Uri.EscapeDataString("https://relay.example.com/ws")}&invite={Token}", "https url" },
            { $"freerein+server://relay.example.com/?v=1&url={Uri.EscapeDataString("wss://u:p@relay.example.com/ws")}&invite={Token}", "credentials in url" },
            { $"freerein+server://relay.example.com/?v=1&url={Uri.EscapeDataString("wss://relay.example.com/ws?x=1")}&invite={Token}", "query in url" },
            { $"freerein+server://evil.example.com/?v=1&url={url}&invite={Token}", "authority mismatch" },
            { $"freerein+server://relay.example.com:444/?v=1&url={url}&invite={Token}", "port mismatch" },
            { $"freerein+server://relay.example.com/?v=1&url={url}&invite=", "empty invite" },
            { $"freerein+server://relay.example.com/?v=1&url={url}&invite=abc", "short invite" },
            { $"freerein+server://relay.example.com/?v=1&url={url}&invite={Token}=", "padded invite" },
            { $"freerein+server://relay.example.com/?v=1&url={url}&invite={Token}&pin=sha256%2Fabc", "short pin" },
            { $"freerein+server://relay.example.com/?v=1&url={url}&invite={Token}&pin={pin.Replace("sha256", "sha1", StringComparison.Ordinal)}", "wrong pin hash" },
            { $"freerein+server://relay.example.com/?v=1&url={url}&invite={Token}&invite={Token}", "duplicate invite" },
            { $"freerein+server://relay.example.com/?v=1&v=1&url={url}&invite={Token}", "duplicate version" },
            { $"freerein+server://relay.example.com/?v=1&url={url}&invite={Token}&extra=1", "unknown parameter" },
            { $"freerein+server://relay.example.com/?v=1&url={url}&&invite={Token}", "empty parameter" },
            { $"freerein+server://relay.example.com?v=1&url={url}&invite={Token}", "missing slash before query" },
            { $"freerein+server://relay.example.com/?v=1&url=%E0%A4%A&invite={Token}", "bad percent-encoding" },
            { "freerein+server://relay.example.com/?v=1&url=" + new string('a', 1100), "too long" },
            { string.Empty, "empty" },
        };
    }

    [Theory]
    [MemberData(nameof(MalformedLinks))]
    public void TryParse_RejectsMalformed(string link, string reason)
    {
        Assert.False(EnrollmentLink.TryParse(link, out ServerEnrollment? parsed, out string? error), reason);
        Assert.Null(parsed);
        Assert.False(string.IsNullOrEmpty(error));
        Assert.DoesNotContain(Token, error, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("ws://relay.example.com/ws")]
    [InlineData("relay.example.com")]
    [InlineData("wss://relay.example.com/ws#frag")]
    public void Build_RejectsInvalidRelayUrl(string relayUrl) =>
        Assert.Throws<ArgumentException>(() => EnrollmentLink.Build(relayUrl, Token));

    [Fact]
    public void Build_RejectsInvalidTokenOrPin()
    {
        Assert.Throws<ArgumentException>(() => EnrollmentLink.Build("wss://r.example/ws", "not-a-token"));
        Assert.Throws<ArgumentException>(() => EnrollmentLink.Build("wss://r.example/ws", Token, "sha256/nope"));
    }

    [Theory]
    [InlineData("sha256/AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=", true)]
    [InlineData("sha256/AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", false)]
    [InlineData("SHA256/AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=", false)]
    [InlineData("sha256/AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==", false)]
    [InlineData(null, false)]
    public void IsValidSpkiPin_MatchesAndroidFormat(string? pin, bool expected) =>
        Assert.Equal(expected, EnrollmentLink.IsValidSpkiPin(pin));
}
