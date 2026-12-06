using Xunit;

namespace FreeRein.Connectivity.Protocol.Tests;

public class DiagnosticMessagesTests
{
    [Fact]
    public void EveryDiagnosticCode_HasAUserMessage_WithoutInternals()
    {
        foreach (DiagnosticCode code in Enum.GetValues<DiagnosticCode>())
        {
            string message = DiagnosticMessages.UserMessage(code);
            Assert.False(string.IsNullOrWhiteSpace(message));
            // No addresses, ports, stack traces or key material in user-facing text.
            Assert.DoesNotMatch(@"\d+\.\d+\.\d+\.\d+|:\d{2,5}\b|Exception|0x[0-9a-fA-F]+", message);
        }

        Assert.Throws<ArgumentOutOfRangeException>(() => DiagnosticMessages.UserMessage((DiagnosticCode)999));
    }

    [Fact]
    public void FirewallMessage_MatchesTheProtocolDocument()
    {
        Assert.Equal("Connection refused. The Windows Firewall may be blocking FreeRein.", DiagnosticMessages.UserMessage(DiagnosticCode.FirewallSuspected));
        Assert.Equal("Your PC didn't respond. Check that it's on and FreeRein is running.", DiagnosticMessages.UserMessage(DiagnosticCode.ConnectTimeout));
    }

    [Theory]
    [InlineData(ProtocolErrorCode.NoRoute, DiagnosticCode.NoRoute)]
    [InlineData(ProtocolErrorCode.RateLimited, DiagnosticCode.RateLimited)]
    [InlineData(ProtocolErrorCode.DecryptFailed, DiagnosticCode.DecryptFailed)]
    [InlineData(ProtocolErrorCode.AuthFailed, DiagnosticCode.AuthFailed)]
    [InlineData(ProtocolErrorCode.ProtocolVersion, DiagnosticCode.ProtocolVersion)]
    [InlineData(ProtocolErrorCode.DeviceRevoked, DiagnosticCode.DeviceRevoked)]
    [InlineData(ProtocolErrorCode.PairingExpired, DiagnosticCode.PairingExpired)]
    public void WireErrors_MapToUserDiagnostics(ProtocolErrorCode wire, DiagnosticCode expected)
    {
        Assert.Equal(expected, DiagnosticMessages.FromProtocolError(wire));
    }

    [Fact]
    public void WireErrorsWithoutAUserHint_MapToNull()
    {
        Assert.Null(DiagnosticMessages.FromProtocolError(ProtocolErrorCode.MalformedFrame));
        Assert.Null(DiagnosticMessages.FromProtocolError(ProtocolErrorCode.Superseded));
    }
}
