using Xunit;

namespace FreeRein.Connectivity.Protocol.Tests;

public class ProtocolErrorCodeTests
{
    [Fact]
    public void EveryCode_HasAUniqueWireName_ThatRoundTrips()
    {
        var seen = new HashSet<string>(StringComparer.Ordinal);
        foreach (ProtocolErrorCode code in Enum.GetValues<ProtocolErrorCode>())
        {
            string? wire = ProtocolErrorCodeWire.ToWire(code);
            Assert.NotNull(wire);
            Assert.Matches("^[A-Z_]+$", wire);
            Assert.True(seen.Add(wire), $"duplicate {wire}");
            Assert.True(ProtocolErrorCodeWire.TryParse(wire, out ProtocolErrorCode back));
            Assert.Equal(code, back);
        }
    }

    [Fact]
    public void TheDocumentedWireNames_AreUsed()
    {
        Assert.Equal("FRAME_TOO_LARGE", ProtocolErrorCodeWire.ToWire(ProtocolErrorCode.FrameTooLarge));
        Assert.Equal("PROTOCOL_VERSION", ProtocolErrorCodeWire.ToWire(ProtocolErrorCode.ProtocolVersion));
        Assert.Equal("UNSUPPORTED_KIND", ProtocolErrorCodeWire.ToWire(ProtocolErrorCode.UnsupportedKind));
        Assert.Equal("DECRYPT_FAILED", ProtocolErrorCodeWire.ToWire(ProtocolErrorCode.DecryptFailed));
        Assert.Equal("SUPERSEDED", ProtocolErrorCodeWire.ToWire(ProtocolErrorCode.Superseded));
        Assert.Equal("RESUME_GAP", ProtocolErrorCodeWire.ToWire(ProtocolErrorCode.ResumeGap));
        Assert.Equal("BACKPRESSURE_TIMEOUT", ProtocolErrorCodeWire.ToWire(ProtocolErrorCode.BackpressureTimeout));
    }

    [Fact]
    public void UnknownOrMalformedNames_DoNotParse()
    {
        Assert.False(ProtocolErrorCodeWire.TryParse("SOMETHING_NEW", out _));
        Assert.False(ProtocolErrorCodeWire.TryParse("frame_too_large", out _));
        Assert.False(ProtocolErrorCodeWire.TryParse(null, out _));
        Assert.False(ProtocolErrorCodeWire.TryParse("", out _));
        Assert.Null(ProtocolErrorCodeWire.ToWire((ProtocolErrorCode)999));
    }
}
