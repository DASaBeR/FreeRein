using Xunit;

namespace FreeRein.Connectivity.Protocol.Tests;

public class VersionNegotiatorTests
{
    [Theory]
    [InlineData(3, 1, 3, 3)]
    [InlineData(3, 1, 2, 2)]
    [InlineData(3, 1, 1, 1)]
    [InlineData(3, 1, 7, 3)]
    [InlineData(0, 0, 0, 0)]
    public void Agrees_OnTheLowerOfBothMinors(int local, int minimum, int remote, int expected)
    {
        Assert.True(VersionNegotiator.TryNegotiate(local, minimum, remote, out int agreed, out _));
        Assert.Equal(expected, agreed);
    }

    [Fact]
    public void RefusesAPeerBelowTheConfiguredMinimum_WithoutSilentDowngrade()
    {
        Assert.False(VersionNegotiator.TryNegotiate(3, 2, 1, out int agreed, out ProtocolError error));
        Assert.Equal(ProtocolErrorCode.ProtocolVersion, error.Code);
        Assert.Equal(0, agreed);
    }

    [Fact]
    public void RefusesNegativeRemoteMinor()
    {
        Assert.False(VersionNegotiator.TryNegotiate(3, 0, -1, out _, out ProtocolError error));
        Assert.Equal(ProtocolErrorCode.InvalidMessage, error.Code);
    }

    [Fact]
    public void RejectsAnInconsistentLocalConfiguration()
    {
        Assert.Throws<ArgumentOutOfRangeException>(() => VersionNegotiator.TryNegotiate(1, 2, 1, out _, out _));
        Assert.Throws<ArgumentOutOfRangeException>(() => VersionNegotiator.TryNegotiate(-1, 0, 1, out _, out _));
    }

    [Fact]
    public void OnlyMajorOneIsSupported()
    {
        Assert.True(VersionNegotiator.IsSupportedMajor(1));
        Assert.False(VersionNegotiator.IsSupportedMajor(0));
        Assert.False(VersionNegotiator.IsSupportedMajor(2));
        Assert.Equal(1, ProtocolConstants.MajorVersion);
    }
}
