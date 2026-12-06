using FreeRein.Connectivity.Protocol;
using Xunit;

namespace FreeRein.Connectivity.Protocol.Tests;

public class SchemaLimitsTests
{
    [Fact]
    public void Limits_AreTheDocumentedValues()
    {
        SchemaLimits limits = MessageSchema.Default.Limits;
        Assert.Equal(32768, limits.MaxStringBytes);
        Assert.Equal(1024, limits.MaxObjectProperties);
        Assert.Equal(256, limits.MaxPropertyNameBytes);
        Assert.Equal(16, limits.MaxJsonDepth);
        Assert.Equal(256, limits.MaxArrayItems);
        Assert.Equal(65535 - 16, ProtocolConstants.MaxInnerMessageBytes);
    }
}
