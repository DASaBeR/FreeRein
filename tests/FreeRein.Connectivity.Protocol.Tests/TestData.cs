using System.Text.Json;

namespace FreeRein.Connectivity.Protocol.Tests;

/// <summary>Loads the shared vectors (tests/vectors/frame-vectors-v1.json), which the TypeScript package also checks.</summary>
internal static class TestData
{
    private static readonly Lazy<JsonElement> VectorsLazy = new(() =>
    {
        string path = Path.Combine(AppContext.BaseDirectory, "vectors", "frame-vectors-v1.json");
        using JsonDocument doc = JsonDocument.Parse(File.ReadAllBytes(path));
        return doc.RootElement.Clone();
    });

    public static JsonElement Vectors => VectorsLazy.Value;

    public static byte[] FromHex(string hex) => Convert.FromHexString(hex);

    public static ProtocolErrorCode CodeFromWire(string wire) =>
        ProtocolErrorCodeWire.TryParse(wire, out ProtocolErrorCode code)
            ? code
            : throw new InvalidDataException($"unknown error code in vectors: {wire}");

    public static PeerRole Role(string role) => role switch
    {
        "pc" => PeerRole.Pc,
        "mobile" => PeerRole.Mobile,
        _ => throw new InvalidDataException($"unknown role {role}"),
    };

    public static byte[] Utf8(string s) => System.Text.Encoding.UTF8.GetBytes(s);

    public static OuterHeader DataHeader(string? dst = null, string? src = null) =>
        new() { Type = FrameType.Data, Dst = dst, Src = src, Channel = "chan-1", Id = "AAAAAAAAAAAAAAAA" };
}
