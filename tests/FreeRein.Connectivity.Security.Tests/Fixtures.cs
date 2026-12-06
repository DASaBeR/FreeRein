using System.Text.Json;

namespace FreeRein.Connectivity.Security.Tests;

internal static class Fixtures
{
    private static readonly Lazy<JsonElement> OfficialLazy = new(() => Load("official", "noise-official-vectors.json"));
    private static readonly Lazy<JsonElement> InteropLazy = new(() => Load("noise-interop-v1.json"));

    public static JsonElement Official => OfficialLazy.Value;

    public static JsonElement Interop => InteropLazy.Value;

    private static JsonElement Load(params string[] parts)
    {
        string path = Path.Combine([AppContext.BaseDirectory, "interop", .. parts]);
        using JsonDocument doc = JsonDocument.Parse(File.ReadAllBytes(path));
        return doc.RootElement.Clone();
    }
}
