using System.Reflection;
using System.Text.Json;

namespace FreeRein.Connectivity.Protocol;

/// <summary>Allowed direction of a message kind.</summary>
public enum KindDirection
{
    /// <summary>Either device may send it.</summary>
    Both = 0,

    /// <summary>Sent by the Mobile, received by the PC.</summary>
    MobileToPc = 1,

    /// <summary>Sent by the PC, received by the Mobile.</summary>
    PcToMobile = 2,
}

/// <summary>Type of a body field in the schema.</summary>
public enum FieldType
{
    /// <summary>Integer 0..2^53-1.</summary>
    UnsignedInteger,

    /// <summary>UTF-8 string with a byte-length cap.</summary>
    Text,

    /// <summary>JSON true or false.</summary>
    Flag,

    /// <summary>String from a fixed set.</summary>
    Enum,

    /// <summary>JSON object (contents are only subject to the generic limits).</summary>
    JsonObject,

    /// <summary>JSON array (items are only subject to the generic limits).</summary>
    JsonArray,

    /// <summary>Array of strings with per-item cap.</summary>
    TextArray,
}

/// <summary>One declared body field.</summary>
public sealed record FieldSpec(string Name, FieldType Type, bool Required, int? MaxStringBytes, int? MaxItems, IReadOnlyList<string>? Values);

/// <summary>Schema of one message kind.</summary>
public sealed record KindSpec(string Kind, KindDirection Direction, bool Specified, IReadOnlyList<FieldSpec> Fields);

/// <summary>Global limits of the inner message schema.</summary>
public sealed record SchemaLimits(
    long MaxSafeInteger,
    int MaxKindLength,
    int MaxCorrLength,
    int MaxStringBytes,
    int MaxPropertyNameBytes,
    int MaxObjectProperties,
    int MaxJsonDepth,
    int MaxArrayItems);

/// <summary>
/// The v1 inner message schema, loaded from <c>schema/inner-message-v1.json</c> (embedded resource). The same file is used by the
/// TypeScript package, so the kind allowlist and body rules cannot drift between the two implementations.
/// </summary>
public sealed class MessageSchema
{
    private const string ResourceName = "inner-message-v1.json";
    private static readonly Lazy<MessageSchema> DefaultSchema = new(() => LoadEmbedded());

    private readonly Dictionary<string, KindSpec> _kinds;

    private MessageSchema(SchemaLimits limits, Dictionary<string, KindSpec> kinds)
    {
        Limits = limits;
        _kinds = kinds;
    }

    /// <summary>The embedded v1 schema.</summary>
    public static MessageSchema Default => DefaultSchema.Value;

    /// <summary>Global limits.</summary>
    public SchemaLimits Limits { get; }

    /// <summary>All allowlisted kind names.</summary>
    public IReadOnlyCollection<string> KindNames => _kinds.Keys;

    /// <summary>Looks up a kind by exact, case-sensitive name.</summary>
    public bool TryGetKind(string? kind, out KindSpec spec)
    {
        if (kind is not null && _kinds.TryGetValue(kind, out KindSpec? found))
        {
            spec = found;
            return true;
        }

        spec = null!;
        return false;
    }

    /// <summary>Parses a schema document. Throws <see cref="InvalidDataException"/> if the document is malformed.</summary>
    public static MessageSchema Parse(ReadOnlySpan<byte> json)
    {
        using JsonDocument doc = JsonDocument.Parse(json.ToArray());
        JsonElement root = doc.RootElement;
        JsonElement lim = root.GetProperty("limits");
        var limits = new SchemaLimits(
            lim.GetProperty("maxSafeInteger").GetInt64(),
            lim.GetProperty("maxKindLength").GetInt32(),
            lim.GetProperty("maxCorrLength").GetInt32(),
            lim.GetProperty("maxStringBytes").GetInt32(),
            lim.GetProperty("maxPropertyNameBytes").GetInt32(),
            lim.GetProperty("maxObjectProperties").GetInt32(),
            lim.GetProperty("maxJsonDepth").GetInt32(),
            lim.GetProperty("maxArrayItems").GetInt32());

        var kinds = new Dictionary<string, KindSpec>(StringComparer.Ordinal);
        foreach (JsonProperty k in root.GetProperty("kinds").EnumerateObject())
        {
            KindDirection direction = k.Value.GetProperty("direction").GetString() switch
            {
                "both" => KindDirection.Both,
                "m2p" => KindDirection.MobileToPc,
                "p2m" => KindDirection.PcToMobile,
                _ => throw new InvalidDataException($"kind {k.Name}: unknown direction"),
            };

            var fields = new List<FieldSpec>();
            foreach (JsonProperty f in k.Value.GetProperty("body").EnumerateObject())
            {
                FieldType type = f.Value.GetProperty("type").GetString() switch
                {
                    "uint" => FieldType.UnsignedInteger,
                    "string" => FieldType.Text,
                    "bool" => FieldType.Flag,
                    "enum" => FieldType.Enum,
                    "object" => FieldType.JsonObject,
                    "array" => FieldType.JsonArray,
                    "stringArray" => FieldType.TextArray,
                    _ => throw new InvalidDataException($"kind {k.Name}.{f.Name}: unknown type"),
                };

                List<string>? values = null;
                if (f.Value.TryGetProperty("values", out JsonElement vs))
                {
                    values = [.. vs.EnumerateArray().Select(v => v.GetString() ?? throw new InvalidDataException("null enum value"))];
                }

                fields.Add(new FieldSpec(
                    f.Name,
                    type,
                    f.Value.TryGetProperty("required", out JsonElement req) && req.GetBoolean(),
                    f.Value.TryGetProperty("maxStringBytes", out JsonElement ms) ? ms.GetInt32() : null,
                    f.Value.TryGetProperty("maxItems", out JsonElement mi) ? mi.GetInt32() : null,
                    values));
            }

            kinds.Add(k.Name, new KindSpec(k.Name, direction, k.Value.GetProperty("specified").GetBoolean(), fields));
        }

        return new MessageSchema(limits, kinds);
    }

    private static MessageSchema LoadEmbedded()
    {
        Assembly assembly = typeof(MessageSchema).Assembly;
        using Stream stream = assembly.GetManifestResourceStream(ResourceName)
            ?? throw new InvalidDataException("embedded schema resource is missing");
        using var ms = new MemoryStream();
        stream.CopyTo(ms);
        return Parse(ms.ToArray());
    }
}
