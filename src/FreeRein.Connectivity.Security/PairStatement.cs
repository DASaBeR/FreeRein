using System.Globalization;
using System.Text;
using System.Text.Json;
using FreeRein.Connectivity.Protocol;

namespace FreeRein.Connectivity.Security;

/// <summary>
/// Mutual pairing statement signed by both devices during pairing (pairing doc section 3.4).
/// Canonical JSON: <c>{"v":1,"a":"...","b":"...","hh":"...","iat":1234567890}</c>.
/// Signature input: <c>ASCII("FreeRein-Pair/1") || canonical_json(PairStatement)</c>.
/// </summary>
public sealed record PairStatement
{
    /// <summary>Creates a validated pair statement.</summary>
    public PairStatement(int version, string deviceA, string deviceB, ReadOnlyMemory<byte> handshakeHash, long issuedAtUnixSeconds)
    {
        if (version != ProtocolConstants.MajorVersion)
        {
            throw new ArgumentOutOfRangeException(nameof(version), "Only PairStatement version 1 is supported.");
        }

        if (!IsValidDeviceId(deviceA))
        {
            throw new ArgumentException("Invalid device A ID.", nameof(deviceA));
        }

        if (!IsValidDeviceId(deviceB))
        {
            throw new ArgumentException("Invalid device B ID.", nameof(deviceB));
        }

        if (handshakeHash.Length != 32)
        {
            throw new ArgumentException("Handshake hash must be 32 bytes.", nameof(handshakeHash));
        }

        if (issuedAtUnixSeconds < 0)
        {
            throw new ArgumentOutOfRangeException(nameof(issuedAtUnixSeconds), "iat must be non-negative.");
        }

        Version = version;
        DeviceA = deviceA;
        DeviceB = deviceB;
        HandshakeHash = handshakeHash.ToArray();
        IssuedAtUnixSeconds = issuedAtUnixSeconds;
    }

    /// <summary>Statement version (1).</summary>
    public int Version { get; }

    /// <summary>Device A ID (PC device ID in pairing).</summary>
    public string DeviceA { get; }

    /// <summary>Device B ID (Mobile device ID in pairing).</summary>
    public string DeviceB { get; }

    /// <summary>The 32-byte Noise handshake hash.</summary>
    public ReadOnlyMemory<byte> HandshakeHash { get; }

    /// <summary>Issued-at timestamp in Unix seconds.</summary>
    public long IssuedAtUnixSeconds { get; }

    private static bool IsValidDeviceId(string id)
    {
        if (string.IsNullOrEmpty(id) || id.Length > 64)
        {
            return false;
        }

        foreach (char c in id)
        {
            if (c is not ((>= 'A' and <= 'Z') or (>= '0' and <= '9')))
            {
                return false;
            }
        }

        return true;
    }
}

/// <summary>A <see cref="PairStatement"/> together with its 64-byte Ed25519 signature.</summary>
public sealed record SignedPairStatement(PairStatement Statement, ReadOnlyMemory<byte> Signature);

/// <summary>
/// Canonical encoder, signer, verifier, and <c>pair.confirm</c> JSON codec for <see cref="PairStatement"/>.
/// </summary>
public static class PairStatementCodec
{
    private static readonly byte[] SignDomain = Encoding.ASCII.GetBytes("FreeRein-Pair/1");

    /// <summary>Encodes <paramref name="statement"/> as canonical UTF-8/ASCII JSON with fixed key order <c>v,a,b,hh,iat</c>.</summary>
    public static byte[] EncodeCanonical(PairStatement statement)
    {
        ArgumentNullException.ThrowIfNull(statement);
        string hh = Base64Url.Encode(statement.HandshakeHash.Span);
        string json = string.Create(
            CultureInfo.InvariantCulture,
            $"{{\"v\":{statement.Version},\"a\":\"{statement.DeviceA}\",\"b\":\"{statement.DeviceB}\",\"hh\":\"{hh}\",\"iat\":{statement.IssuedAtUnixSeconds}}}");
        return Encoding.ASCII.GetBytes(json);
    }

    /// <summary>Signs <paramref name="statement"/> with <paramref name="identity"/>'s Ed25519 key.</summary>
    public static SignedPairStatement Sign(IDeviceIdentity identity, PairStatement statement)
    {
        ArgumentNullException.ThrowIfNull(identity);
        ArgumentNullException.ThrowIfNull(statement);
        byte[] input = BuildSigningInput(statement);
        byte[] sig = identity.Sign(input);
        return new SignedPairStatement(statement, sig);
    }

    /// <summary>Verifies a <see cref="SignedPairStatement"/> against <paramref name="signingPublicKey"/>.</summary>
    public static bool Verify(ReadOnlySpan<byte> signingPublicKey, SignedPairStatement signedStatement)
    {
        ArgumentNullException.ThrowIfNull(signedStatement);
        if (signingPublicKey.Length != 32 || signedStatement.Signature.Length != 64)
        {
            return false;
        }

        byte[] input = BuildSigningInput(signedStatement.Statement);
        return DeviceIdentity.Verify(signingPublicKey, input, signedStatement.Signature.Span);
    }

    /// <summary>Creates the JSON body for a <c>pair.confirm</c> inner message.</summary>
    public static JsonElement ToConfirmBody(SignedPairStatement signedStatement)
    {
        ArgumentNullException.ThrowIfNull(signedStatement);
        string hh = Base64Url.Encode(signedStatement.Statement.HandshakeHash.Span);
        string sig = Base64Url.Encode(signedStatement.Signature.Span);
        string json = string.Create(
            CultureInfo.InvariantCulture,
            $"{{\"statement\":{{\"v\":{signedStatement.Statement.Version},\"a\":\"{signedStatement.Statement.DeviceA}\",\"b\":\"{signedStatement.Statement.DeviceB}\",\"hh\":\"{hh}\",\"iat\":{signedStatement.Statement.IssuedAtUnixSeconds}}},\"sig\":\"{sig}\"}}");
        using var doc = JsonDocument.Parse(json);
        return doc.RootElement.Clone();
    }

    /// <summary>Strictly parses a <c>pair.confirm</c> inner message body.</summary>
    public static bool TryParseConfirmBody(JsonElement body, out SignedPairStatement? signedStatement, out ProtocolError error)
    {
        signedStatement = null;
        if (body.ValueKind != JsonValueKind.Object ||
            !body.TryGetProperty("statement", out JsonElement stmtEl) || stmtEl.ValueKind != JsonValueKind.Object ||
            !body.TryGetProperty("sig", out JsonElement sigEl) || sigEl.ValueKind != JsonValueKind.String)
        {
            error = new ProtocolError(ProtocolErrorCode.InvalidMessage, "invalid pair.confirm body");
            return false;
        }

        if (!stmtEl.TryGetProperty("v", out JsonElement vEl) || !vEl.TryGetInt32(out int v) || v != ProtocolConstants.MajorVersion ||
            !stmtEl.TryGetProperty("a", out JsonElement aEl) || aEl.ValueKind != JsonValueKind.String ||
            !stmtEl.TryGetProperty("b", out JsonElement bEl) || bEl.ValueKind != JsonValueKind.String ||
            !stmtEl.TryGetProperty("hh", out JsonElement hhEl) || hhEl.ValueKind != JsonValueKind.String ||
            !stmtEl.TryGetProperty("iat", out JsonElement iatEl) || !iatEl.TryGetInt64(out long iat) || iat < 0)
        {
            error = new ProtocolError(ProtocolErrorCode.InvalidMessage, "invalid pair statement fields");
            return false;
        }

        if (!Base64Url.TryDecode(hhEl.GetString(), 32, out byte[]? hh) ||
            !Base64Url.TryDecode(sigEl.GetString(), 64, out byte[]? sig))
        {
            error = new ProtocolError(ProtocolErrorCode.InvalidMessage, "invalid base64url in pair.confirm");
            return false;
        }

        try
        {
            var statement = new PairStatement(v, aEl.GetString()!, bEl.GetString()!, hh, iat);
            signedStatement = new SignedPairStatement(statement, sig);
            error = default;
            return true;
        }
        catch (ArgumentException)
        {
            error = new ProtocolError(ProtocolErrorCode.InvalidMessage, "invalid pair statement values");
            return false;
        }
    }

    private static byte[] BuildSigningInput(PairStatement statement)
    {
        byte[] canonical = EncodeCanonical(statement);
        byte[] input = new byte[SignDomain.Length + canonical.Length];
        SignDomain.CopyTo(input, 0);
        canonical.CopyTo(input, SignDomain.Length);
        return input;
    }
}

/// <summary>
/// Mobile pairing metadata sent in Noise XXpsk3 message 3 payload (pairing doc section 3.2):
/// <c>{deviceName, ed25519Pub, platform}</c>. Strictly length-bounded and schema-checked.
/// </summary>
public sealed record PairingMessage3Payload
{
    /// <summary>Maximum encoded byte length of the XXpsk3 message 3 payload.</summary>
    public const int MaxEncodedBytes = 512;

    /// <summary>Maximum UTF-8 byte length of <see cref="DeviceName"/>.</summary>
    public const int MaxDeviceNameBytes = 64;

    /// <summary>Maximum ASCII length of <see cref="Platform"/>.</summary>
    public const int MaxPlatformLength = 32;

    /// <summary>Creates a validated message 3 pairing payload.</summary>
    public PairingMessage3Payload(string deviceName, ReadOnlyMemory<byte> signingPublicKey, string platform)
    {
        if (!IsValidDeviceName(deviceName))
        {
            throw new ArgumentException("DeviceName must be 1..64 UTF-8 bytes with no control characters.", nameof(deviceName));
        }

        if (signingPublicKey.Length != 32)
        {
            throw new ArgumentException("Ed25519 signing public key must be 32 bytes.", nameof(signingPublicKey));
        }

        if (!IsValidPlatform(platform))
        {
            throw new ArgumentException("Platform must be 1..32 ASCII alphanumeric/dash/underscore characters.", nameof(platform));
        }

        DeviceName = deviceName;
        SigningPublicKey = signingPublicKey.ToArray();
        Platform = platform;
    }

    /// <summary>Human-readable Mobile device name shown on the PC during SAS confirmation.</summary>
    public string DeviceName { get; }

    /// <summary>The Mobile's 32-byte Ed25519 signing public key.</summary>
    public ReadOnlyMemory<byte> SigningPublicKey { get; }

    /// <summary>Mobile platform label (for example <c>android</c>).</summary>
    public string Platform { get; }

    /// <summary>Encodes this payload to UTF-8 JSON (at most <see cref="MaxEncodedBytes"/> bytes).</summary>
    public byte[] Encode()
    {
        using var stream = new MemoryStream(160);
        using (var writer = new Utf8JsonWriter(stream))
        {
            writer.WriteStartObject();
            writer.WriteString("deviceName", DeviceName);
            writer.WriteString("ed25519Pub", Base64Url.Encode(SigningPublicKey.Span));
            writer.WriteString("platform", Platform);
            writer.WriteEndObject();
        }

        byte[] bytes = stream.ToArray();
        if (bytes.Length > MaxEncodedBytes)
        {
            throw new InvalidOperationException("Encoded pairing payload exceeds maximum length.");
        }

        return bytes;
    }

    /// <summary>Strictly decodes and validates an XXpsk3 message 3 payload.</summary>
    public static bool TryDecode(ReadOnlySpan<byte> data, out PairingMessage3Payload? payload, out ProtocolError error)
    {
        payload = null;
        if (data.IsEmpty || data.Length > MaxEncodedBytes)
        {
            error = new ProtocolError(ProtocolErrorCode.AuthFailed, "pairing payload empty or too large");
            return false;
        }

        try
        {
            var readerOptions = new JsonDocumentOptions { MaxDepth = 4, AllowTrailingCommas = false, CommentHandling = JsonCommentHandling.Disallow };
            using JsonDocument doc = JsonDocument.Parse(data.ToArray(), readerOptions);
            JsonElement root = doc.RootElement;
            if (root.ValueKind != JsonValueKind.Object)
            {
                error = new ProtocolError(ProtocolErrorCode.AuthFailed, "pairing payload must be an object");
                return false;
            }

            string? deviceName = null;
            string? ed25519Raw = null;
            string? platform = null;
            var seen = new HashSet<string>(StringComparer.Ordinal);
            foreach (JsonProperty prop in root.EnumerateObject())
            {
                if (!seen.Add(prop.Name))
                {
                    error = new ProtocolError(ProtocolErrorCode.AuthFailed, "duplicate key in pairing payload");
                    return false;
                }

                if (prop.Name == "deviceName" && prop.Value.ValueKind == JsonValueKind.String)
                {
                    deviceName = prop.Value.GetString();
                }
                else if (prop.Name == "ed25519Pub" && prop.Value.ValueKind == JsonValueKind.String)
                {
                    ed25519Raw = prop.Value.GetString();
                }
                else if (prop.Name == "platform" && prop.Value.ValueKind == JsonValueKind.String)
                {
                    platform = prop.Value.GetString();
                }
            }

            if (deviceName is null || ed25519Raw is null || platform is null ||
                !IsValidDeviceName(deviceName) || !IsValidPlatform(platform) ||
                !Base64Url.TryDecode(ed25519Raw, 32, out byte[]? ed25519Pub))
            {
                error = new ProtocolError(ProtocolErrorCode.AuthFailed, "invalid pairing payload fields");
                return false;
            }

            payload = new PairingMessage3Payload(deviceName, ed25519Pub, platform);
            error = default;
            return true;
        }
        catch (JsonException)
        {
            error = new ProtocolError(ProtocolErrorCode.AuthFailed, "malformed pairing payload JSON");
            return false;
        }
    }

    private static bool IsValidDeviceName(string name)
    {
        if (string.IsNullOrWhiteSpace(name) || Encoding.UTF8.GetByteCount(name) > MaxDeviceNameBytes)
        {
            return false;
        }

        foreach (char c in name)
        {
            if (char.IsControl(c))
            {
                return false;
            }
        }

        return true;
    }

    private static bool IsValidPlatform(string platform)
    {
        if (string.IsNullOrEmpty(platform) || platform.Length > MaxPlatformLength)
        {
            return false;
        }

        foreach (char c in platform)
        {
            if (c is not ((>= 'A' and <= 'Z') or (>= 'a' and <= 'z') or (>= '0' and <= '9') or '-' or '_'))
            {
                return false;
            }
        }

        return true;
    }
}
