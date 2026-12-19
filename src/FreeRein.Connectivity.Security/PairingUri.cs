using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using FreeRein.Connectivity.Protocol;

namespace FreeRein.Connectivity.Security;

/// <summary>
/// Parsed contents of a FreeRein QR pairing URI (pairing doc section 3.1).
/// Holds the 32-byte one-time pairing secret (<c>s</c>) in a pinned array that is zeroed on <see cref="Dispose"/>
/// and never included in <see cref="ToString"/>.
/// </summary>
public sealed class PairingQrPayload : IDisposable
{
    private readonly byte[] psk;
    private bool disposed;

    /// <summary>Creates a validated pairing QR payload.</summary>
    public PairingQrPayload(
        int version,
        string pcDeviceId,
        ReadOnlySpan<byte> pcStaticPublicKey,
        ReadOnlySpan<byte> pcSigningPublicKey,
        ReadOnlySpan<byte> psk,
        long expiresAtUnixSeconds,
        IReadOnlyList<string>? lanEndpoints = null,
        string? relayUrl = null,
        string? rendezvousId = null,
        string? relaySpkiPin = null,
        string? relayInvite = null)
    {
        if (version != ProtocolConstants.MajorVersion)
        {
            throw new ArgumentOutOfRangeException(nameof(version), "Only pairing URI version 1 is supported.");
        }

        if (pcStaticPublicKey.Length != 32)
        {
            throw new ArgumentException("PC X25519 static public key must be 32 bytes.", nameof(pcStaticPublicKey));
        }

        if (pcSigningPublicKey.Length != 32)
        {
            throw new ArgumentException("PC Ed25519 signing public key must be 32 bytes.", nameof(pcSigningPublicKey));
        }

        if (psk.Length != 32)
        {
            throw new ArgumentException("One-time pairing secret must be 32 bytes.", nameof(psk));
        }

        (string expectedId, _) = DeviceIdentity.ComputeIds(pcStaticPublicKey, pcSigningPublicKey);
        if (!string.Equals(pcDeviceId, expectedId, StringComparison.Ordinal))
        {
            throw new ArgumentException("PC device ID does not match the provided public keys.", nameof(pcDeviceId));
        }

        if ((relayUrl is null) != (rendezvousId is null))
        {
            throw new ArgumentException("relay and rv must either both be present or both be omitted.");
        }

        if (relayUrl is null && (relaySpkiPin is not null || relayInvite is not null))
        {
            throw new ArgumentException("rp and ri are only allowed together with relay and rv.");
        }

        if (relaySpkiPin is not null && !EnrollmentLink.IsValidSpkiPin(relaySpkiPin))
        {
            throw new ArgumentException("Invalid relay SPKI pin.", nameof(relaySpkiPin));
        }

        if (relayInvite is not null && !Base64Url.TryDecode(relayInvite, 32, out _))
        {
            throw new ArgumentException("Invalid relay invite.", nameof(relayInvite));
        }

        Version = version;
        PcDeviceId = pcDeviceId;
        PcStaticPublicKey = pcStaticPublicKey.ToArray();
        PcSigningPublicKey = pcSigningPublicKey.ToArray();
        this.psk = GC.AllocateArray<byte>(32, pinned: true);
        psk.CopyTo(this.psk);
        ExpiresAtUnixSeconds = expiresAtUnixSeconds;
        LanEndpoints = lanEndpoints is null ? [] : lanEndpoints.ToArray();
        RelayUrl = relayUrl;
        RendezvousId = rendezvousId;
        RelaySpkiPin = relaySpkiPin;
        RelayInvite = relayInvite;
    }

    /// <summary>Pairing URI version (1).</summary>
    public int Version { get; }

    /// <summary>The PC's 26-character base32 device ID.</summary>
    public string PcDeviceId { get; }

    /// <summary>The PC's 32-byte X25519 static public key.</summary>
    public ReadOnlyMemory<byte> PcStaticPublicKey { get; }

    /// <summary>The PC's 32-byte Ed25519 signing public key.</summary>
    public ReadOnlyMemory<byte> PcSigningPublicKey { get; }

    /// <summary>Expiration timestamp in Unix seconds.</summary>
    public long ExpiresAtUnixSeconds { get; }

    /// <summary>Optional LAN/private <c>host:port</c> endpoints (IPv6 in brackets).</summary>
    public IReadOnlyList<string> LanEndpoints { get; }

    /// <summary>Optional Relay <c>wss://</c> URL (Mode C).</summary>
    public string? RelayUrl { get; }

    /// <summary>Optional single-use Relay rendezvous ID (Mode C).</summary>
    public string? RendezvousId { get; }

    /// <summary>Optional leaf SPKI pin of a self-signed Relay certificate (<c>sha256/&lt;base64&gt;</c>, query key <c>rp</c>).</summary>
    public string? RelaySpkiPin { get; }

    /// <summary>
    /// Optional single-use Relay enrollment invite for the scanning phone (query key <c>ri</c>, remote access plan 10B).
    /// Secret: never logged and never included in <see cref="ToString"/>.
    /// </summary>
    public string? RelayInvite { get; }

    /// <summary>Copies the 32-byte one-time pairing secret into a fresh array. Caller must zero it after use.</summary>
    public byte[] CopyPsk()
    {
        ObjectDisposedException.ThrowIf(disposed, this);
        byte[] copy = GC.AllocateArray<byte>(32, pinned: true);
        psk.CopyTo(copy, 0);
        return copy;
    }

    /// <inheritdoc />
    public void Dispose()
    {
        if (!disposed)
        {
            CryptographicOperations.ZeroMemory(psk);
            disposed = true;
        }
    }

    /// <inheritdoc />
    public override string ToString() =>
        $"PairingQrPayload (v={Version}, pc={PcDeviceId}, exp={ExpiresAtUnixSeconds}, lan={LanEndpoints.Count}, relay={(RelayUrl is not null ? "set" : "none")}, psk=[redacted]{(RelayInvite is not null ? ", invite=[redacted]" : string.Empty)})";
}

/// <summary>
/// Encodes and strictly parses <c>freerein://pair</c> QR URIs (pairing doc section 3.1).
/// </summary>
public static class PairingUri
{
    /// <summary>Maximum pairing window lifetime (120 s, pairing doc section 3.1).</summary>
    public static readonly TimeSpan MaxLifetime = TimeSpan.FromSeconds(120);

    private const string Prefix = "freerein://pair?";

    /// <summary>
    /// Turns a <c>freerein://pair?…</c> QR into the web form <c>https://&lt;relay host&gt;/pair#…</c> (remote access plan
    /// 11): a phone's camera opens it in the browser app served by the Relay, and the FreeRein app reads it too. The
    /// payload moves into the URL fragment, which browsers never send to the server. Only for Relays with a publicly
    /// trusted certificate (domain mode): browsers cannot use a pinned self-signed one.
    /// </summary>
    /// <param name="qrUri">A QR built by <see cref="Encode"/>.</param>
    /// <param name="relayUrl">The Relay's <c>wss://</c> URL; its host and port become the link's.</param>
    public static string ToWebLink(string qrUri, string relayUrl)
    {
        ArgumentNullException.ThrowIfNull(qrUri);
        ArgumentNullException.ThrowIfNull(relayUrl);
        if (!qrUri.StartsWith(Prefix, StringComparison.Ordinal) || qrUri.Length == Prefix.Length)
        {
            throw new ArgumentException("Not a FreeRein pairing URI.", nameof(qrUri));
        }

        if (!Uri.TryCreate(relayUrl, UriKind.Absolute, out Uri? relay) ||
            !string.Equals(relay.Scheme, "wss", StringComparison.Ordinal) ||
            !string.IsNullOrEmpty(relay.UserInfo) ||
            relay.HostNameType is not (UriHostNameType.Dns or UriHostNameType.IPv4))
        {
            throw new ArgumentException("The Relay URL must be wss:// with a host name.", nameof(relayUrl));
        }

        string authority = relay.IsDefaultPort ? relay.IdnHost : $"{relay.IdnHost}:{relay.Port}";
        return $"https://{authority.ToLowerInvariant()}/pair#{qrUri[Prefix.Length..]}";
    }
    private const int MaxUriLength = 2048;
    private const int MaxLanEndpoints = 8;

    /// <summary>Encodes a <see cref="PairingQrPayload"/> as a <c>freerein://pair?...</c> URI.</summary>
    public static string Encode(PairingQrPayload payload)
    {
        ArgumentNullException.ThrowIfNull(payload);
        byte[] psk = payload.CopyPsk();
        try
        {
            var sb = new StringBuilder(256);
            sb.Append(Prefix);
            sb.Append("v=").Append(payload.Version.ToString(CultureInfo.InvariantCulture));
            sb.Append("&pc=").Append(payload.PcDeviceId);
            sb.Append("&pk=").Append(Base64Url.Encode(payload.PcStaticPublicKey.Span));
            sb.Append("&sk=").Append(Base64Url.Encode(payload.PcSigningPublicKey.Span));
            sb.Append("&s=").Append(Base64Url.Encode(psk));
            sb.Append("&exp=").Append(payload.ExpiresAtUnixSeconds.ToString(CultureInfo.InvariantCulture));

            if (payload.LanEndpoints.Count > 0)
            {
                if (payload.LanEndpoints.Count > MaxLanEndpoints)
                {
                    throw new ArgumentException($"At most {MaxLanEndpoints} LAN endpoints are allowed in a pairing QR.", nameof(payload));
                }

                for (int i = 0; i < payload.LanEndpoints.Count; i++)
                {
                    if (!IsValidHostPort(payload.LanEndpoints[i]))
                    {
                        throw new ArgumentException("Invalid host:port in LAN endpoints.", nameof(payload));
                    }
                }

                sb.Append("&lan=").Append(Uri.EscapeDataString(string.Join(',', payload.LanEndpoints)));
            }

            if (payload.RelayUrl is not null && payload.RendezvousId is not null)
            {
                if (!IsValidRelayUrl(payload.RelayUrl) || !IsValidIdentifier(payload.RendezvousId))
                {
                    throw new ArgumentException("Invalid relay URL or rendezvous ID.", nameof(payload));
                }

                sb.Append("&relay=").Append(Uri.EscapeDataString(payload.RelayUrl));
                sb.Append("&rv=").Append(payload.RendezvousId);
                if (payload.RelaySpkiPin is not null)
                {
                    sb.Append("&rp=").Append(Uri.EscapeDataString(payload.RelaySpkiPin));
                }

                if (payload.RelayInvite is not null)
                {
                    sb.Append("&ri=").Append(payload.RelayInvite);
                }
            }

            return sb.ToString();
        }
        finally
        {
            CryptographicOperations.ZeroMemory(psk);
        }
    }

    /// <summary>
    /// Strictly parses a <c>freerein://pair?...</c> URI and validates version, key lengths, device ID binding, and expiry.
    /// </summary>
    public static bool TryParse(
        string? uri,
        TimeProvider? timeProvider,
        out PairingQrPayload? payload,
        out ProtocolError error)
    {
        payload = null;
        timeProvider ??= TimeProvider.System;

        if (string.IsNullOrEmpty(uri) || uri.Length > MaxUriLength || !uri.StartsWith(Prefix, StringComparison.Ordinal))
        {
            error = new ProtocolError(ProtocolErrorCode.MalformedFrame, "invalid pairing URI");
            return false;
        }

        ReadOnlySpan<char> query = uri.AsSpan(Prefix.Length);
        if (query.IsEmpty)
        {
            error = new ProtocolError(ProtocolErrorCode.MalformedFrame, "empty pairing URI query");
            return false;
        }

        var fields = new Dictionary<string, string>(StringComparer.Ordinal);
        int start = 0;
        while (start <= query.Length)
        {
            int amp = query[start..].IndexOf('&');
            ReadOnlySpan<char> pair = amp < 0 ? query[start..] : query.Slice(start, amp);
            int eq = pair.IndexOf('=');
            if (eq <= 0 || eq == pair.Length - 1)
            {
                error = new ProtocolError(ProtocolErrorCode.MalformedFrame, "malformed pairing URI parameter");
                return false;
            }

            string key = pair[..eq].ToString();
            string rawValue = pair[(eq + 1)..].ToString();
            if (!fields.TryAdd(key, rawValue))
            {
                error = new ProtocolError(ProtocolErrorCode.MalformedFrame, "duplicate pairing URI parameter");
                return false;
            }

            if (amp < 0)
            {
                break;
            }

            start += amp + 1;
        }

        if (!fields.TryGetValue("v", out string? vRaw) || !int.TryParse(vRaw, NumberStyles.None, CultureInfo.InvariantCulture, out int version))
        {
            error = new ProtocolError(ProtocolErrorCode.MalformedFrame, "missing or invalid pairing URI version");
            return false;
        }

        if (version != ProtocolConstants.MajorVersion)
        {
            error = new ProtocolError(ProtocolErrorCode.ProtocolVersion, "unsupported pairing URI version");
            return false;
        }

        if (!fields.TryGetValue("pc", out string? pcId) ||
            !fields.TryGetValue("pk", out string? pkRaw) ||
            !fields.TryGetValue("sk", out string? skRaw) ||
            !fields.TryGetValue("s", out string? sRaw) ||
            !fields.TryGetValue("exp", out string? expRaw))
        {
            error = new ProtocolError(ProtocolErrorCode.MalformedFrame, "missing required pairing URI parameter");
            return false;
        }

        if (!long.TryParse(expRaw, NumberStyles.None, CultureInfo.InvariantCulture, out long exp))
        {
            error = new ProtocolError(ProtocolErrorCode.MalformedFrame, "invalid pairing expiry");
            return false;
        }

        long now = timeProvider.GetUtcNow().ToUnixTimeSeconds();
        if (exp <= now)
        {
            error = new ProtocolError(ProtocolErrorCode.PairingExpired, "pairing QR code has expired");
            return false;
        }

        if (!Base64Url.TryDecode(pkRaw, 32, out byte[]? pk) ||
            !Base64Url.TryDecode(skRaw, 32, out byte[]? sk) ||
            !Base64Url.TryDecode(sRaw, 32, out byte[]? s))
        {
            error = new ProtocolError(ProtocolErrorCode.MalformedFrame, "invalid key or secret encoding in pairing URI");
            return false;
        }

        try
        {
            (string expectedPcId, _) = DeviceIdentity.ComputeIds(pk, sk);
            if (!string.Equals(pcId, expectedPcId, StringComparison.Ordinal))
            {
                error = new ProtocolError(ProtocolErrorCode.AuthFailed, "pairing URI device ID does not match public keys");
                return false;
            }

            List<string> lanList = [];
            if (fields.TryGetValue("lan", out string? lanRaw))
            {
                string decodedLan;
                try
                {
                    decodedLan = Uri.UnescapeDataString(lanRaw);
                }
                catch (UriFormatException)
                {
                    error = new ProtocolError(ProtocolErrorCode.MalformedFrame, "invalid LAN endpoint encoding");
                    return false;
                }

                string[] parts = decodedLan.Split(',');
                if (parts.Length == 0 || parts.Length > MaxLanEndpoints)
                {
                    error = new ProtocolError(ProtocolErrorCode.MalformedFrame, "invalid LAN endpoint list");
                    return false;
                }

                foreach (string part in parts)
                {
                    if (!IsValidHostPort(part))
                    {
                        error = new ProtocolError(ProtocolErrorCode.MalformedFrame, "invalid LAN host:port");
                        return false;
                    }

                    lanList.Add(part);
                }
            }

            string? relayUrl = null;
            string? rv = null;
            bool hasRelay = fields.TryGetValue("relay", out string? relayRaw);
            bool hasRv = fields.TryGetValue("rv", out string? rvRaw);
            if (hasRelay != hasRv)
            {
                error = new ProtocolError(ProtocolErrorCode.MalformedFrame, "relay and rv must appear together");
                return false;
            }

            if (hasRelay && hasRv)
            {
                try
                {
                    relayUrl = Uri.UnescapeDataString(relayRaw!);
                }
                catch (UriFormatException)
                {
                    error = new ProtocolError(ProtocolErrorCode.MalformedFrame, "invalid relay URL encoding");
                    return false;
                }

                rv = rvRaw!;
                if (!IsValidRelayUrl(relayUrl) || !IsValidIdentifier(rv))
                {
                    error = new ProtocolError(ProtocolErrorCode.MalformedFrame, "invalid relay URL or rendezvous ID");
                    return false;
                }
            }

            string? relayPin = null;
            string? relayInvite = null;
            bool hasPin = fields.TryGetValue("rp", out string? rpRaw);
            bool hasInvite = fields.TryGetValue("ri", out string? riRaw);
            if ((hasPin || hasInvite) && relayUrl is null)
            {
                error = new ProtocolError(ProtocolErrorCode.MalformedFrame, "rp and ri require relay and rv");
                return false;
            }

            if (hasPin)
            {
                try
                {
                    relayPin = Uri.UnescapeDataString(rpRaw!);
                }
                catch (UriFormatException)
                {
                    relayPin = null;
                }

                if (!EnrollmentLink.IsValidSpkiPin(relayPin))
                {
                    error = new ProtocolError(ProtocolErrorCode.MalformedFrame, "invalid relay certificate pin");
                    return false;
                }
            }

            if (hasInvite)
            {
                if (!Base64Url.TryDecode(riRaw, 32, out _))
                {
                    error = new ProtocolError(ProtocolErrorCode.MalformedFrame, "invalid relay invite");
                    return false;
                }

                relayInvite = riRaw;
            }

            payload = new PairingQrPayload(version, pcId, pk, sk, s, exp, lanList, relayUrl, rv, relayPin, relayInvite);
            error = default;
            return true;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(s);
        }
    }

    private static bool IsValidHostPort(string value)
    {
        if (string.IsNullOrEmpty(value) || value.Length > 256)
        {
            return false;
        }

        int colon;
        string host;
        if (value[0] == '[')
        {
            int close = value.IndexOf(']');
            if (close <= 1 || close + 2 >= value.Length || value[close + 1] != ':')
            {
                return false;
            }

            host = value[1..close];
            colon = close + 1;
        }
        else
        {
            colon = value.LastIndexOf(':');
            if (colon <= 0 || colon == value.Length - 1)
            {
                return false;
            }

            host = value[..colon];
            if (host.Contains(':'))
            {
                return false;
            }
        }

        foreach (char c in host)
        {
            if (char.IsWhiteSpace(c) || char.IsControl(c) || c == '/' || c == '\\')
            {
                return false;
            }
        }

        return int.TryParse(value[(colon + 1)..], NumberStyles.None, CultureInfo.InvariantCulture, out int port) && port is >= 1 and <= 65535;
    }

    private static bool IsValidRelayUrl(string url) =>
        Uri.TryCreate(url, UriKind.Absolute, out Uri? parsed) &&
        string.Equals(parsed.Scheme, "wss", StringComparison.OrdinalIgnoreCase) &&
        !string.IsNullOrEmpty(parsed.Host);

    private static bool IsValidIdentifier(string value)
    {
        if (string.IsNullOrEmpty(value) || value.Length > 64)
        {
            return false;
        }

        foreach (char c in value)
        {
            bool ok = c is (>= 'A' and <= 'Z') or (>= 'a' and <= 'z') or (>= '0' and <= '9') or '_' or '-';
            if (!ok)
            {
                return false;
            }
        }

        return true;
    }
}

/// <summary>Unpadded RFC 4648 base64url helper.</summary>
public static class Base64Url
{
    /// <summary>Encodes bytes to unpadded base64url.</summary>
    public static string Encode(ReadOnlySpan<byte> data) =>
        Convert.ToBase64String(data).TrimEnd('=').Replace('+', '-').Replace('/', '_');

    /// <summary>Decodes unpadded base64url and verifies exact byte length.</summary>
    public static bool TryDecode(string? encoded, int expectedLength, out byte[]? bytes)
    {
        bytes = null;
        if (string.IsNullOrEmpty(encoded) || encoded.Contains('=') || encoded.Contains('+') || encoded.Contains('/'))
        {
            return false;
        }

        string padded = encoded.Replace('-', '+').Replace('_', '/');
        int mod = padded.Length % 4;
        if (mod == 1)
        {
            return false;
        }

        if (mod == 2)
        {
            padded += "==";
        }
        else if (mod == 3)
        {
            padded += "=";
        }

        try
        {
            byte[] decoded = Convert.FromBase64String(padded);
            if (decoded.Length != expectedLength)
            {
                return false;
            }

            // Reject non-canonical trailing bits by verifying round-trip.
            if (!string.Equals(Encode(decoded), encoded, StringComparison.Ordinal))
            {
                return false;
            }

            bytes = decoded;
            return true;
        }
        catch (FormatException)
        {
            return false;
        }
    }
}

