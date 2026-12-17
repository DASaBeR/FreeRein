using System.Globalization;
using System.Text;

namespace FreeRein.Connectivity.Security;

/// <summary>
/// Parsed contents of a <c>freerein+server://</c> enrollment link (remote access plan, section 10A).
/// The link tells a PC Companion which self-hosted Relay to use, the one-time invite that enrolls it,
/// and, for a Relay without a publicly trusted certificate, the leaf SPKI pin to accept.
/// The invite token is never included in <see cref="ToString"/>.
/// </summary>
public sealed class ServerEnrollment
{
    internal ServerEnrollment(string relayUrl, string inviteToken, string? spkiPin)
    {
        RelayUrl = relayUrl;
        InviteToken = inviteToken;
        SpkiPin = spkiPin;
    }

    /// <summary>The Relay's public <c>wss://</c> URL.</summary>
    public string RelayUrl { get; }

    /// <summary>The single-use enrollment invite token (unpadded base64url of 32 bytes). Secret: never log it.</summary>
    public string InviteToken { get; }

    /// <summary>Optional leaf SPKI pin in the form <c>sha256/&lt;base64&gt;</c>, for a self-signed Relay certificate.</summary>
    public string? SpkiPin { get; }

    /// <inheritdoc />
    public override string ToString() =>
        $"ServerEnrollment (relay={RelayUrl}, pin={(SpkiPin is null ? "none" : "set")}, invite=[redacted])";
}

/// <summary>
/// Builds and strictly parses <c>freerein+server://&lt;host[:port]&gt;/?v=1&amp;url=…&amp;invite=…[&amp;pin=…]</c>
/// enrollment links. The authority must match the host and port of <c>url</c>, so the visible part of the link
/// cannot point somewhere other than where the Companion will connect.
/// </summary>
public static class EnrollmentLink
{
    /// <summary>The link scheme prefix.</summary>
    public const string Scheme = "freerein+server";

    /// <summary>The only link version this build understands.</summary>
    public const int CurrentVersion = 1;

    private const string Prefix = Scheme + "://";
    private const int MaxLinkLength = 1024;
    private const int MaxRelayUrlLength = 512;
    private const string PinPrefix = "sha256/";

    private static readonly HashSet<string> KnownParameters = new(StringComparer.Ordinal) { "v", "url", "invite", "pin" };

    /// <summary>Builds an enrollment link. Throws <see cref="ArgumentException"/> for any invalid component.</summary>
    public static string Build(string relayUrl, string inviteToken, string? spkiPin = null)
    {
        if (!TryValidateRelayUrl(relayUrl, out Uri? uri, out string? urlError))
        {
            throw new ArgumentException(urlError, nameof(relayUrl));
        }

        if (!IsValidInviteToken(inviteToken))
        {
            throw new ArgumentException("Invite token must be unpadded base64url of 32 bytes.", nameof(inviteToken));
        }

        if (spkiPin is not null && !IsValidSpkiPin(spkiPin))
        {
            throw new ArgumentException("SPKI pin must be 'sha256/' followed by the base64 SHA-256 of the certificate's public key.", nameof(spkiPin));
        }

        var sb = new StringBuilder(256);
        sb.Append(Prefix).Append(uri!.Authority).Append("/?v=").Append(CurrentVersion.ToString(CultureInfo.InvariantCulture));
        sb.Append("&url=").Append(Uri.EscapeDataString(relayUrl));
        sb.Append("&invite=").Append(inviteToken);
        if (spkiPin is not null)
        {
            sb.Append("&pin=").Append(Uri.EscapeDataString(spkiPin));
        }

        string link = sb.ToString();
        if (link.Length > MaxLinkLength)
        {
            throw new ArgumentException("Enrollment link is too long.", nameof(relayUrl));
        }

        return link;
    }

    /// <summary>
    /// Strictly parses an enrollment link. On failure, <paramref name="error"/> is a short, user-facing reason
    /// that never contains the invite token.
    /// </summary>
    public static bool TryParse(string? link, out ServerEnrollment? enrollment, out string? error)
    {
        enrollment = null;
        link = link?.Trim();

        if (string.IsNullOrEmpty(link) || link.Length > MaxLinkLength)
        {
            error = "The server link is empty or too long.";
            return false;
        }

        if (!link.StartsWith(Prefix, StringComparison.OrdinalIgnoreCase))
        {
            error = "This is not a FreeRein server link (it must start with freerein+server://).";
            return false;
        }

        string rest = link[Prefix.Length..];
        int q = rest.IndexOf("/?", StringComparison.Ordinal);
        if (q <= 0)
        {
            error = "The server link is malformed.";
            return false;
        }

        string authority = rest[..q];
        string query = rest[(q + 2)..];

        if (!TryParseQuery(query, out Dictionary<string, string>? fields))
        {
            error = "The server link is malformed.";
            return false;
        }

        if (!fields!.TryGetValue("v", out string? vRaw) ||
            !int.TryParse(vRaw, NumberStyles.None, CultureInfo.InvariantCulture, out int version))
        {
            error = "The server link has no valid version.";
            return false;
        }

        if (version != CurrentVersion)
        {
            error = "This server link needs a newer version of FreeRein.";
            return false;
        }

        foreach (string key in fields.Keys)
        {
            if (!KnownParameters.Contains(key))
            {
                error = "The server link contains an unknown parameter.";
                return false;
            }
        }

        if (!fields.TryGetValue("url", out string? urlRaw) || !fields.TryGetValue("invite", out string? invite))
        {
            error = "The server link is incomplete (missing url or invite).";
            return false;
        }

        if (!TryUnescape(urlRaw, out string relayUrl) || !TryValidateRelayUrl(relayUrl, out Uri? relayUri, out _))
        {
            error = "The server link has an invalid relay URL (it must be wss://).";
            return false;
        }

        if (!string.Equals(authority, relayUri!.Authority, StringComparison.OrdinalIgnoreCase))
        {
            error = "The server link's host does not match its relay URL.";
            return false;
        }

        if (!IsValidInviteToken(invite))
        {
            error = "The server link has an invalid invite code.";
            return false;
        }

        string? pin = null;
        if (fields.TryGetValue("pin", out string? pinRaw))
        {
            if (!TryUnescape(pinRaw, out string decodedPin) || !IsValidSpkiPin(decodedPin))
            {
                error = "The server link has an invalid certificate pin.";
                return false;
            }

            pin = decodedPin;
        }

        enrollment = new ServerEnrollment(relayUrl, invite, pin);
        error = null;
        return true;
    }

    /// <summary>Returns <see langword="true"/> for <c>sha256/</c> followed by padded standard base64 of exactly 32 bytes.</summary>
    public static bool IsValidSpkiPin(string? pin)
    {
        if (pin is null || !pin.StartsWith(PinPrefix, StringComparison.Ordinal) || pin.Length != PinPrefix.Length + 44)
        {
            return false;
        }

        Span<byte> buffer = stackalloc byte[33];
        return Convert.TryFromBase64String(pin[PinPrefix.Length..], buffer, out int written) && written == 32;
    }

    private static bool IsValidInviteToken(string? token) => Base64Url.TryDecode(token, 32, out _);

    private static bool TryValidateRelayUrl(string? relayUrl, out Uri? uri, out string? error)
    {
        uri = null;
        if (string.IsNullOrEmpty(relayUrl) || relayUrl.Length > MaxRelayUrlLength)
        {
            error = "Relay URL is empty or too long.";
            return false;
        }

        if (!Uri.TryCreate(relayUrl, UriKind.Absolute, out Uri? parsed) ||
            !string.Equals(parsed.Scheme, "wss", StringComparison.Ordinal) ||
            string.IsNullOrEmpty(parsed.Host))
        {
            error = "Relay URL must be an absolute wss:// URL.";
            return false;
        }

        if (!string.IsNullOrEmpty(parsed.UserInfo) || !string.IsNullOrEmpty(parsed.Query) || !string.IsNullOrEmpty(parsed.Fragment))
        {
            error = "Relay URL must not contain credentials, a query, or a fragment.";
            return false;
        }

        foreach (char c in relayUrl)
        {
            if (char.IsWhiteSpace(c) || char.IsControl(c))
            {
                error = "Relay URL must not contain whitespace.";
                return false;
            }
        }

        uri = parsed;
        error = null;
        return true;
    }

    private static bool TryParseQuery(string query, out Dictionary<string, string>? fields)
    {
        fields = new Dictionary<string, string>(StringComparer.Ordinal);
        if (query.Length == 0)
        {
            return false;
        }

        foreach (string part in query.Split('&'))
        {
            int eq = part.IndexOf('=', StringComparison.Ordinal);
            if (eq <= 0 || eq == part.Length - 1)
            {
                return false;
            }

            if (!fields.TryAdd(part[..eq], part[(eq + 1)..]))
            {
                return false;
            }
        }

        return true;
    }

    private static bool TryUnescape(string raw, out string value)
    {
        try
        {
            value = Uri.UnescapeDataString(raw);
            return true;
        }
        catch (UriFormatException)
        {
            value = string.Empty;
            return false;
        }
    }
}
