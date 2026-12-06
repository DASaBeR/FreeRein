using System.Globalization;
using System.Net;
using System.Net.Sockets;
using FreeRein.Connectivity.Protocol;

namespace FreeRein.Connectivity.Transport;

/// <summary>Parses manual endpoint strings (<c>host:port</c>, <c>[ipv6]:port</c>, <c>[fe80::1%12]:port</c>, <c>ws://...</c>, <c>wss://...</c>) into <see cref="ConnectionEndpoint"/>.</summary>
public static class EndpointParser
{
    /// <summary>Default WebSocket path for FreeRein endpoints.</summary>
    public const string DefaultPath = "/ws";

    /// <summary>Parses <paramref name="input"/> into a <see cref="ConnectionEndpoint"/>, throwing <see cref="FormatException"/> when invalid.</summary>
    public static ConnectionEndpoint Parse(string input, EndpointKind defaultKind = EndpointKind.Lan)
    {
        if (!TryParse(input, defaultKind, out ConnectionEndpoint? endpoint, out string? error))
        {
            throw new FormatException(error);
        }

        return endpoint!;
    }

    /// <summary>Tries to parse a manual endpoint entry (<c>host:port</c>, <c>[ipv6]:port</c>, scoped IPv6, or <c>ws://</c>/<c>wss://</c> URI).</summary>
    public static bool TryParse(
        string? input,
        EndpointKind defaultKind,
        out ConnectionEndpoint? endpoint,
        out string? error)
    {
        endpoint = null;
        if (string.IsNullOrWhiteSpace(input))
        {
            error = "Endpoint cannot be empty.";
            return false;
        }

        string trimmed = input.Trim();
        if (trimmed.Contains('@', StringComparison.Ordinal))
        {
            error = "Endpoint must not contain userinfo.";
            return false;
        }

        bool hasScheme = trimmed.Contains("://", StringComparison.Ordinal);
        string candidate = hasScheme ? trimmed : $"ws://{trimmed}";
        candidate = EscapeIpv6ZoneIdForUri(candidate);

        if (!Uri.TryCreate(candidate, UriKind.Absolute, out Uri? uri))
        {
            error = "Endpoint is not a valid host:port or WebSocket URI.";
            return false;
        }

        if (uri.Scheme is not ("ws" or "wss"))
        {
            error = "Endpoint scheme must be ws or wss.";
            return false;
        }

        if (!string.IsNullOrEmpty(uri.UserInfo) || !string.IsNullOrEmpty(uri.Fragment) || !string.IsNullOrEmpty(uri.Query))
        {
            error = "Endpoint must not contain userinfo, query strings, or fragments.";
            return false;
        }

        if (string.IsNullOrWhiteSpace(uri.Host))
        {
            error = "Endpoint host is missing.";
            return false;
        }

        if (uri.IsDefaultPort || uri.Port is <= 0 or > 65535)
        {
            // Require an explicit port for host:port / direct entry unless wss:// explicitly gave :443.
            if (!hasScheme || !trimmed.Contains($":{uri.Port}", StringComparison.Ordinal))
            {
                error = "Endpoint must specify an explicit port (1..65535).";
                return false;
            }
        }

        // Validate literal IP (including scoped IPv6 like [fe80::1%12] / [fe80::1%25eth0]) or hostname.
        string hostWithoutBrackets = Uri.UnescapeDataString(uri.Host.Trim('[', ']'));
        if (TryParseIpWithOptionalZone(hostWithoutBrackets, out IPAddress? ip, out bool invalidZone))
        {
            if (invalidZone)
            {
                error = "Endpoint IPv6 zone ID is invalid.";
                return false;
            }

            if (ip!.Equals(IPAddress.Any) || ip.Equals(IPAddress.IPv6Any))
            {
                error = "Endpoint cannot target a wildcard address.";
                return false;
            }
        }
        else if (invalidZone)
        {
            error = "Endpoint IPv6 zone ID is invalid.";
            return false;
        }
        else if (!HeaderRules.IsValidIdentifier(hostWithoutBrackets.Replace('.', '-'), 253))
        {
            error = "Endpoint host contains invalid characters.";
            return false;
        }

        string path = string.IsNullOrEmpty(uri.AbsolutePath) || uri.AbsolutePath == "/"
            ? DefaultPath
            : uri.AbsolutePath;

        string normalizedUriText = BuildNormalizedUriText(candidate, uri, path);
        Uri finalUri = new(normalizedUriText, UriKind.Absolute);

        EndpointKind kind = uri.Scheme == "wss" && defaultKind == EndpointKind.Lan
            ? EndpointKind.Relay
            : defaultKind;

        endpoint = new ConnectionEndpoint(kind, finalUri);
        error = null;
        return true;
    }

    private static string BuildNormalizedUriText(string escapedCandidate, Uri uri, string path)
    {
        // Uri.Host and UriBuilder drop RFC 6874 IPv6 zone IDs (%25zone), so preserve the bracketed host from candidate.
        int open = escapedCandidate.IndexOf('[', StringComparison.Ordinal);
        int close = open >= 0 ? escapedCandidate.IndexOf(']', open + 1) : -1;
        if (open >= 0 && close > open)
        {
            string bracketedHost = escapedCandidate.Substring(open, close - open + 1);
            if (bracketedHost.Contains('%', StringComparison.Ordinal))
            {
                return string.Create(CultureInfo.InvariantCulture, $"{uri.Scheme}://{bracketedHost.ToLowerInvariant()}:{uri.Port}{path}{uri.Query}");
            }
        }

        var builder = new UriBuilder(uri)
        {
            Path = path,
        };
        return builder.Uri.AbsoluteUri;
    }

    /// <summary>Builds a WebSocket endpoint from an IP address and port (handling IPv6 brackets and scope IDs cleanly).</summary>
    public static ConnectionEndpoint FromAddress(IPAddress address, int port, EndpointKind kind = EndpointKind.Lan, string path = DefaultPath)
    {
        ArgumentNullException.ThrowIfNull(address);
        if (port is <= 0 or > 65535)
        {
            throw new ArgumentOutOfRangeException(nameof(port), "Port must be in 1..65535.");
        }

        string normalizedPath = path.StartsWith('/') ? path : "/" + path;
        string host;
        if (address.AddressFamily == AddressFamily.InterNetworkV6)
        {
            string raw = address.ToString();
            int pct = raw.IndexOf('%', StringComparison.Ordinal);
            host = pct >= 0
                ? $"[{raw[..pct]}%25{raw[(pct + 1)..]}]"
                : $"[{raw}]";
        }
        else
        {
            host = address.ToString();
        }

        return new ConnectionEndpoint(kind, new Uri($"ws://{host}:{port}{normalizedPath}"));
    }

    /// <summary>
    /// Formats an <see cref="IPAddress"/> and port as <c>host:port</c> (with brackets for IPv6), stripping any
    /// OS-local IPv6 <see cref="IPAddress.ScopeId"/> so it can be shared in QR codes or endpoint advertisements.
    /// </summary>
    public static string FormatShareableHostPort(IPAddress address, int port)
    {
        ArgumentNullException.ThrowIfNull(address);
        if (port is <= 0 or > 65535)
        {
            throw new ArgumentOutOfRangeException(nameof(port), "Port must be in 1..65535.");
        }

        if (address.AddressFamily == AddressFamily.InterNetworkV6)
        {
            IPAddress unzoned = address.ScopeId != 0 ? new IPAddress(address.GetAddressBytes()) : address;
            return string.Create(CultureInfo.InvariantCulture, $"[{unzoned}]:{port}");
        }

        return string.Create(CultureInfo.InvariantCulture, $"{address}:{port}");
    }

    /// <summary>Strips any IPv6 scope ID from <paramref name="address"/>.</summary>
    public static IPAddress StripScopeId(IPAddress address)
    {
        ArgumentNullException.ThrowIfNull(address);
        return address.AddressFamily == AddressFamily.InterNetworkV6 && address.ScopeId != 0
            ? new IPAddress(address.GetAddressBytes())
            : address;
    }

    private static string EscapeIpv6ZoneIdForUri(string uriText)
    {
        int openBracket = uriText.IndexOf('[', StringComparison.Ordinal);
        int closeBracket = openBracket >= 0 ? uriText.IndexOf(']', openBracket + 1) : -1;
        if (openBracket < 0 || closeBracket < 0)
        {
            return uriText;
        }

        int pct = uriText.IndexOf('%', openBracket + 1);
        if (pct < 0 || pct > closeBracket)
        {
            return uriText;
        }

        // Already RFC 6874 escaped (%25...)?
        if (pct + 2 < closeBracket && uriText[pct + 1] == '2' && uriText[pct + 2] == '5')
        {
            return uriText;
        }

        return string.Concat(uriText.AsSpan(0, pct), "%25", uriText.AsSpan(pct + 1));
    }

    private static bool TryParseIpWithOptionalZone(string host, out IPAddress? ip, out bool invalidZone)
    {
        invalidZone = false;
        if (IPAddress.TryParse(host, out ip))
        {
            return true;
        }

        int pct = host.IndexOf('%', StringComparison.Ordinal);
        if (pct < 0)
        {
            return false;
        }

        string addrPart = host[..pct];
        string zonePart = host[(pct + 1)..];
        if (string.IsNullOrEmpty(zonePart) || !IPAddress.TryParse(addrPart, out IPAddress? baseIp) ||
            baseIp.AddressFamily != AddressFamily.InterNetworkV6)
        {
            invalidZone = true;
            ip = null;
            return false;
        }

        foreach (char c in zonePart)
        {
            if (char.IsWhiteSpace(c) || char.IsControl(c) || c is '%' or '/' or '\\' or '?' or '#')
            {
                invalidZone = true;
                ip = null;
                return false;
            }
        }

        ip = baseIp;
        return true;
    }
}
