using FreeRein.Connectivity.Protocol;

namespace FreeRein.Connectivity.Transport;

/// <summary>
/// Validation and TXT-record construction for <c>_freerein._tcp</c> mDNS advertisements (ADR-006).
/// Ensures advertisements carry NO secrets, private keys, or user content (device ID and optional 8-hex-char fingerprint prefix at most).
/// </summary>
public static class MdnsAdvertisementRules
{
    /// <summary>Allowed TXT keys per ADR-006.</summary>
    public static IReadOnlySet<string> AllowedTxtKeys { get; } = new HashSet<string>(StringComparer.Ordinal) { "v", "id", "fp" };

    /// <summary>Validates <paramref name="record"/> and builds its sanitized TXT record dictionary.</summary>
    public static IReadOnlyDictionary<string, string> BuildValidatedTxt(MdnsServiceRecord record)
    {
        ArgumentNullException.ThrowIfNull(record);

        if (string.IsNullOrWhiteSpace(record.InstanceName) || record.InstanceName.Length > 63)
        {
            throw new ArgumentException("InstanceName must be 1..63 characters.", nameof(record));
        }

        foreach (char c in record.InstanceName)
        {
            if (c is < (char)0x20 or > (char)0x7E)
            {
                throw new ArgumentException("InstanceName must be printable ASCII.", nameof(record));
            }
        }

        if (!HeaderRules.IsValidIdentifier(record.DeviceId, 63))
        {
            throw new ArgumentException("DeviceId must be 1..63 identifier characters (no user content or secrets).", nameof(record));
        }

        if (record.ProtocolVersion != ProtocolConstants.MajorVersion)
        {
            throw new ArgumentOutOfRangeException(nameof(record), $"ProtocolVersion must be {ProtocolConstants.MajorVersion}.");
        }

        if (record.Port is <= 0 or > 65535)
        {
            throw new ArgumentOutOfRangeException(nameof(record), "Port must be in 1..65535.");
        }

        var txt = new Dictionary<string, string>(StringComparer.Ordinal)
        {
            ["v"] = record.ProtocolVersion.ToString(System.Globalization.CultureInfo.InvariantCulture),
            ["id"] = record.DeviceId,
        };

        if (record.FingerprintPrefix is not null)
        {
            if (record.FingerprintPrefix.Length != 8 || !IsUpperHex(record.FingerprintPrefix))
            {
                throw new ArgumentException("FingerprintPrefix must be 8 uppercase hex characters.", nameof(record));
            }

            txt["fp"] = record.FingerprintPrefix;
        }

        return txt;
    }

    private static bool IsUpperHex(string value)
    {
        foreach (char c in value)
        {
            if (c is not ((>= '0' and <= '9') or (>= 'A' and <= 'F')))
            {
                return false;
            }
        }

        return true;
    }
}
