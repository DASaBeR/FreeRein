namespace FreeRein.Connectivity.Protocol;

/// <summary>Fixed limits and version numbers of connectivity protocol v1 (docs/protocol/connectivity-protocol.md).</summary>
public static class ProtocolConstants
{
    /// <summary>Protocol major version carried in the outer header field <c>v</c>.</summary>
    public const int MajorVersion = 1;

    /// <summary>Highest minor version this implementation speaks. Negotiated in <c>hello</c>.</summary>
    public const int MinorVersion = 0;

    /// <summary>Size of the big-endian header length prefix.</summary>
    public const int LengthPrefixBytes = 2;

    /// <summary>Maximum size of the outer header JSON (protocol doc section 2).</summary>
    public const int MaxHeaderBytes = 1024;

    /// <summary>
    /// Default maximum size of a whole frame. ADR-012 amendment: small frames so that control traffic can interleave with
    /// bulk transfers on slow links (the spike measured 3-6 KiB/s on mobile data). Larger payloads are chunked by a higher layer.
    /// </summary>
    public const int DefaultMaxFrameBytes = 64 * 1024;

    /// <summary>Upper bound that no configuration may exceed (the original protocol-doc default).</summary>
    public const int HardMaxFrameBytes = 256 * 1024;

    /// <summary>
    /// Largest encoded inner message: the Noise transport plaintext limit (65,535 minus the 16-byte tag). One inner message is one
    /// Noise transport message; larger content needs chunking (a later minor version). Decision of 2026-12-04.
    /// </summary>
    public const int MaxInnerMessageBytes = 65535 - 16;

    /// <summary>Exact length of the message ID: 96 random bits as unpadded base64url (16 characters).</summary>
    public const int MessageIdLength = 16;

    /// <summary>Maximum length of destination, source and channel identifiers.</summary>
    public const int MaxIdentifierLength = 64;
}
