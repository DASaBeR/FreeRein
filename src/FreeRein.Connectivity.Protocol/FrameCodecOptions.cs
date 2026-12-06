namespace FreeRein.Connectivity.Protocol;

/// <summary>Limits applied by <see cref="FrameCodec"/>.</summary>
public sealed record FrameCodecOptions
{
    private readonly int _maxFrameBytes = ProtocolConstants.DefaultMaxFrameBytes;

    /// <summary>The shared default options.</summary>
    public static FrameCodecOptions Default { get; } = new();

    /// <summary>
    /// Maximum size of a whole frame (length prefix, header and body). Must be between
    /// <c>2 + 1</c> and <see cref="ProtocolConstants.HardMaxFrameBytes"/>.
    /// </summary>
    public int MaxFrameBytes
    {
        get => _maxFrameBytes;
        init
        {
            if (value is < ProtocolConstants.LengthPrefixBytes + 1 or > ProtocolConstants.HardMaxFrameBytes)
            {
                throw new ArgumentOutOfRangeException(
                    nameof(value),
                    $"MaxFrameBytes must be between {ProtocolConstants.LengthPrefixBytes + 1} and {ProtocolConstants.HardMaxFrameBytes}.");
            }

            _maxFrameBytes = value;
        }
    }
}
