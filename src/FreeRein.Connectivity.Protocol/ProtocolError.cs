namespace FreeRein.Connectivity.Protocol;

/// <summary>
/// A protocol failure: a wire-level code plus a short, constant description. The description never contains
/// peer-supplied content, so it is safe to log and cannot leak secrets or inject log lines.
/// </summary>
/// <param name="Code">The error code.</param>
/// <param name="Detail">A constant, human-readable explanation for the local debug log.</param>
public readonly record struct ProtocolError(ProtocolErrorCode Code, string Detail)
{
    /// <inheritdoc />
    public override string ToString() => $"{ProtocolErrorCodeWire.ToWire(Code)}: {Detail}";
}

/// <summary>Thrown by the throwing convenience overloads (<c>Encode</c>) when the input is not a valid protocol value.</summary>
public sealed class ProtocolException : Exception
{
    /// <summary>Creates the exception from a <see cref="ProtocolError"/>.</summary>
    public ProtocolException(ProtocolError error)
        : base(error.ToString())
    {
        Error = error;
    }

    /// <summary>Creates an exception with a generic message.</summary>
    public ProtocolException()
        : this(new ProtocolError(ProtocolErrorCode.MalformedFrame, "protocol error"))
    {
    }

    /// <summary>Creates an exception with a message.</summary>
    public ProtocolException(string message)
        : this(new ProtocolError(ProtocolErrorCode.MalformedFrame, message))
    {
    }

    /// <summary>Creates an exception with a message and an inner exception.</summary>
    public ProtocolException(string message, Exception innerException)
        : base(message, innerException)
    {
        Error = new ProtocolError(ProtocolErrorCode.MalformedFrame, message);
    }

    /// <summary>The underlying protocol error.</summary>
    public ProtocolError Error { get; }
}
