namespace FreeRein.Connectivity.Security.Noise;

/// <summary>Why a Noise operation failed. Constant categories only, never key material or peer data.</summary>
public enum NoiseFailure
{
    /// <summary>A handshake message is malformed (wrong length, too long, used out of order).</summary>
    MalformedMessage = 1,

    /// <summary>Authentication failed: a tag did not verify (wrong key, tampering, replay, wrong prologue or PSK).</summary>
    DecryptFailed,

    /// <summary>The remote static key is not the expected (pinned) key.</summary>
    UnexpectedRemoteStatic,

    /// <summary>A Diffie-Hellman result was all zeros (a low-order or invalid public key).</summary>
    InvalidPublicKey,

    /// <summary>The object was used in a state that does not allow the operation (handshake finished, session failed, nonce exhausted).</summary>
    InvalidState,
}

/// <summary>A Noise failure. The message is a constant description; nothing secret or peer-supplied is included.</summary>
public sealed class NoiseException : Exception
{
    /// <summary>Creates the exception.</summary>
    public NoiseException()
        : this(NoiseFailure.InvalidState, "noise failure")
    {
    }

    /// <summary>Creates the exception with a constant message.</summary>
    public NoiseException(string message)
        : this(NoiseFailure.InvalidState, message)
    {
    }

    /// <summary>Creates the exception with a constant message and an inner exception.</summary>
    public NoiseException(string message, Exception innerException)
        : base(message, innerException)
    {
        Failure = NoiseFailure.InvalidState;
    }

    /// <summary>Creates the exception.</summary>
    public NoiseException(NoiseFailure failure, string message)
        : base(message)
    {
        Failure = failure;
    }

    /// <summary>The failure category.</summary>
    public NoiseFailure Failure { get; }
}
