using System.Globalization;
using System.Text;
using System.Text.Json;
using FreeRein.Connectivity.Protocol;
using FreeRein.Connectivity.Security;

namespace FreeRein.Connectivity.Security;

/// <summary>
/// Signing helpers and wire builders for Relay control messages (<c>t = "c"</c>, ADR-007, protocol doc section 7).
/// Shared by both <c>FreeRein.Relay</c> and <c>RelayClient</c>.
/// </summary>
public static class RelayAuthProtocol
{
    private static readonly byte[] AuthDomain = Encoding.ASCII.GetBytes("FreeRein-Relay-Auth/1");
    private static readonly byte[] RendezvousDomain = Encoding.ASCII.GetBytes("FreeRein-Relay-Rendezvous/1");
    private static readonly byte[] RevokeDomain = Encoding.ASCII.GetBytes("FreeRein-Relay-Revoke/1");

    /// <summary>Builds the exact bytes signed by <c>auth.response</c> (ADR-007): <c>"FreeRein-Relay-Auth/1" || relayOrigin || challenge || ts</c>.</summary>
    public static byte[] BuildAuthSigningInput(string relayOrigin, ReadOnlySpan<byte> challenge, long timestampUnixSeconds)
    {
        ArgumentException.ThrowIfNullOrEmpty(relayOrigin);
        if (challenge.Length != 32)
        {
            throw new ArgumentException("Challenge must be 32 bytes.", nameof(challenge));
        }

        byte[] originBytes = Encoding.UTF8.GetBytes(relayOrigin);
        byte[] tsBytes = Encoding.ASCII.GetBytes(timestampUnixSeconds.ToString(CultureInfo.InvariantCulture));
        byte[] input = new byte[AuthDomain.Length + originBytes.Length + challenge.Length + tsBytes.Length];
        int pos = 0;
        AuthDomain.CopyTo(input, pos); pos += AuthDomain.Length;
        originBytes.CopyTo(input, pos); pos += originBytes.Length;
        challenge.CopyTo(input.AsSpan(pos)); pos += challenge.Length;
        tsBytes.CopyTo(input, pos);
        return input;
    }

    /// <summary>Signs a Relay auth challenge with <paramref name="identity"/>'s Ed25519 key.</summary>
    public static byte[] SignAuthChallenge(IDeviceIdentity identity, string relayOrigin, ReadOnlySpan<byte> challenge, long timestampUnixSeconds)
    {
        ArgumentNullException.ThrowIfNull(identity);
        return identity.Sign(BuildAuthSigningInput(relayOrigin, challenge, timestampUnixSeconds));
    }

    /// <summary>Verifies an <c>auth.response</c> Ed25519 signature.</summary>
    public static bool VerifyAuthResponse(ReadOnlySpan<byte> ed25519PublicKey, string relayOrigin, ReadOnlySpan<byte> challenge, long timestampUnixSeconds, ReadOnlySpan<byte> signature)
    {
        if (ed25519PublicKey.Length != 32 || challenge.Length != 32 || signature.Length != 64)
        {
            return false;
        }

        return DeviceIdentity.Verify(ed25519PublicKey, BuildAuthSigningInput(relayOrigin, challenge, timestampUnixSeconds), signature);
    }

    /// <summary>Builds the signing input for <c>rendezvous.open</c>.</summary>
    public static byte[] BuildRendezvousSigningInput(string rendezvousId, long expiresAtUnixSeconds)
    {
        ArgumentException.ThrowIfNullOrEmpty(rendezvousId);
        byte[] rvBytes = Encoding.ASCII.GetBytes(rendezvousId);
        byte[] expBytes = Encoding.ASCII.GetBytes(expiresAtUnixSeconds.ToString(CultureInfo.InvariantCulture));
        byte[] input = new byte[RendezvousDomain.Length + rvBytes.Length + 1 + expBytes.Length];
        int pos = 0;
        RendezvousDomain.CopyTo(input, pos); pos += RendezvousDomain.Length;
        rvBytes.CopyTo(input, pos); pos += rvBytes.Length;
        input[pos++] = (byte)':';
        expBytes.CopyTo(input, pos);
        return input;
    }

    /// <summary>Signs a <c>rendezvous.open</c> request.</summary>
    public static byte[] SignRendezvous(IDeviceIdentity identity, string rendezvousId, long expiresAtUnixSeconds)
    {
        ArgumentNullException.ThrowIfNull(identity);
        return identity.Sign(BuildRendezvousSigningInput(rendezvousId, expiresAtUnixSeconds));
    }

    /// <summary>Verifies a <c>rendezvous.open</c> signature.</summary>
    public static bool VerifyRendezvous(ReadOnlySpan<byte> ed25519PublicKey, string rendezvousId, long expiresAtUnixSeconds, ReadOnlySpan<byte> signature)
    {
        if (ed25519PublicKey.Length != 32 || signature.Length != 64)
        {
            return false;
        }

        return DeviceIdentity.Verify(ed25519PublicKey, BuildRendezvousSigningInput(rendezvousId, expiresAtUnixSeconds), signature);
    }

    /// <summary>Builds the signing input for <c>grant.revoke</c>.</summary>
    public static byte[] BuildRevokeSigningInput(string senderDeviceId, string peerDeviceId, long timestampUnixSeconds)
    {
        byte[] body = Encoding.ASCII.GetBytes($"{senderDeviceId}:{peerDeviceId}:{timestampUnixSeconds.ToString(CultureInfo.InvariantCulture)}");
        byte[] input = new byte[RevokeDomain.Length + body.Length];
        RevokeDomain.CopyTo(input, 0);
        body.CopyTo(input, RevokeDomain.Length);
        return input;
    }

    /// <summary>Signs a <c>grant.revoke</c> request.</summary>
    public static byte[] SignGrantRevoke(IDeviceIdentity identity, string peerDeviceId, long timestampUnixSeconds)
    {
        ArgumentNullException.ThrowIfNull(identity);
        return identity.Sign(BuildRevokeSigningInput(identity.DeviceId, peerDeviceId, timestampUnixSeconds));
    }

    /// <summary>Verifies a <c>grant.revoke</c> signature.</summary>
    public static bool VerifyGrantRevoke(ReadOnlySpan<byte> ed25519PublicKey, string senderDeviceId, string peerDeviceId, long timestampUnixSeconds, ReadOnlySpan<byte> signature)
    {
        if (ed25519PublicKey.Length != 32 || signature.Length != 64)
        {
            return false;
        }

        return DeviceIdentity.Verify(ed25519PublicKey, BuildRevokeSigningInput(senderDeviceId, peerDeviceId, timestampUnixSeconds), signature);
    }

    /// <summary>Encodes a JSON object as a <c>FrameType.RelayControl</c> (<c>t="c"</c>) wire frame.</summary>
    public static byte[] EncodeControlFrame(string jsonBody, FrameCodecOptions? options = null)
    {
        byte[] body = Encoding.UTF8.GetBytes(jsonBody);
        var header = new OuterHeader { Type = FrameType.RelayControl };
        if (!FrameCodec.TryEncode(header, body, options ?? FrameCodecOptions.Default, out byte[]? encoded, out ProtocolError err))
        {
            throw new ProtocolException(err);
        }

        return encoded!;
    }
}
