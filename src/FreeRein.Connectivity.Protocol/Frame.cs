namespace FreeRein.Connectivity.Protocol;

/// <summary>A decoded frame. <see cref="HeaderBytes"/> and <see cref="Body"/> are views into the buffer that was decoded.</summary>
/// <param name="Header">The parsed and validated outer header.</param>
/// <param name="HeaderBytes">
/// The exact header bytes as received, in canonical form. They include <c>src</c>, which the Relay rewrites, so they are
/// <b>not</b> the associated data: use <see cref="FrameCodec.EncodeAssociatedData"/> with <see cref="Header"/>.
/// </param>
/// <param name="Body">The frame body: a Noise handshake message, Noise transport ciphertext, or Relay control payload.</param>
public readonly record struct Frame(OuterHeader Header, ReadOnlyMemory<byte> HeaderBytes, ReadOnlyMemory<byte> Body);
