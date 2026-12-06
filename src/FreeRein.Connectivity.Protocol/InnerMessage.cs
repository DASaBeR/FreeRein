using System.Text.Json;

namespace FreeRein.Connectivity.Protocol;

/// <summary>
/// A decrypted application message (protocol doc section 5): <c>{seq, ts, kind, corr?, body}</c>.
/// </summary>
/// <param name="Seq">Monotonic per direction and pair. The wire spec says u64; v1 restricts it to 0..2^53-1 so JSON numbers stay exact in TypeScript.</param>
/// <param name="Ts">Sender clock in milliseconds since the Unix epoch. Informational only, never used for security.</param>
/// <param name="Kind">Allowlisted message kind, for example <c>agent.stream</c>.</param>
/// <param name="Corr">Optional correlation ID for request and response pairs.</param>
/// <param name="Body">The kind-specific body: a JSON object, validated against the schema.</param>
public sealed record InnerMessage(ulong Seq, long Ts, string Kind, string? Corr, JsonElement Body);
