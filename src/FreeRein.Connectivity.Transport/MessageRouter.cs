using System.Collections.Concurrent;
using System.Text.Json;
using FreeRein.Connectivity.Protocol;

namespace FreeRein.Connectivity.Transport;

/// <summary>Typed handler delegate for an allowlisted application message kind.</summary>
public delegate ValueTask<RouteOutcome> MessageKindHandler(
    string peerDeviceId,
    InnerMessage message,
    CancellationToken cancellationToken);

/// <summary>
/// Registry-based <see cref="IMessageRouter"/> that dispatches validated messages by <c>kind</c>.
/// Unknown or unregistered kinds return <see cref="RouteOutcome.UnsupportedKind"/> so the caller replies with
/// <c>error{UNSUPPORTED_KIND}</c>. Contains no agent execution logic.
/// </summary>
public sealed class MessageRouter : IMessageRouter
{
    private readonly ConcurrentDictionary<string, MessageKindHandler> handlers = new(StringComparer.Ordinal);
    private readonly MessageSchema schema;

    /// <summary>Creates a router backed by the default protocol schema.</summary>
    public MessageRouter()
        : this(MessageSchema.Default)
    {
    }

    /// <summary>Creates a router backed by an explicit <see cref="MessageSchema"/>.</summary>
    public MessageRouter(MessageSchema schema)
    {
        ArgumentNullException.ThrowIfNull(schema);
        this.schema = schema;
    }

    /// <summary>Registers or replaces a handler for an allowlisted message kind.</summary>
    public void Register(string kind, MessageKindHandler handler)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(kind);
        ArgumentNullException.ThrowIfNull(handler);
        if (!schema.TryGetKind(kind, out _))
        {
            throw new ArgumentException($"Message kind '{kind}' is not on the protocol allowlist.", nameof(kind));
        }

        handlers[kind] = handler;
    }

    /// <summary>Registers a stub handler for an allowlisted kind that simply returns <see cref="RouteOutcome.Handled"/>.</summary>
    public void RegisterStub(string kind) =>
        Register(kind, static (_, _, _) => ValueTask.FromResult(RouteOutcome.Handled));

    /// <summary>All currently registered message kinds.</summary>
    public IReadOnlyCollection<string> RegisteredKinds => (IReadOnlyCollection<string>)handlers.Keys;

    /// <inheritdoc />
    public async ValueTask<RouteOutcome> RouteAsync(string peerDeviceId, InnerMessage message, CancellationToken cancellationToken)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(peerDeviceId);
        ArgumentNullException.ThrowIfNull(message);
        cancellationToken.ThrowIfCancellationRequested();

        if (!schema.TryGetKind(message.Kind, out _))
        {
            return RouteOutcome.UnsupportedKind;
        }

        if (!handlers.TryGetValue(message.Kind, out MessageKindHandler? handler))
        {
            return RouteOutcome.UnsupportedKind;
        }

        try
        {
            return await handler(peerDeviceId, message, cancellationToken).ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
            throw;
        }
        catch (Exception)
        {
            // A faulty handler must not take the authenticated connection (and every other message on it) down.
            // The exception is deliberately not logged here: it may carry message content.
            return RouteOutcome.Failed;
        }
    }

    /// <summary>
    /// Routes <paramref name="message"/> and, when <see cref="RouteOutcome.UnsupportedKind"/> or
    /// <see cref="RouteOutcome.NotAuthorized"/> is returned, sends the corresponding <c>error</c> message on
    /// <paramref name="channel"/>.
    /// </summary>
    public async ValueTask<RouteOutcome> RouteAndReplyAsync(
        ISecureChannel channel,
        InnerMessage message,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(channel);
        ArgumentNullException.ThrowIfNull(message);

        RouteOutcome outcome = await RouteAsync(channel.PeerDeviceId, message, cancellationToken).ConfigureAwait(false);
        if (outcome == RouteOutcome.UnsupportedKind)
        {
            await SendErrorAsync(channel, ProtocolErrorCode.UnsupportedKind, message.Corr, retryable: false, cancellationToken).ConfigureAwait(false);
        }
        else if (outcome == RouteOutcome.NotAuthorized)
        {
            await SendErrorAsync(channel, ProtocolErrorCode.NotAuthorized, message.Corr, retryable: false, cancellationToken).ConfigureAwait(false);
        }

        return outcome;
    }

    /// <summary>Creates a protocol <c>error</c> body JSON element.</summary>
    public static JsonElement CreateErrorBody(ProtocolErrorCode code, string? corr, bool retryable)
    {
        string wireCode = ProtocolErrorCodeWire.ToWire(code)
            ?? throw new ArgumentOutOfRangeException(nameof(code));
        using var doc = JsonDocument.Parse(
            corr is null
                ? $"{{\"code\":\"{wireCode}\",\"retryable\":{(retryable ? "true" : "false")}}}"
                : $"{{\"corr\":{JsonSerializer.Serialize(corr)},\"code\":\"{wireCode}\",\"retryable\":{(retryable ? "true" : "false")}}}");
        return doc.RootElement.Clone();
    }

    private static async ValueTask SendErrorAsync(
        ISecureChannel channel,
        ProtocolErrorCode code,
        string? corr,
        bool retryable,
        CancellationToken cancellationToken)
    {
        JsonElement body = CreateErrorBody(code, corr, retryable);
        await channel.SendAsync("error", corr, body, cancellationToken).ConfigureAwait(false);
    }
}
