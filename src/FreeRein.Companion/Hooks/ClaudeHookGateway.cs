using System.Collections.Concurrent;
using System.Text.Json;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;

namespace FreeRein.Companion.Hooks;

/// <summary>Metadata of the last hook call (never its content), shown on the dashboard so the user can see hooks work.</summary>
public sealed record ClaudeHookCall(string Event, string? ToolName, string? SessionId, DateTimeOffset AtUtc);

/// <summary>
/// Receives Claude Code's <c>http</c> hooks on loopback (Phase 11C-1). Every request must carry the per-install secret.
/// In 11C-1 the gateway answers "no decision", so Claude Code behaves exactly as without FreeRein; 11C-2 and 11C-3 hand
/// questions and approvals to the user's devices.
/// </summary>
public sealed class ClaudeHookGateway
{
    /// <summary>Largest hook request body accepted (tool inputs such as file writes can be large).</summary>
    public const int MaxBodyBytes = 1024 * 1024;

    private readonly ClaudeHookSecretStore secretStore;
    private readonly ClaudeQuestionBroker? questions;
    private readonly ClaudeApprovalBroker? approvals;
    private readonly ClaudeSessionStopper? stopper;
    private readonly TimeProvider timeProvider;
    private readonly ConcurrentDictionary<string, ClaudeHookCall> lastCalls = new(StringComparer.Ordinal);

    /// <summary>Creates the gateway.</summary>
    public ClaudeHookGateway(
        ClaudeHookSecretStore secretStore,
        ClaudeQuestionBroker? questions = null,
        TimeProvider? timeProvider = null,
        ClaudeApprovalBroker? approvals = null,
        ClaudeSessionStopper? stopper = null)
    {
        ArgumentNullException.ThrowIfNull(secretStore);
        this.secretStore = secretStore;
        this.questions = questions;
        this.approvals = approvals;
        this.stopper = stopper;
        this.timeProvider = timeProvider ?? TimeProvider.System;
    }

    /// <summary>The most recent accepted hook call of any event, if any.</summary>
    public ClaudeHookCall? LastCall => lastCalls.Values.OrderByDescending(c => c.AtUtc).FirstOrDefault();

    /// <summary>The most recent accepted call per hook event, newest first.</summary>
    public IReadOnlyList<ClaudeHookCall> LastCallPerEvent => [.. lastCalls.Values.OrderByDescending(c => c.AtUtc)];

    /// <summary>Maps the hook endpoints.</summary>
    public static void Map(IEndpointRouteBuilder app)
    {
        ArgumentNullException.ThrowIfNull(app);
        app.MapPost(ClaudeHookInstaller.PreToolUsePath, (HttpContext ctx, ClaudeHookGateway gateway) =>
            gateway.HandleAsync(ctx, "PreToolUse"));
        app.MapPost(ClaudeHookInstaller.PermissionRequestPath, (HttpContext ctx, ClaudeHookGateway gateway) =>
            gateway.HandleAsync(ctx, "PermissionRequest"));
        app.MapPost(CodexHookInstaller.PermissionRequestPath, (HttpContext ctx, ClaudeHookGateway gateway) =>
            gateway.HandleCodexAsync(ctx));
    }

    /// <summary>The most recent accepted Codex hook call, if any (11C-6).</summary>
    public ClaudeHookCall? LastCodexCall { get; private set; }

    /// <summary>Handles one Claude Code hook request.</summary>
    public Task<IResult> HandleAsync(HttpContext context, string expectedEvent) =>
        HandleCoreAsync(context, expectedEvent, ClaudeApprovalBroker.ClaudeAgent);

    /// <summary>
    /// Handles a Codex <c>PermissionRequest</c> hook (11C-6), forwarded by FreeRein's script because Codex has no
    /// <c>http</c> hooks. Same secret, input and answer as Claude Code's approval hook.
    /// </summary>
    public Task<IResult> HandleCodexAsync(HttpContext context) =>
        HandleCoreAsync(context, "PermissionRequest", ClaudeApprovalBroker.CodexAgent);

    private async Task<IResult> HandleCoreAsync(HttpContext context, string expectedEvent, string agent)
    {
        ArgumentNullException.ThrowIfNull(context);
        bool codex = agent == ClaudeApprovalBroker.CodexAgent;
        if (!secretStore.Matches(context.Request.Headers[ClaudeHookInstaller.TokenHeader].ToString()))
        {
            return Results.Unauthorized();
        }

        if (context.Request.ContentLength is > MaxBodyBytes)
        {
            return Results.StatusCode(StatusCodes.Status413PayloadTooLarge);
        }

        byte[]? body = await ReadLimitedAsync(context.Request.Body, context.RequestAborted).ConfigureAwait(false);
        if (body is null)
        {
            return Results.StatusCode(StatusCodes.Status413PayloadTooLarge);
        }

        string? eventName;
        string? toolName;
        string? sessionId;
        JsonElement root;
        try
        {
            using JsonDocument doc = JsonDocument.Parse(body);
            root = doc.RootElement.Clone();
            if (root.ValueKind != JsonValueKind.Object)
            {
                return Results.BadRequest();
            }

            eventName = ReadString(root, "hook_event_name");
            toolName = ReadString(root, "tool_name");
            sessionId = ReadString(root, "session_id");
        }
        catch (JsonException)
        {
            return Results.BadRequest();
        }

        if (!string.Equals(eventName, expectedEvent, StringComparison.Ordinal))
        {
            return Results.BadRequest();
        }

        var call = new ClaudeHookCall(expectedEvent, Truncate(toolName, 80), Truncate(sessionId, 64), timeProvider.GetUtcNow());
        if (codex)
        {
            LastCodexCall = call;
        }
        else
        {
            lastCalls[expectedEvent] = call;
        }

        // Questions go to the user's devices while they are away (11C-2). The hook request stays open until answered;
        // Claude Code dropping it cancels the cards.
        // A Stop from a device (11C-7b) ends the turn at the session's next tool call, before anything else.
        if (!codex && stopper is not null && expectedEvent == "PreToolUse" && stopper.TryConsume(sessionId) is { } stop)
        {
            return Results.Text(stop, "application/json; charset=utf-8");
        }

        if (!codex && questions is not null && expectedEvent == "PreToolUse" && toolName == "AskUserQuestion")
        {
            string? decision = await questions.HandlePreToolUseAsync(root, context.RequestAborted).ConfigureAwait(false);
            if (decision is not null)
            {
                return Results.Text(decision, "application/json");
            }
        }

        // Tool approvals go to the user's devices while they are away (11C-4). AskUserQuestion also reaches
        // PermissionRequest right after PreToolUse; it is a question, never a tool approval, so it is always passed
        // through (11C-1 finding; the approval broker refuses it too).
        if (approvals is not null && expectedEvent == "PermissionRequest" && toolName != "AskUserQuestion")
        {
            string? decision = await approvals.HandlePermissionRequestAsync(root, context.RequestAborted, agent).ConfigureAwait(false);
            if (decision is not null)
            {
                return Results.Text(decision, "application/json; charset=utf-8");
            }
        }

        // No decision: Claude Code continues as if no hook were installed (asks in VS Code as usual).
        return Results.Json(new { });
    }

    private static async Task<byte[]?> ReadLimitedAsync(Stream body, CancellationToken ct)
    {
        using var buffer = new MemoryStream();
        byte[] chunk = new byte[16 * 1024];
        int read;
        while ((read = await body.ReadAsync(chunk, ct).ConfigureAwait(false)) > 0)
        {
            if (buffer.Length + read > MaxBodyBytes)
            {
                return null;
            }

            buffer.Write(chunk, 0, read);
        }

        return buffer.ToArray();
    }

    private static string? ReadString(JsonElement obj, string name) =>
        obj.TryGetProperty(name, out JsonElement el) && el.ValueKind == JsonValueKind.String ? el.GetString() : null;

    private static string? Truncate(string? value, int max) =>
        value is null || value.Length <= max ? value : value[..max];
}
