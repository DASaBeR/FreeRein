namespace FreeRein.Companion.Models;

/// <summary>Well-known normalized <see cref="ChatTranscriptItem.Kind"/> values shared across PC and Mobile.</summary>
public static class ChatItemKind
{
    /// <summary>User prompt bubble.</summary>
    public const string User = "user";

    /// <summary>Collapsible agent thinking / reasoning summary.</summary>
    public const string Thinking = "thinking";

    /// <summary>Collapsible tool call card with input, status, and output.</summary>
    public const string ToolCall = "tool_call";

    /// <summary>Rich Markdown assistant response.</summary>
    public const string Assistant = "assistant";

    /// <summary>Lightweight status, focus, or error pill.</summary>
    public const string Status = "status";
}

/// <summary>Well-known session run states reported across all <c>ISessionBridgeProvider</c> implementations.</summary>
public static class BridgedRunState
{
    /// <summary>Session is idle and ready to accept prompts immediately.</summary>
    public const string Idle = "idle";

    /// <summary>Session is actively running a turn (on PC or dispatched by FreeRein).</summary>
    public const string Running = "running";

    /// <summary>Session is cancelling an active turn.</summary>
    public const string Cancelling = "cancelling";

    /// <summary>Session has permanently exited or been archived.</summary>
    public const string Exited = "exited";
}

/// <summary>
/// Normalized chat item emitted by any <c>ISessionBridgeProvider</c> (Antigravity, Claude Code, Codex)
/// and mirrored live to Mobile for rich Markdown rendering.
/// </summary>
public sealed record ChatTranscriptItem(
    string Id,
    string SessionId,
    long Sequence,
    DateTimeOffset TimestampUtc,
    string Kind,
    string Role,
    string Markdown,
    string? ToolName = null,
    string? ToolSummary = null,
    string? ToolInput = null,
    string? ToolOutput = null,
    string? Status = null,
    string? Model = null);

/// <summary>Summary of a prompt waiting in the Smart Queue for an actively running bridged session.</summary>
public sealed record QueuedPromptInfo(
    string QueueId,
    string SessionId,
    string PeerDeviceId,
    string Preview,
    DateTimeOffset EnqueuedAtUtc,
    string Status = "queued");

/// <summary>Truthful capability and availability profile for a registered <c>ISessionBridgeProvider</c>.</summary>
public sealed record BridgeProviderInfo(
    string ProviderId,
    string DisplayName,
    bool IsAvailable,
    string? DetectedPath,
    bool SupportsDiscovery,
    bool SupportsLiveTail,
    bool SupportsResume,
    bool SupportsCreate,
    string? LimitationsNote = null);

/// <summary>
/// Provider-agnostic summary of a local AI coding session discovered on PC or started through FreeRein.
/// </summary>
public sealed record BridgedSessionSummary(
    string SessionId,
    string ProviderId,
    string ProviderDisplayName,
    string? ProjectId,
    string Title,
    string RunState,
    string Source,
    bool CanSendPrompt,
    bool CanStop,
    DateTimeOffset CreatedAtUtc,
    DateTimeOffset LastActivityUtc,
    int ItemCount,
    int QueuedPromptCount = 0,
    string? LastPreview = null,
    int SubscribedPeerCount = 0);

/// <summary>Bounded page of <see cref="ChatTranscriptItem"/> records returned for history loading or catch-up.</summary>
public sealed record BridgedSessionHistoryPage(
    BridgedSessionSummary Session,
    IReadOnlyList<ChatTranscriptItem> Items,
    bool HasMore,
    int TotalCount,
    IReadOnlyList<QueuedPromptInfo> QueuedPrompts);

/// <summary>Request options for starting a new bridged session in an approved <c>ProjectRegistry</c> folder.</summary>
public sealed record CreateBridgedSessionRequest(
    string ProviderId,
    string ProjectId,
    string PeerDeviceId,
    string? InitialPrompt = null,
    string? Title = null,
    string? Model = null,
    string? Mode = null);

/// <summary>Result of submitting a prompt to a bridged session (dispatched immediately or queued while busy).</summary>
public sealed record PromptDispatchResult(
    bool Accepted,
    bool Queued,
    string RunState,
    string? QueueId = null,
    string? Error = null);

