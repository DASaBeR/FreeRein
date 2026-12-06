using FreeRein.Companion.Models;
using FreeRein.Companion.Storage;

namespace FreeRein.Companion.Bridge;

/// <summary>Active live-tail subscription handle for a bridged external agent session.</summary>
public interface ISessionLiveSubscription : IAsyncDisposable
{
    /// <summary>Native session identifier being tailed.</summary>
    string SessionId { get; }
}

/// <summary>
/// Provider-agnostic contract bridging local AI coding agent sessions (Google Antigravity,
/// Claude Code, OpenAI Codex, etc.) to FreeRein Mobile clients without requiring a PC chat UI.
/// </summary>
public interface ISessionBridgeProvider
{
    /// <summary>Stable canonical provider identifier (for example <c>antigravity</c>, <c>claude-code</c>, <c>codex</c>).</summary>
    string ProviderId { get; }

    /// <summary>Human-readable provider name shown on Mobile and PC bridge status.</summary>
    string DisplayName { get; }

    /// <summary>Optional alternate identifiers mapped to this provider (for example <c>agy</c>).</summary>
    IReadOnlyList<string> Aliases { get; }

    /// <summary>Returns truthful availability and capability metadata for this provider.</summary>
    BridgeProviderInfo GetProviderInfo();

    /// <summary>
    /// Discovers existing local conversations/sessions and maps them to approved <paramref name="projects"/>.
    /// </summary>
    ValueTask<IReadOnlyList<BridgedSessionSummary>> DiscoverSessionsAsync(
        IReadOnlyList<RegisteredProject> projects,
        CancellationToken cancellationToken);

    /// <summary>Gets the latest summary for a single <paramref name="sessionId"/>, or <see langword="null"/> if not owned by this provider.</summary>
    ValueTask<BridgedSessionSummary?> GetSessionAsync(
        string sessionId,
        IReadOnlyList<RegisteredProject> projects,
        CancellationToken cancellationToken);

    /// <summary>Reads a bounded page of normalized <see cref="ChatTranscriptItem"/> entries for <paramref name="sessionId"/>.</summary>
    ValueTask<BridgedSessionHistoryPage?> ReadHistoryAsync(
        string sessionId,
        IReadOnlyList<RegisteredProject> projects,
        long? beforeSequence,
        long? afterSequence,
        int limit,
        CancellationToken cancellationToken);

    /// <summary>
    /// Starts live tailing <paramref name="sessionId"/> and invokes <paramref name="onItem"/> /
    /// <paramref name="onSessionUpdated"/> whenever new transcript entries or run-state transitions occur.
    /// </summary>
    ValueTask<ISessionLiveSubscription?> StartLiveTailAsync(
        string sessionId,
        IReadOnlyList<RegisteredProject> projects,
        Func<ChatTranscriptItem, string, ValueTask> onItem,
        Func<BridgedSessionSummary, ValueTask> onSessionUpdated,
        CancellationToken cancellationToken);

    /// <summary>
    /// Creates a brand new native session inside <paramref name="project"/> (visible on PC as well as Mobile)
    /// and optionally dispatches <see cref="CreateBridgedSessionRequest.InitialPrompt"/>.
    /// </summary>
    ValueTask<BridgedSessionSummary> CreateSessionAsync(
        CreateBridgedSessionRequest request,
        RegisteredProject project,
        CancellationToken cancellationToken);

    /// <summary>
    /// Dispatches a follow-up prompt into an existing native session so the turn executes in the
    /// agent's shared local conversation store.
    /// </summary>
    ValueTask<bool> DispatchPromptAsync(
        string sessionId,
        RegisteredProject project,
        string peerDeviceId,
        string text,
        CancellationToken cancellationToken);

    /// <summary>Stops an active turn that was dispatched through FreeRein, if one is running.</summary>
    ValueTask<bool> StopActiveRunAsync(string sessionId, CancellationToken cancellationToken);
}

