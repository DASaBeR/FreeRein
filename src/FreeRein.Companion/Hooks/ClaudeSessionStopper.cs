using System.Collections.Concurrent;
using System.Text.Json.Nodes;

namespace FreeRein.Companion.Hooks;

/// <summary>The hook answers that stop Claude Code (Phase 11C-7b, verified live in the 11C-7 spike).</summary>
public static class ClaudeStopOutput
{
    /// <summary>What Claude and the VS Code panel are told.</summary>
    public const string Reason = "Stopped from FreeRein: the user pressed Stop. Do not continue; wait for the user's next message.";

    /// <summary>
    /// <c>PreToolUse</c>: deny the tool and end the turn. <c>continue: false</c> alone ends the turn but still runs the
    /// tool (11C-7 spike), so both are needed.
    /// </summary>
    public static string PreToolUse() => new JsonObject
    {
        ["continue"] = false,
        ["stopReason"] = Reason,
        ["hookSpecificOutput"] = new JsonObject
        {
            ["hookEventName"] = "PreToolUse",
            ["permissionDecision"] = "deny",
            ["permissionDecisionReason"] = Reason,
        },
    }.ToJsonString();

    /// <summary><c>PermissionRequest</c>: deny the call and end the turn.</summary>
    public static string PermissionRequest() => new JsonObject
    {
        ["continue"] = false,
        ["stopReason"] = Reason,
        ["hookSpecificOutput"] = new JsonObject
        {
            ["hookEventName"] = "PermissionRequest",
            ["decision"] = new JsonObject { ["behavior"] = "deny", ["message"] = Reason },
        },
    }.ToJsonString();
}

/// <summary>
/// Stops a Claude Code session running in VS Code from a device (Phase 11C-7b). Hooks cannot interrupt Claude, so a
/// stop takes effect at the session's next tool call: the <c>PreToolUse</c> hook denies it and ends the turn. A question
/// or approval the session is already waiting on in a hook ends at once, with the same answer.
/// </summary>
/// <remarks>
/// <list type="bullet">
/// <item>Only when FreeRein's Claude Code hooks are installed; otherwise the stop is refused, so the device never
/// believes a stop that cannot happen.</item>
/// <item>An armed stop lapses after <see cref="DefaultWindow"/>, so a turn that ended without another tool call does
/// not stop a later turn the user starts at the PC.</item>
/// <item>The requesting device is told <c>requested</c>, then <c>stopped</c> or <c>expired</c>.</item>
/// <item>The caller checks the device's right (<c>mayStopAgents</c> and the workspace) first.</item>
/// </list>
/// </remarks>
public sealed class ClaudeSessionStopper : IDisposable
{
    /// <summary>How long an armed stop waits for the session's next tool call.</summary>
    public static readonly TimeSpan DefaultWindow = TimeSpan.FromMinutes(3);

    private static readonly TimeSpan InstalledCacheTime = TimeSpan.FromSeconds(10);

    private readonly ClaudeQuestionBroker questions;
    private readonly ClaudeApprovalBroker approvals;
    private readonly Func<bool> hooksInstalled;
    private readonly IClaudeQuestionNotifier notifier;
    private readonly TimeProvider timeProvider;
    private readonly TimeSpan window;
    private readonly ConcurrentDictionary<string, ArmedStop> armed = new(StringComparer.Ordinal);
    private readonly object cacheGate = new();
    private (bool Value, DateTimeOffset At)? installedCache;

    /// <summary>Creates the stopper.</summary>
    /// <param name="questions">Ends questions the session is waiting on.</param>
    /// <param name="approvals">Ends approvals the session is waiting on.</param>
    /// <param name="hooksInstalled">Whether FreeRein's Claude Code hooks are installed and current.</param>
    /// <param name="notifier">Tells the requesting device how the stop went.</param>
    /// <param name="timeProvider">Clock for the window.</param>
    /// <param name="window">How long an armed stop waits; default <see cref="DefaultWindow"/>.</param>
    public ClaudeSessionStopper(
        ClaudeQuestionBroker questions,
        ClaudeApprovalBroker approvals,
        Func<bool> hooksInstalled,
        IClaudeQuestionNotifier notifier,
        TimeProvider? timeProvider = null,
        TimeSpan? window = null)
    {
        ArgumentNullException.ThrowIfNull(questions);
        ArgumentNullException.ThrowIfNull(approvals);
        ArgumentNullException.ThrowIfNull(hooksInstalled);
        ArgumentNullException.ThrowIfNull(notifier);
        this.questions = questions;
        this.approvals = approvals;
        this.hooksInstalled = hooksInstalled;
        this.notifier = notifier;
        this.timeProvider = timeProvider ?? TimeProvider.System;
        this.window = window ?? DefaultWindow;
    }

    /// <summary>Whether the hooks are installed (cached for a few seconds: session lists ask for every row).</summary>
    public bool HooksAvailable
    {
        get
        {
            lock (cacheGate)
            {
                DateTimeOffset now = timeProvider.GetUtcNow();
                if (installedCache is { } c && now - c.At < InstalledCacheTime)
                {
                    return c.Value;
                }

                bool value = hooksInstalled();
                installedCache = (value, now);
                return value;
            }
        }
    }

    /// <summary>
    /// Whether a device may be offered Stop for a session that FreeRein did not start: the hooks are installed and the
    /// session is running or waiting on the user in a hook.
    /// </summary>
    public bool CanStop(string sessionId, bool running) =>
        HooksAvailable && (running || questions.HasPending(sessionId) || approvals.HasPending(sessionId));

    /// <summary>True while a stop is armed for <paramref name="sessionId"/> and has not lapsed.</summary>
    public bool IsArmed(string sessionId) =>
        armed.TryGetValue(sessionId, out ArmedStop? stop) && stop.Until > timeProvider.GetUtcNow();

    /// <summary>
    /// Stops the session for <paramref name="peerDeviceId"/>: ends what it waits on now, else arms a stop for its next
    /// tool call. Returns false when the hooks are not installed (nothing could stop it).
    /// </summary>
    public async Task<bool> RequestStopAsync(string sessionId, string peerDeviceId, CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(sessionId);
        if (!HooksAvailable)
        {
            return false;
        }

        // Claude is blocked in a hook: answering that hook with a stop ends the turn right away.
        int ended = questions.StopSession(sessionId) + approvals.StopSession(sessionId);
        if (ended > 0)
        {
            await PushAsync(peerDeviceId, sessionId, "stopped", "Claude Code stopped.", cancellationToken).ConfigureAwait(false);
            return true;
        }

        var stop = new ArmedStop(peerDeviceId, timeProvider.GetUtcNow() + window);
        if (armed.TryGetValue(sessionId, out ArmedStop? previous))
        {
            previous.Timer?.Dispose();
        }

        armed[sessionId] = stop;
        stop.Timer = timeProvider.CreateTimer(_ => _ = LapseAsync(sessionId, stop), null, window, Timeout.InfiniteTimeSpan);
        await PushAsync(peerDeviceId, sessionId, "requested", "Claude Code stops at its next step.", cancellationToken).ConfigureAwait(false);
        return true;
    }

    /// <summary>
    /// Called by the <c>PreToolUse</c> hook: returns the stop answer when a stop is armed for the session (and disarms
    /// it), else <see langword="null"/>.
    /// </summary>
    public string? TryConsume(string? sessionId)
    {
        if (string.IsNullOrEmpty(sessionId) || !armed.TryRemove(sessionId, out ArmedStop? stop))
        {
            return null;
        }

        stop.Timer?.Dispose();
        if (stop.Until <= timeProvider.GetUtcNow())
        {
            return null;
        }

        _ = PushAsync(stop.Peer, sessionId, "stopped", "Claude Code stopped.", CancellationToken.None);
        return ClaudeStopOutput.PreToolUse();
    }

    /// <inheritdoc />
    public void Dispose()
    {
        foreach (ArmedStop stop in armed.Values)
        {
            stop.Timer?.Dispose();
        }

        armed.Clear();
    }

    private async Task LapseAsync(string sessionId, ArmedStop stop)
    {
        // Only this request: a newer stop for the same session replaced it and keeps its own timer.
        if (armed.TryRemove(new KeyValuePair<string, ArmedStop>(sessionId, stop)))
        {
            await PushAsync(stop.Peer, sessionId, "expired", "Claude Code did not reach another step, so nothing was stopped.", CancellationToken.None).ConfigureAwait(false);
        }
    }

    private async Task PushAsync(string peer, string sessionId, string status, string message, CancellationToken cancellationToken)
    {
        try
        {
            await notifier.PushStopStateAsync(peer, sessionId, status, message, cancellationToken).ConfigureAwait(false);
        }
        catch (Exception)
        {
            // Best effort: the device may have gone; the stop itself still applies.
        }
    }

    private sealed class ArmedStop(string peer, DateTimeOffset until)
    {
        public string Peer { get; } = peer;

        public DateTimeOffset Until { get; } = until;

        public ITimer? Timer { get; set; }
    }
}
