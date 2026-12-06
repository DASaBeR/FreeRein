using System.Collections.Concurrent;
using System.Diagnostics;
using System.Text.Json;
using FreeRein.Companion.Connectivity;
using FreeRein.Connectivity;
using FreeRein.Connectivity.Protocol;
using FreeRein.Connectivity.Transport;

namespace FreeRein.Companion.Adapters;

/// <summary>Snapshot of one running or exited local agent session.</summary>
public sealed record AgentSessionInfo(
    string SessionId,
    string Agent,
    string ProjectId,
    string State,
    DateTimeOffset StartedAtUtc);

/// <summary>
/// Boundary between FreeRein connectivity and a local AI coding agent (Claude Code, Codex, OpenCode, etc.).
/// All AI-provider requests originate strictly from the local agent process started by this adapter.
/// </summary>
public interface IAgentAdapter
{
    /// <summary>Stable adapter identifier (for example <c>claude-code</c>, <c>codex</c>, <c>opencode</c>).</summary>
    string AgentId { get; }

    /// <summary>Human-readable adapter display name.</summary>
    string DisplayName { get; }

    /// <summary>Starts a local agent session for <paramref name="projectId"/> using validated arguments (never a shell).</summary>
    ValueTask<AgentSessionInfo> StartSessionAsync(
        string projectId,
        IReadOnlyDictionary<string, string>? options,
        CancellationToken cancellationToken);

    /// <summary>Stops a running local agent session.</summary>
    ValueTask<bool> StopSessionAsync(string sessionId, CancellationToken cancellationToken);

    /// <summary>Delivers a user prompt to an active local agent session.</summary>
    ValueTask<bool> SendPromptAsync(string sessionId, string text, CancellationToken cancellationToken);

    /// <summary>Applies an explicit user permission decision (<c>allow</c> or <c>deny</c>) to a pending agent request.</summary>
    ValueTask<bool> ApplyPermissionDecisionAsync(string requestId, string decision, string scope, CancellationToken cancellationToken);

    /// <summary>Lists sessions owned by this adapter.</summary>
    ValueTask<IReadOnlyList<AgentSessionInfo>> ListSessionsAsync(CancellationToken cancellationToken);
}

/// <summary>
/// Registry of local <see cref="IAgentAdapter"/> instances plus session-to-project/adapter tracking.
/// </summary>
public sealed class AgentAdapterRegistry
{
    private readonly ConcurrentDictionary<string, IAgentAdapter> adapters = new(StringComparer.Ordinal);
    private readonly ConcurrentDictionary<string, (string AgentId, string ProjectId)> sessions = new(StringComparer.Ordinal);

    /// <summary>Registers a local agent adapter.</summary>
    public void Register(IAgentAdapter adapter)
    {
        ArgumentNullException.ThrowIfNull(adapter);
        if (!SafeAgentArgumentBuilder.IsSafeIdentifier(adapter.AgentId))
        {
            throw new ArgumentException($"Invalid adapter identifier '{adapter.AgentId}'.", nameof(adapter));
        }

        adapters[adapter.AgentId] = adapter;
    }

    /// <summary>Returns all registered adapters.</summary>
    public IReadOnlyList<IAgentAdapter> ListAdapters() => adapters.Values.ToArray();

    /// <summary>Looks up a registered adapter by ID.</summary>
    public bool TryGetAdapter(string agentId, out IAgentAdapter? adapter) => adapters.TryGetValue(agentId, out adapter);

    /// <summary>Records a started session for routing prompts/stops and policy project checks.</summary>
    public void TrackSession(AgentSessionInfo session)
    {
        ArgumentNullException.ThrowIfNull(session);
        sessions[session.SessionId] = (session.Agent, session.ProjectId);
    }

    /// <summary>Returns the project ID associated with <paramref name="sessionId"/>, or <see langword="null"/> if unknown.</summary>
    public string? ResolveProjectId(string sessionId) =>
        sessions.TryGetValue(sessionId, out (string AgentId, string ProjectId) info) ? info.ProjectId : null;

    /// <summary>Returns the adapter owning <paramref name="sessionId"/>, or <see langword="null"/> if unknown.</summary>
    public IAgentAdapter? ResolveAdapterForSession(string sessionId) =>
        sessions.TryGetValue(sessionId, out (string AgentId, string ProjectId) info) &&
        adapters.TryGetValue(info.AgentId, out IAgentAdapter? adapter)
            ? adapter
            : null;
}

/// <summary>
/// Wires protocol v1 <see cref="MessageRouter"/> kinds to <see cref="AgentAdapterRegistry"/> and
/// <see cref="PermissionRequestTracker"/> (roadmap 6B). Always wrap the resulting <see cref="MessageRouter"/>
/// in <see cref="AuthorizedMessageRouter"/> so ADR-010 pair policy and audit logging are enforced before dispatch.
/// </summary>
public static class AgentAdapterMessageWiring
{
    /// <summary>Registers typed handlers for <c>agent.*</c>, <c>permission.decision</c>, <c>project.list</c>, <c>session.read</c>, and reliability messages (<c>credit</c>, <c>ack</c>, <c>resume</c>).</summary>
    public static void RegisterHandlers(
        MessageRouter router,
        AgentAdapterRegistry registry,
        PermissionRequestTracker permissionTracker,
        PeerStreamBridge? streamBridge = null)
    {
        ArgumentNullException.ThrowIfNull(router);
        ArgumentNullException.ThrowIfNull(registry);
        ArgumentNullException.ThrowIfNull(permissionTracker);

        router.Register("agent.list", (_, _, _) => ValueTask.FromResult(RouteOutcome.Handled));
        router.Register("project.list", (_, _, _) => ValueTask.FromResult(RouteOutcome.Handled));
        router.Register("session.read", (_, _, _) => ValueTask.FromResult(RouteOutcome.Handled));

        router.Register("credit", async (peerDeviceId, message, ct) =>
        {
            if (streamBridge is not null &&
                message.Body.TryGetProperty("stream", out JsonElement sEl) && sEl.ValueKind == JsonValueKind.String &&
                message.Body.TryGetProperty("bytes", out JsonElement bEl) && bEl.TryGetInt64(out long bytes) &&
                bytes > 0)
            {
                await streamBridge.HandleCreditAsync(peerDeviceId, sEl.GetString()!, bytes, ct).ConfigureAwait(false);
            }

            return RouteOutcome.Handled;
        });

        router.Register("ack", (peerDeviceId, message, _) =>
        {
            if (streamBridge is not null &&
                message.Body.TryGetProperty("upTo", out JsonElement uEl) && uEl.TryGetUInt64(out ulong upTo))
            {
                streamBridge.HandleAck(peerDeviceId, upTo);
            }

            return ValueTask.FromResult(RouteOutcome.Handled);
        });

        router.Register("resume", async (peerDeviceId, message, ct) =>
        {
            if (streamBridge is not null &&
                message.Body.TryGetProperty("lastSeqReceived", out JsonElement lEl) && lEl.TryGetUInt64(out ulong lastSeq))
            {
                await streamBridge.HandleResumeAsync(peerDeviceId, lastSeq, message.Corr, ct).ConfigureAwait(false);
            }

            return RouteOutcome.Handled;
        });

        router.Register("agent.start", async (peerDeviceId, message, ct) =>
        {
            string agent = message.Body.GetProperty("agent").GetString()!;
            string projectId = message.Body.GetProperty("projectId").GetString()!;
            if (!registry.TryGetAdapter(agent, out IAgentAdapter? adapter) || adapter is null)
            {
                return RouteOutcome.UnsupportedKind;
            }

            Dictionary<string, string>? opts = null;
            if (message.Body.TryGetProperty("options", out JsonElement optEl) && optEl.ValueKind == JsonValueKind.Object)
            {
                opts = new Dictionary<string, string>(StringComparer.Ordinal);
                foreach (JsonProperty p in optEl.EnumerateObject())
                {
                    if (p.Value.ValueKind == JsonValueKind.String)
                    {
                        opts[p.Name] = p.Value.GetString()!;
                    }
                }
            }

            AgentSessionInfo started = adapter is LiveProcessAgentAdapter liveAdapter
                ? await liveAdapter.StartSessionForPeerAsync(peerDeviceId, projectId, opts, ct).ConfigureAwait(false)
                : await adapter.StartSessionAsync(projectId, opts, ct).ConfigureAwait(false);
            registry.TrackSession(started);
            return RouteOutcome.Handled;
        });

        router.Register("agent.stop", async (_, message, ct) =>
        {
            string sessionId = message.Body.GetProperty("sessionId").GetString()!;
            IAgentAdapter? adapter = registry.ResolveAdapterForSession(sessionId);
            if (adapter is null)
            {
                return RouteOutcome.Failed;
            }

            bool stopped = await adapter.StopSessionAsync(sessionId, ct).ConfigureAwait(false);
            return stopped ? RouteOutcome.Handled : RouteOutcome.Failed;
        });

        router.Register("agent.prompt", async (_, message, ct) =>
        {
            string sessionId = message.Body.GetProperty("sessionId").GetString()!;
            string text = message.Body.GetProperty("text").GetString()!;
            IAgentAdapter? adapter = registry.ResolveAdapterForSession(sessionId);
            if (adapter is null)
            {
                return RouteOutcome.Failed;
            }

            bool sent = await adapter.SendPromptAsync(sessionId, text, ct).ConfigureAwait(false);
            return sent ? RouteOutcome.Handled : RouteOutcome.Failed;
        });

        router.Register("permission.decision", async (peerDeviceId, message, ct) =>
        {
            string requestId = message.Body.GetProperty("requestId").GetString()!;
            string decision = message.Body.GetProperty("decision").GetString()!;
            string scope = message.Body.GetProperty("scope").GetString()!;

            // Never auto-approve: must match an active pending request for this authenticated peer.
            if (!permissionTracker.TryResolveDecision(requestId, peerDeviceId, decision))
            {
                return RouteOutcome.NotAuthorized;
            }

            foreach (IAgentAdapter adapter in registry.ListAdapters())
            {
                if (await adapter.ApplyPermissionDecisionAsync(requestId, decision, scope, ct).ConfigureAwait(false))
                {
                    return RouteOutcome.Handled;
                }
            }

            return RouteOutcome.Handled;
        });
    }
}

/// <summary>
/// Built-in local process adapter template (uses <see cref="SafeAgentArgumentBuilder"/> and
/// <see cref="ProcessStartInfo.UseShellExecute"/> = <see langword="false"/> so no shell is ever invoked).
/// </summary>
public sealed class LocalProcessAgentAdapter : IAgentAdapter
{
    private readonly string executablePath;
    private readonly ConcurrentDictionary<string, AgentSessionInfo> sessions = new(StringComparer.Ordinal);
    private readonly TimeProvider timeProvider;

    /// <summary>Creates a local process adapter for a specific agent CLI executable.</summary>
    public LocalProcessAgentAdapter(string agentId, string displayName, string executablePath, TimeProvider? timeProvider = null)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(agentId);
        ArgumentException.ThrowIfNullOrWhiteSpace(displayName);
        ArgumentException.ThrowIfNullOrWhiteSpace(executablePath);

        AgentId = agentId;
        DisplayName = displayName;
        this.executablePath = executablePath;
        this.timeProvider = timeProvider ?? TimeProvider.System;
    }

    /// <inheritdoc />
    public string AgentId { get; }

    /// <inheritdoc />
    public string DisplayName { get; }

    /// <summary>Builds a safe <see cref="ProcessStartInfo"/> (never <c>UseShellExecute = true</c>).</summary>
    public ProcessStartInfo BuildStartInfo(string projectId, IReadOnlyDictionary<string, string>? options = null)
    {
        IReadOnlyList<string> argv = SafeAgentArgumentBuilder.BuildStartArguments(AgentId, projectId, options);
        var psi = new ProcessStartInfo
        {
            FileName = executablePath,
            UseShellExecute = false,
            RedirectStandardInput = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            CreateNoWindow = true,
        };
        foreach (string arg in argv)
        {
            psi.ArgumentList.Add(arg);
        }

        return psi;
    }

    /// <inheritdoc />
    public ValueTask<AgentSessionInfo> StartSessionAsync(
        string projectId,
        IReadOnlyDictionary<string, string>? options,
        CancellationToken cancellationToken)
    {
        _ = BuildStartInfo(projectId, options);
        string id = $"{AgentId}-{Guid.NewGuid():N}"[..20];
        var info = new AgentSessionInfo(id, AgentId, projectId, "started", timeProvider.GetUtcNow());
        sessions[id] = info;
        return ValueTask.FromResult(info);
    }

    /// <inheritdoc />
    public ValueTask<bool> StopSessionAsync(string sessionId, CancellationToken cancellationToken)
    {
        if (sessions.TryGetValue(sessionId, out AgentSessionInfo? existing))
        {
            sessions[sessionId] = existing with { State = "exited" };
            return ValueTask.FromResult(true);
        }

        return ValueTask.FromResult(false);
    }

    /// <inheritdoc />
    public ValueTask<bool> SendPromptAsync(string sessionId, string text, CancellationToken cancellationToken) =>
        ValueTask.FromResult(sessions.TryGetValue(sessionId, out AgentSessionInfo? s) && s.State != "exited");

    /// <inheritdoc />
    public ValueTask<bool> ApplyPermissionDecisionAsync(string requestId, string decision, string scope, CancellationToken cancellationToken) =>
        ValueTask.FromResult(decision is "allow" or "deny");

    /// <inheritdoc />
    public ValueTask<IReadOnlyList<AgentSessionInfo>> ListSessionsAsync(CancellationToken cancellationToken) =>
        ValueTask.FromResult<IReadOnlyList<AgentSessionInfo>>(sessions.Values.ToArray());
}

