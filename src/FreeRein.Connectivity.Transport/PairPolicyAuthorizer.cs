using System.Collections.Concurrent;
using System.Text.Json;
using FreeRein.Connectivity.Protocol;

namespace FreeRein.Connectivity.Transport;

/// <summary>In-memory <see cref="IPairPolicyStore"/> for testing and ephemeral sessions.</summary>
public sealed class InMemoryPairPolicyStore : IPairPolicyStore
{
    private readonly ConcurrentDictionary<string, PairPolicy> policies = new(StringComparer.Ordinal);

    /// <inheritdoc />
    public ValueTask<PairPolicy?> GetPolicyAsync(string peerDeviceId, CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(peerDeviceId);
        return ValueTask.FromResult(policies.TryGetValue(peerDeviceId, out PairPolicy? p) ? p : null);
    }

    /// <inheritdoc />
    public ValueTask SetPolicyAsync(PairPolicy policy, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(policy);
        ArgumentException.ThrowIfNullOrWhiteSpace(policy.PeerDeviceId);
        policies[policy.PeerDeviceId] = policy;
        return ValueTask.CompletedTask;
    }

    /// <inheritdoc />
    public ValueTask<bool> RemovePolicyAsync(string peerDeviceId, CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(peerDeviceId);
        return ValueTask.FromResult(policies.TryRemove(peerDeviceId, out _));
    }

    /// <inheritdoc />
    public ValueTask<IReadOnlyList<PairPolicy>> ListPoliciesAsync(CancellationToken cancellationToken = default) =>
        ValueTask.FromResult<IReadOnlyList<PairPolicy>>(policies.Values.ToArray());
}

/// <summary>
/// Validates agent launch identifiers and builds argv arrays without shell interpolation (ADR-010, threat model <c>Sec_NoShellInjection</c>).
/// </summary>
public static class SafeAgentArgumentBuilder
{
    /// <summary>Returns <see langword="true"/> when <paramref name="identifier"/> is a safe identifier (alphanumeric, <c>_</c>, <c>-</c>, <c>.</c>; no shell metacharacters, whitespace, or path traversal).</summary>
    public static bool IsSafeIdentifier(string? identifier, int maxLength = 64)
    {
        if (string.IsNullOrEmpty(identifier) || identifier.Length > maxLength)
        {
            return false;
        }

        if (identifier.Contains("..", StringComparison.Ordinal))
        {
            return false;
        }

        foreach (char c in identifier)
        {
            bool allowed = c is (>= 'A' and <= 'Z') or (>= 'a' and <= 'z') or (>= '0' and <= '9') or '_' or '-' or '.';
            if (!allowed)
            {
                return false;
            }
        }

        return true;
    }

    /// <summary>
    /// Builds a validated argv list for launching an agent adapter without invoking a shell (<c>UseShellExecute = false</c>).
    /// Throws <see cref="ArgumentException"/> if any field contains shell metacharacters, NUL bytes, or control characters.
    /// </summary>
    public static IReadOnlyList<string> BuildStartArguments(string agent, string projectId, IReadOnlyDictionary<string, string>? options = null)
    {
        if (!IsSafeIdentifier(agent))
        {
            throw new ArgumentException("Agent identifier contains disallowed characters.", nameof(agent));
        }

        if (!IsSafeIdentifier(projectId, maxLength: 128))
        {
            throw new ArgumentException("Project identifier contains disallowed characters.", nameof(projectId));
        }

        List<string> argv = ["--agent", agent, "--project", projectId];
        if (options is not null)
        {
            foreach (KeyValuePair<string, string> kvp in options.OrderBy(k => k.Key, StringComparer.Ordinal))
            {
                if (!IsSafeIdentifier(kvp.Key, maxLength: 48))
                {
                    throw new ArgumentException($"Option key '{kvp.Key}' contains disallowed characters.", nameof(options));
                }

                if (kvp.Value.IndexOfAny(['\0', '\r', '\n']) >= 0)
                {
                    throw new ArgumentException($"Option value for '{kvp.Key}' contains control characters.", nameof(options));
                }

                argv.Add($"--{kvp.Key}");
                argv.Add(kvp.Value);
            }
        }

        return argv;
    }
}

/// <summary>
/// Tracks pending native agent permission prompts forwarded to the Mobile (ADR-010, threat model <c>Perm_NeverAutoApproved</c>).
/// Guarantees that permission prompts are NEVER auto-approved: every prompt stays pending until an authorized Mobile
/// explicitly sends <c>permission.decision</c> (<c>allow</c> or <c>deny</c>) with a matching <c>requestId</c>.
/// </summary>
public sealed class PermissionRequestTracker
{
    private readonly ConcurrentDictionary<string, PendingPermission> pending = new(StringComparer.Ordinal);

    /// <summary>Registers a forwarded agent permission prompt awaiting explicit user decision.</summary>
    public bool TryRegisterPrompt(string requestId, string sessionId, string peerDeviceId)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(requestId);
        ArgumentException.ThrowIfNullOrWhiteSpace(sessionId);
        ArgumentException.ThrowIfNullOrWhiteSpace(peerDeviceId);
        return pending.TryAdd(requestId, new PendingPermission(requestId, sessionId, peerDeviceId));
    }

    /// <summary>Whether <paramref name="requestId"/> is still waiting for an explicit Mobile decision.</summary>
    public bool IsPending(string requestId) => pending.ContainsKey(requestId);

    /// <summary>
    /// Completes a pending prompt when an authorized Mobile device sends an explicit <c>permission.decision</c>.
    /// Returns <see langword="false"/> if the request is unknown, already resolved, or belongs to a different peer.
    /// </summary>
    public bool TryResolveDecision(string requestId, string peerDeviceId, string decision)
    {
        if (decision is not ("allow" or "deny"))
        {
            return false;
        }

        if (!pending.TryGetValue(requestId, out PendingPermission? entry) ||
            !string.Equals(entry.PeerDeviceId, peerDeviceId, StringComparison.Ordinal))
        {
            return false;
        }

        return pending.TryRemove(requestId, out _);
    }

    private sealed record PendingPermission(string RequestId, string SessionId, string PeerDeviceId);
}

/// <summary>
/// Policy-enforcing and auditing <see cref="IMessageRouter"/> decorator (ADR-010, roadmap 6A).
/// Enforces per-pair <see cref="PairPolicy"/> (allowed projects, start/stop/prompt/permission/read capabilities,
/// safe agent/project identifiers) before delegating to the inner <see cref="IMessageRouter"/>, and appends a
/// metadata-only <see cref="AuditEntry"/> to <see cref="IAuditLog"/> for every remote action.
/// </summary>
public sealed class AuthorizedMessageRouter : IMessageRouter
{
    private readonly IMessageRouter inner;
    private readonly IPairPolicyStore policyStore;
    private readonly IAuditLog auditLog;
    private readonly Func<string, string?>? sessionProjectResolver;
    private readonly TimeProvider timeProvider;
    private readonly MessageSchema schema;

    /// <summary>Creates a policy-enforcing, auditing message router.</summary>
    public AuthorizedMessageRouter(
        IMessageRouter inner,
        IPairPolicyStore policyStore,
        IAuditLog auditLog,
        Func<string, string?>? sessionProjectResolver = null,
        TimeProvider? timeProvider = null,
        MessageSchema? schema = null)
    {
        ArgumentNullException.ThrowIfNull(inner);
        ArgumentNullException.ThrowIfNull(policyStore);
        ArgumentNullException.ThrowIfNull(auditLog);

        this.inner = inner;
        this.policyStore = policyStore;
        this.auditLog = auditLog;
        this.sessionProjectResolver = sessionProjectResolver;
        this.timeProvider = timeProvider ?? TimeProvider.System;
        this.schema = schema ?? MessageSchema.Default;
    }

    /// <inheritdoc />
    public async ValueTask<RouteOutcome> RouteAsync(string peerDeviceId, InnerMessage message, CancellationToken cancellationToken)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(peerDeviceId);
        ArgumentNullException.ThrowIfNull(message);
        cancellationToken.ThrowIfCancellationRequested();

        string? projectId = TryReadString(message.Body, "projectId");
        string? sessionId = TryReadString(message.Body, "sessionId");
        string? agent = TryReadString(message.Body, "agent");
        string? requestId = TryReadString(message.Body, "requestId");
        string? decision = string.Equals(message.Kind, "permission.decision", StringComparison.Ordinal)
            ? TryReadString(message.Body, "decision")
            : null;

        // 1. Enforce protocol v1 allowlist first (no arbitrary command execution kinds).
        if (!schema.TryGetKind(message.Kind, out _))
        {
            await WriteAuditAsync(peerDeviceId, message, RouteOutcome.UnsupportedKind, projectId, sessionId, agent, requestId, decision, "kind not on v1 allowlist", cancellationToken).ConfigureAwait(false);
            return RouteOutcome.UnsupportedKind;
        }

        // 2. Fail-closed policy lookup.
        PairPolicy? policy = await policyStore.GetPolicyAsync(peerDeviceId, cancellationToken).ConfigureAwait(false);
        if (policy is null)
        {
            await WriteAuditAsync(peerDeviceId, message, RouteOutcome.NotAuthorized, projectId, sessionId, agent, requestId, decision, "no pair policy configured", cancellationToken).ConfigureAwait(false);
            return RouteOutcome.NotAuthorized;
        }

        if (policy.AllowedMessageKinds is not null && !policy.AllowedMessageKinds.Contains(message.Kind))
        {
            await WriteAuditAsync(peerDeviceId, message, RouteOutcome.NotAuthorized, projectId, sessionId, agent, requestId, decision, "kind disallowed by pair policy", cancellationToken).ConfigureAwait(false);
            return RouteOutcome.NotAuthorized;
        }

        // 3. Per-kind capability and project-scope enforcement.
        string? denyReason = EvaluatePolicy(policy, message.Kind, ref projectId, sessionId, agent, requestId, decision);
        if (denyReason is not null)
        {
            await WriteAuditAsync(peerDeviceId, message, RouteOutcome.NotAuthorized, projectId, sessionId, agent, requestId, decision, denyReason, cancellationToken).ConfigureAwait(false);
            return RouteOutcome.NotAuthorized;
        }

        // 4. Delegate to inner typed handler and audit the outcome (metadata only, never prompt text).
        RouteOutcome outcome = await inner.RouteAsync(peerDeviceId, message, cancellationToken).ConfigureAwait(false);
        await WriteAuditAsync(peerDeviceId, message, outcome, projectId, sessionId, agent, requestId, decision, reason: null, cancellationToken).ConfigureAwait(false);
        return outcome;
    }

    private string? EvaluatePolicy(
        PairPolicy policy,
        string kind,
        ref string? projectId,
        string? sessionId,
        string? agent,
        string? requestId,
        string? decision)
    {
        switch (kind)
        {
            case "agent.start":
                if (!policy.MayStartAgents)
                {
                    return "mayStartAgents is false";
                }

                if (string.IsNullOrEmpty(agent) || !SafeAgentArgumentBuilder.IsSafeIdentifier(agent))
                {
                    return "invalid agent identifier";
                }

                if (string.IsNullOrEmpty(projectId) || !SafeAgentArgumentBuilder.IsSafeIdentifier(projectId, maxLength: 128))
                {
                    return "invalid project identifier";
                }

                if (!policy.AllowedProjects.Contains(projectId))
                {
                    return "project not in allowedProjects";
                }

                return null;

            case "agent.stop":
                return policy.MayStopAgents ? null : "mayStopAgents is false";

            case "agent.prompt":
                if (!policy.MaySendPrompts)
                {
                    return "maySendPrompts is false";
                }

                if (sessionId is not null && sessionProjectResolver is not null)
                {
                    string? resolvedProject = sessionProjectResolver(sessionId);
                    if (resolvedProject is not null)
                    {
                        projectId = resolvedProject;
                        if (!policy.AllowedProjects.Contains(resolvedProject))
                        {
                            return "session project not in allowedProjects";
                        }
                    }
                }

                return null;

            case "permission.decision":
                if (!policy.MayApprovePermissions)
                {
                    return "mayApprovePermissions is false";
                }

                if (string.IsNullOrEmpty(requestId) || decision is not ("allow" or "deny"))
                {
                    return "invalid permission.decision fields";
                }

                return null;

            case "session.read":
                return policy.MayReadSessions ? null : "mayReadSessions is false";

            case "claude.away":
                return policy.MaySendPrompts ? null : "maySendPrompts is false";

            default:
                return null;
        }
    }

    private ValueTask WriteAuditAsync(
        string peerDeviceId,
        InnerMessage message,
        RouteOutcome outcome,
        string? projectId,
        string? sessionId,
        string? agent,
        string? requestId,
        string? decision,
        string? reason,
        CancellationToken ct)
    {
        var entry = new AuditEntry(
            TimestampUtc: timeProvider.GetUtcNow(),
            PeerDeviceId: peerDeviceId,
            Kind: message.Kind,
            Seq: message.Seq,
            Corr: message.Corr,
            Outcome: outcome,
            ProjectId: projectId,
            SessionId: sessionId,
            Agent: agent,
            RequestId: requestId,
            Decision: decision,
            Reason: reason);
        return auditLog.AppendAsync(entry, ct);
    }

    private static string? TryReadString(JsonElement body, string propertyName)
    {
        if (body.ValueKind == JsonValueKind.Object &&
            body.TryGetProperty(propertyName, out JsonElement prop) &&
            prop.ValueKind == JsonValueKind.String)
        {
            return prop.GetString();
        }

        return null;
    }
}

