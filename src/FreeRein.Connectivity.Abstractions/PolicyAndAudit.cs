namespace FreeRein.Connectivity;

/// <summary>
/// Per-pair authorization policy enforced on the PC Companion (ADR-010, roadmap 6A).
/// Fail-closed: capabilities default to <see langword="false"/> and <see cref="AllowedProjects"/> defaults to empty.
/// </summary>
public sealed record PairPolicy
{
    /// <summary>The paired Mobile device ID this policy governs.</summary>
    public required string PeerDeviceId { get; init; }

    /// <summary>Project IDs this paired device is allowed to start or interact with.</summary>
    public IReadOnlySet<string> AllowedProjects { get; init; } = new HashSet<string>(StringComparer.Ordinal);

    /// <summary>Whether this device may start new agent sessions (<c>agent.start</c>).</summary>
    public bool MayStartAgents { get; init; }

    /// <summary>Whether this device may stop running agent sessions (<c>agent.stop</c>).</summary>
    public bool MayStopAgents { get; init; }

    /// <summary>Whether this device may send prompts (<c>agent.prompt</c>).</summary>
    public bool MaySendPrompts { get; init; }

    /// <summary>Whether this device may approve or deny agent permission prompts (<c>permission.decision</c>).</summary>
    public bool MayApprovePermissions { get; init; }

    /// <summary>Whether this device may read buffered session output (<c>session.read</c>).</summary>
    public bool MayReadSessions { get; init; } = true;

    /// <summary>
    /// Optional per-pair subset of allowlisted message kinds. When <see langword="null"/>, all protocol v1 allowlisted
    /// kinds permitted by the capability flags above are allowed. Never permits kinds outside the protocol v1 allowlist.
    /// </summary>
    public IReadOnlySet<string>? AllowedMessageKinds { get; init; }
}

/// <summary>Store for per-pair authorization policies on the PC Companion.</summary>
public interface IPairPolicyStore
{
    /// <summary>Returns the policy for <paramref name="peerDeviceId"/>, or <see langword="null"/> if none is configured.</summary>
    ValueTask<PairPolicy?> GetPolicyAsync(string peerDeviceId, CancellationToken cancellationToken = default);

    /// <summary>Saves or replaces a pair policy.</summary>
    ValueTask SetPolicyAsync(PairPolicy policy, CancellationToken cancellationToken = default);

    /// <summary>Removes a pair policy (for example on device revocation).</summary>
    ValueTask<bool> RemovePolicyAsync(string peerDeviceId, CancellationToken cancellationToken = default);

    /// <summary>Lists all configured pair policies.</summary>
    ValueTask<IReadOnlyList<PairPolicy>> ListPoliciesAsync(CancellationToken cancellationToken = default);
}

/// <summary>
/// One metadata-only entry in the PC Companion's local append-only audit log (ADR-010, roadmap 6A).
/// Deliberately contains NO prompt text, attachments, or agent output content.
/// </summary>
public sealed record AuditEntry(
    DateTimeOffset TimestampUtc,
    string PeerDeviceId,
    string Kind,
    ulong Seq,
    string? Corr,
    RouteOutcome Outcome,
    string? ProjectId = null,
    string? SessionId = null,
    string? Agent = null,
    string? RequestId = null,
    string? Decision = null,
    string? Reason = null);

/// <summary>Local append-only, metadata-only audit log on the PC Companion (ADR-010).</summary>
public interface IAuditLog
{
    /// <summary>Appends one metadata-only audit entry.</summary>
    ValueTask AppendAsync(AuditEntry entry, CancellationToken cancellationToken = default);

    /// <summary>Reads audit entries (newest-last) for diagnostics or the PC audit viewer UI.</summary>
    ValueTask<IReadOnlyList<AuditEntry>> ReadEntriesAsync(
        DateTimeOffset? sinceUtc = null,
        int maxEntries = 500,
        CancellationToken cancellationToken = default);
}

