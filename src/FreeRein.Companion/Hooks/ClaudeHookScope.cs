using FreeRein.Companion.Storage;
using FreeRein.Connectivity;
using FreeRein.Connectivity.Security;

namespace FreeRein.Companion.Hooks;

/// <summary>
/// Who may see and decide a Claude Code hook call (Phase 11C): the approved workspace that holds the session's folder,
/// and the paired, unrevoked devices whose policy allows that workspace and the needed right.
/// </summary>
public sealed class ClaudeHookScope(ProjectRegistry projects, IPairStore pairs, IPairPolicyStore policies)
{
    /// <summary>The approved workspace whose folder holds <paramref name="cwd"/> (the deepest one), or null.</summary>
    public async Task<RegisteredProject?> MatchProjectAsync(string cwd, CancellationToken ct)
    {
        StringComparison cmp = OperatingSystem.IsWindows() ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal;
        string normCwd = Normalize(cwd);
        RegisteredProject? best = null;
        foreach (RegisteredProject p in await projects.ListAsync(ct).ConfigureAwait(false))
        {
            string root = Normalize(p.WorkingDirectory);
            if (root.Length == 0)
            {
                continue;
            }

            bool inside = normCwd.Equals(root, cmp) || normCwd.StartsWith(root + "/", cmp);
            if (inside && (best is null || root.Length > Normalize(best.WorkingDirectory).Length))
            {
                best = p;
            }
        }

        return best;
    }

    /// <summary>Devices that may answer Claude's questions in <paramref name="projectId"/>.</summary>
    public Task<IReadOnlyList<string>> QuestionDevicesAsync(string projectId, CancellationToken ct) =>
        DevicesAsync(projectId, p => p is { MayReadSessions: true, MaySendPrompts: true }, ct);

    /// <summary>Devices that may approve Claude's tool calls in <paramref name="projectId"/>.</summary>
    public Task<IReadOnlyList<string>> ApprovalDevicesAsync(string projectId, CancellationToken ct) =>
        DevicesAsync(projectId, p => p.MayApprovePermissions, ct);

    /// <summary>Devices that may see and change the Away switch (any workspace).</summary>
    public async Task<IReadOnlyList<string>> AwayDevicesAsync(CancellationToken ct)
    {
        var result = new List<string>();
        foreach (PairedDeviceRecord device in await pairs.ListAsync(ct).ConfigureAwait(false))
        {
            if (!device.IsRevoked && await policies.GetPolicyAsync(device.DeviceId, ct).ConfigureAwait(false) is { MaySendPrompts: true })
            {
                result.Add(device.DeviceId);
            }
        }

        return result;
    }

    private async Task<IReadOnlyList<string>> DevicesAsync(string projectId, Func<PairPolicy, bool> right, CancellationToken ct)
    {
        var result = new List<string>();
        foreach (PairedDeviceRecord device in await pairs.ListAsync(ct).ConfigureAwait(false))
        {
            if (device.IsRevoked)
            {
                continue;
            }

            PairPolicy? policy = await policies.GetPolicyAsync(device.DeviceId, ct).ConfigureAwait(false);
            if (policy is not null && right(policy) && policy.AllowedProjects.Contains(projectId))
            {
                result.Add(device.DeviceId);
            }
        }

        return result;
    }

    private static string Normalize(string path) => path.Replace('\\', '/').TrimEnd('/');
}
