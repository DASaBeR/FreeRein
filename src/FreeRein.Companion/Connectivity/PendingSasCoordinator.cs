using System.Collections.Concurrent;
using FreeRein.Connectivity.Transport;

namespace FreeRein.Companion.Connectivity;

/// <summary>Snapshot of a live SAS confirmation prompt displayed in the PC Companion UI (roadmap 7A).</summary>
public sealed record PendingSasView(
    string RequestId,
    string SasCode,
    string PeerDeviceId,
    string PeerFingerprint,
    string PeerDisplayName,
    string PeerPlatform,
    DateTimeOffset CreatedAtUtc);

/// <summary>
/// Bridges <see cref="FreeRein.Connectivity.Listener.CompanionSessionHost"/>'s <c>confirmSasAsync</c> callback
/// to the PC Companion's localhost-only REST UI so the user explicitly approves or rejects each pairing SAS code.
/// </summary>
public sealed class PendingSasCoordinator
{
    private readonly ConcurrentDictionary<string, PendingEntry> pending = new(StringComparer.Ordinal);
    private readonly TimeProvider timeProvider;

    /// <summary>Creates a SAS confirmation coordinator.</summary>
    public PendingSasCoordinator(TimeProvider? timeProvider = null)
    {
        this.timeProvider = timeProvider ?? TimeProvider.System;
    }

    /// <summary>Lists all currently pending SAS confirmation prompts awaiting user input.</summary>
    public IReadOnlyList<PendingSasView> ListPending() =>
        pending.Values
            .OrderBy(e => e.View.CreatedAtUtc)
            .Select(e => e.View)
            .ToArray();

    /// <summary>
    /// Called by <see cref="FreeRein.Connectivity.Listener.CompanionSessionHost"/> during QR pairing:
    /// publishes the SAS request to the UI and awaits explicit approval or rejection.
    /// </summary>
    public async ValueTask<bool> ConfirmSasAsync(SasConfirmationRequest request, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(request);
        string requestId = Guid.NewGuid().ToString("N")[..12];
        var tcs = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        var view = new PendingSasView(
            requestId,
            request.SasCode,
            request.PeerDeviceId,
            request.PeerFingerprint,
            request.PeerDisplayName,
            request.PeerPlatform,
            timeProvider.GetUtcNow());

        var entry = new PendingEntry(view, tcs);
        pending[requestId] = entry;

        using CancellationTokenRegistration reg = cancellationToken.Register(() =>
        {
            if (pending.TryRemove(requestId, out PendingEntry? removed))
            {
                removed.Completion.TrySetCanceled(cancellationToken);
            }
        });

        try
        {
            return await tcs.Task.ConfigureAwait(false);
        }
        finally
        {
            pending.TryRemove(requestId, out _);
        }
    }

    /// <summary>Resolves a pending SAS prompt from the PC Companion UI.</summary>
    public bool TryResolve(string requestId, bool approved)
    {
        if (string.IsNullOrWhiteSpace(requestId) || !pending.TryRemove(requestId, out PendingEntry? entry))
        {
            return false;
        }

        return entry.Completion.TrySetResult(approved);
    }

    private sealed record PendingEntry(PendingSasView View, TaskCompletionSource<bool> Completion);
}

