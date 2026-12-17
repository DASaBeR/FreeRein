using System.Collections.Concurrent;
using System.Net.Http;
using System.Net.WebSockets;
using System.Security.Authentication;
using System.Security.Cryptography;
using FreeRein.Connectivity;
using FreeRein.Connectivity.Listener;
using FreeRein.Connectivity.Protocol;
using FreeRein.Connectivity.Security;
using FreeRein.Connectivity.Transport;

namespace FreeRein.Companion.Connectivity;

/// <summary>Connection state of the Companion's self-hosted Relay link.</summary>
public enum RelayLinkState
{
    /// <summary>No server is configured.</summary>
    NotConfigured,

    /// <summary>Connecting (or waiting to reconnect).</summary>
    Connecting,

    /// <summary>Authenticated with the Relay; phones can reach this PC through it.</summary>
    Connected,

    /// <summary>The last attempt failed; see <see cref="RelayLinkStatus.Problem"/>. Reconnects automatically.</summary>
    Disconnected,
}

/// <summary>A user-facing problem with the Relay link: what went wrong and how to fix it.</summary>
public sealed record RelayProblem(string Code, string Message, string Hint);

/// <summary>Snapshot of the Relay link for the dashboard.</summary>
public sealed record RelayLinkStatus(
    RelayLinkState State,
    string? RelayUrl,
    bool Pinned,
    DateTimeOffset? ConnectedSince,
    RelayProblem? Problem,
    int ActivePeers);

/// <summary>What the pairing QR needs to let a phone pair through the Relay.</summary>
public sealed record RelayPairingTicket(string RelayUrl, string RendezvousId, string? SpkiPin, string PhoneInvite);

/// <summary>
/// The PC's link to its self-hosted Relay (remote access plan 10B): enrolls from a <c>freerein+server://</c> link, keeps
/// one authenticated connection open with backoff reconnects, demultiplexes it into one <see cref="RelayPeerConnection"/>
/// per phone for <see cref="CompanionSessionHost"/>, prepares the rendezvous and phone invite for pairing QRs, and creates
/// the dual-signed Relay grant after a pairing that came through the Relay.
/// </summary>
public sealed class CompanionRelayHub : IAsyncDisposable
{
    private static readonly TimeSpan MinBackoff = TimeSpan.FromSeconds(1);
    private static readonly TimeSpan MaxBackoff = TimeSpan.FromSeconds(60);

    private readonly DeviceIdentity identity;
    private readonly CompanionSessionHost sessionHost;
    private readonly RelayConfigStore store;
    private readonly string? legacyRelayUrl;
    private readonly TimeProvider timeProvider;
    private readonly Func<Uri, CancellationToken, ValueTask<WebSocket>>? webSocketFactory;
    private readonly ConcurrentDictionary<string, RelayPeerConnection> peers = new(StringComparer.Ordinal);
    private readonly SemaphoreSlim lifecycle = new(1, 1);
    private readonly object stateGate = new();

    private RelayConfig? config;
    private volatile RelayClient? client;
    private CancellationTokenSource? loopCts;
    private Task? loopTask;
    private RelayLinkState state = RelayLinkState.NotConfigured;
    private DateTimeOffset? connectedSince;
    private RelayProblem? problem;
    private bool disposed;

    /// <summary>Creates the hub.</summary>
    /// <param name="identity">This PC's device identity.</param>
    /// <param name="sessionHost">Receives one connection per phone.</param>
    /// <param name="store">Where the enrolled Relay is saved.</param>
    /// <param name="legacyRelayUrl">The old <c>FREEREIN_COMPANION__RelayUrl</c> setting, used only when nothing is saved.</param>
    /// <param name="timeProvider">Clock.</param>
    /// <param name="webSocketFactory">Test hook replacing the real WebSocket (TLS pinning is then the factory's job).</param>
    public CompanionRelayHub(
        DeviceIdentity identity,
        CompanionSessionHost sessionHost,
        RelayConfigStore store,
        string? legacyRelayUrl = null,
        TimeProvider? timeProvider = null,
        Func<Uri, CancellationToken, ValueTask<WebSocket>>? webSocketFactory = null)
    {
        ArgumentNullException.ThrowIfNull(identity);
        ArgumentNullException.ThrowIfNull(sessionHost);
        ArgumentNullException.ThrowIfNull(store);
        this.identity = identity;
        this.sessionHost = sessionHost;
        this.store = store;
        this.legacyRelayUrl = string.IsNullOrWhiteSpace(legacyRelayUrl) ? null : legacyRelayUrl.Trim();
        this.timeProvider = timeProvider ?? TimeProvider.System;
        this.webSocketFactory = webSocketFactory;
    }

    /// <summary>Current link status.</summary>
    public RelayLinkStatus Status
    {
        get
        {
            lock (stateGate)
            {
                return new RelayLinkStatus(
                    state,
                    config?.RelayUrl,
                    config?.SpkiPin is not null,
                    connectedSince,
                    problem,
                    peers.Values.Count(p => !p.IsClosed));
            }
        }
    }

    /// <summary>Loads the saved Relay (or the legacy setting) and starts connecting in the background.</summary>
    public async Task StartAsync(CancellationToken cancellationToken)
    {
        await lifecycle.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            config = store.Load()
                ?? (legacyRelayUrl is not null ? new RelayConfig(legacyRelayUrl, null, timeProvider.GetUtcNow()) : null);
            if (config is not null)
            {
                StartLoopLocked(initialClient: null);
            }
        }
        finally
        {
            lifecycle.Release();
        }
    }

    /// <summary>
    /// Enrolls this PC with the Relay named in <paramref name="link"/> and, on success, saves it and stays connected.
    /// On failure nothing is saved and the previous Relay (if any) keeps running.
    /// </summary>
    public async Task<RelayProblem?> ConnectWithLinkAsync(string link, CancellationToken cancellationToken)
    {
        ObjectDisposedException.ThrowIf(disposed, this);
        if (!EnrollmentLink.TryParse(link, out ServerEnrollment? enrollment, out string? parseError))
        {
            return new RelayProblem("invalid_link", parseError!, "Copy the whole line that starts with freerein+server:// from the server's install output.");
        }

        await lifecycle.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            var candidate = new RelayClient(identity, CreateClientOptions(enrollment!.SpkiPin));
            try
            {
                await candidate.ConnectAndEnrollAsync(new Uri(enrollment.RelayUrl), enrollment.InviteToken, cancellationToken).ConfigureAwait(false);
            }
            catch (Exception ex) when (ex is not OperationCanceledException || !cancellationToken.IsCancellationRequested)
            {
                await candidate.DisposeAsync().ConfigureAwait(false);
                return Describe(ex, enrolling: true);
            }

            await StopLoopLocked().ConfigureAwait(false);
            config = new RelayConfig(enrollment.RelayUrl, enrollment.SpkiPin, timeProvider.GetUtcNow());
            store.Save(config);
            StartLoopLocked(initialClient: candidate);
            return null;
        }
        finally
        {
            lifecycle.Release();
        }
    }

    /// <summary>Disconnects and forgets the Relay. Paired phones keep working on the LAN.</summary>
    public async Task ForgetAsync(CancellationToken cancellationToken)
    {
        await lifecycle.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            await StopLoopLocked().ConfigureAwait(false);
            store.Delete();
            config = null;
            SetState(RelayLinkState.NotConfigured, null);
        }
        finally
        {
            lifecycle.Release();
        }
    }

    /// <summary>
    /// When connected, opens a single-use rendezvous valid until <paramref name="expiresAt"/> and asks the Relay for a
    /// one-time phone invite, so the pairing QR works from any network. Returns <see langword="null"/> when the Relay is
    /// not connected or refuses; the QR then falls back to LAN only.
    /// </summary>
    public async Task<RelayPairingTicket?> PreparePairingAsync(DateTimeOffset expiresAt, CancellationToken cancellationToken)
    {
        RelayClient? live = client;
        RelayConfig? cfg = config;
        if (live is not { State: RelayClientState.Authenticated } || cfg is null)
        {
            return null;
        }

        try
        {
            string rendezvousId = Base64Url.Encode(RandomNumberGenerator.GetBytes(16));
            await live.OpenRendezvousAsync(rendezvousId, expiresAt, cancellationToken).ConfigureAwait(false);
            TimeSpan inviteTtl = expiresAt - timeProvider.GetUtcNow() + TimeSpan.FromSeconds(30);
            (string invite, _) = await live.CreateDeviceInviteAsync(inviteTtl, cancellationToken).ConfigureAwait(false);
            return new RelayPairingTicket(cfg.RelayUrl, rendezvousId, cfg.SpkiPin, invite);
        }
        catch (Exception ex) when (ex is ProtocolException or InvalidOperationException or TimeoutException or OperationCanceledException && !cancellationToken.IsCancellationRequested)
        {
            lock (stateGate)
            {
                problem = ex is ProtocolException { Error.Code: ProtocolErrorCode.RateLimited }
                    ? new RelayProblem("rate_limited", "The server limits pairing codes to 10 per hour.", "Wait a little, then show a new QR.")
                    : new RelayProblem("pairing_prepare_failed", "The server did not accept a pairing request; this QR works on the same Wi-Fi only.", "Check the server connection under Connect to server.");
            }

            return null;
        }
    }

    /// <summary>Creates the Relay pair grant for a phone that just paired (both parties' signed statements).</summary>
    public async Task<bool> TryCreateGrantAsync(PairingCompletion completion, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(completion);
        RelayClient? live = client;
        if (live is not { State: RelayClientState.Authenticated })
        {
            return false;
        }

        SignedPairStatement local = completion.LocalStatement;
        SignedPairStatement remote = completion.RemoteStatement;
        bool localIsA = string.Equals(local.Statement.DeviceA, identity.DeviceId, StringComparison.Ordinal);
        try
        {
            await live.CreateGrantAsync(localIsA ? local : remote, localIsA ? remote : local, cancellationToken).ConfigureAwait(false);
            return true;
        }
        catch (ProtocolException)
        {
            return false;
        }
    }

    /// <summary>Best-effort removal of the Relay grant for a revoked phone.</summary>
    public async Task TryRevokeGrantAsync(string deviceId, CancellationToken cancellationToken)
    {
        RelayClient? live = client;
        if (live is { State: RelayClientState.Authenticated })
        {
            try
            {
                await live.RevokeGrantAsync(deviceId, cancellationToken).ConfigureAwait(false);
            }
            catch (Exception ex) when (ex is ProtocolException or InvalidOperationException or OperationCanceledException)
            {
                // Local revocation already took effect; the Relay grant is only routing.
            }
        }

        if (peers.TryRemove(deviceId, out RelayPeerConnection? peer))
        {
            await peer.CloseAsync(ProtocolErrorCode.DeviceRevoked, CancellationToken.None).ConfigureAwait(false);
        }
    }

    /// <summary>Stops the link (keeps the saved configuration).</summary>
    public async Task StopAsync(CancellationToken cancellationToken)
    {
        await lifecycle.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            await StopLoopLocked().ConfigureAwait(false);
        }
        finally
        {
            lifecycle.Release();
        }
    }

    /// <inheritdoc />
    public async ValueTask DisposeAsync()
    {
        if (disposed)
        {
            return;
        }

        disposed = true;
        await StopAsync(CancellationToken.None).ConfigureAwait(false);
        lifecycle.Dispose();
    }

    /// <summary>Maps a connection failure to a message and a fix the user can act on (setup-issues-become-hints rule).</summary>
    internal static RelayProblem Describe(Exception ex, bool enrolling)
    {
        Exception root = ex;
        while (root.InnerException is not null && root is not ProtocolException and not AuthenticationException)
        {
            root = root.InnerException;
        }

        return root switch
        {
            AuthenticationException => new RelayProblem(
                "certificate",
                "The server's certificate is not trusted and does not match the pin in the link.",
                "If the server was reinstalled or its IP changed, run 'sudo sh /opt/freerein-relay/install.sh --new-code' and use the new link."),
            ProtocolException { Error.Code: ProtocolErrorCode.NotAuthorized } when enrolling => new RelayProblem(
                "invite_rejected",
                "The server did not accept this link: it was already used, it expired (after 30 minutes), or this PC is already enrolled.",
                "On the server run 'sudo sh /opt/freerein-relay/install.sh --new-code' and paste the new link."),
            ProtocolException { Error.Code: ProtocolErrorCode.NotAuthorized or ProtocolErrorCode.AuthFailed or ProtocolErrorCode.DeviceRevoked } => new RelayProblem(
                "auth_failed",
                "The server refused this PC. Its clock may be off by more than 5 minutes, or the PC was removed from the server.",
                "Check that Windows sets the time automatically. If it still fails, connect again with a new link from 'install.sh --new-code'."),
            ProtocolException pe => new RelayProblem(
                "protocol",
                $"The server closed the connection ({pe.Error.Code}).",
                "Make sure the server runs the same FreeRein version as this PC."),
            WebSocketException or HttpRequestException or System.Net.Sockets.SocketException or TimeoutException or OperationCanceledException => new RelayProblem(
                "unreachable",
                "The server could not be reached.",
                "Check that the server is running ('docker compose ps' in /opt/freerein-relay), that its port is open in the server's firewall, and that this PC is online."),
            _ => new RelayProblem("unknown", "Connecting to the server failed.", "Try again; if it keeps failing, check the server logs ('docker compose logs relay')."),
        };
    }

    private RelayClientOptions CreateClientOptions(string? spkiPin) => new()
    {
        SpkiPin = spkiPin,
        TimeProvider = timeProvider,
        WebSocketFactory = webSocketFactory,
    };

    private void StartLoopLocked(RelayClient? initialClient)
    {
        loopCts = new CancellationTokenSource();
        CancellationToken token = loopCts.Token;
        RelayConfig cfg = config!;
        loopTask = Task.Run(() => RunAsync(cfg, initialClient, token), CancellationToken.None);
    }

    private async Task StopLoopLocked()
    {
        if (loopCts is null)
        {
            return;
        }

        await loopCts.CancelAsync().ConfigureAwait(false);
        RelayClient? live = client;
        if (live is not null)
        {
            await live.CloseAsync(null, CancellationToken.None).ConfigureAwait(false);
        }

        if (loopTask is not null)
        {
            try
            {
                await loopTask.ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                // Expected.
            }
        }

        loopCts.Dispose();
        loopCts = null;
        loopTask = null;
    }

    private async Task RunAsync(RelayConfig cfg, RelayClient? initialClient, CancellationToken ct)
    {
        TimeSpan backoff = MinBackoff;
        RelayClient? next = initialClient;
        while (!ct.IsCancellationRequested)
        {
            RelayClient current = next ?? new RelayClient(identity, CreateClientOptions(cfg.SpkiPin));
            next = null;
            try
            {
                if (current.State != RelayClientState.Authenticated)
                {
                    SetState(RelayLinkState.Connecting, problem);
                    await current.ConnectAsync(new Uri(cfg.RelayUrl), ct).ConfigureAwait(false);
                }

                client = current;
                lock (stateGate)
                {
                    connectedSince = timeProvider.GetUtcNow();
                }

                SetState(RelayLinkState.Connected, null);
                backoff = MinBackoff;
                await PumpAsync(current, ct).ConfigureAwait(false);
                if (!ct.IsCancellationRequested)
                {
                    SetState(RelayLinkState.Disconnected, new RelayProblem(
                        "connection_lost",
                        "The connection to the server was lost; reconnecting.",
                        "Nothing to do unless this persists; then check the server and this PC's network."));
                }
            }
            catch (Exception ex) when (!ct.IsCancellationRequested)
            {
                SetState(RelayLinkState.Disconnected, Describe(ex, enrolling: false));
            }
            catch (OperationCanceledException)
            {
                // Stopping.
            }
            finally
            {
                client = null;
                lock (stateGate)
                {
                    connectedSince = null;
                }

                await ClosePeersAsync().ConfigureAwait(false);
                await current.DisposeAsync().ConfigureAwait(false);
            }

            if (ct.IsCancellationRequested)
            {
                break;
            }

            try
            {
                await Task.Delay(backoff, timeProvider, ct).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                break;
            }

            backoff = TimeSpan.FromTicks(Math.Min(MaxBackoff.Ticks, backoff.Ticks * 2));
        }
    }

    private async Task PumpAsync(RelayClient relay, CancellationToken ct)
    {
        FrameCodecOptions frameOptions = FrameCodecOptions.Default;
        while (!ct.IsCancellationRequested)
        {
            byte[]? raw = await relay.ReceiveFrameAsync(ct).ConfigureAwait(false);
            if (raw is null)
            {
                return;
            }

            if (!FrameCodec.TryDecode(raw, frameOptions, out Frame frame, out _) || string.IsNullOrEmpty(frame.Header.Src))
            {
                continue;
            }

            string src = frame.Header.Src;
            peers.TryGetValue(src, out RelayPeerConnection? peer);

            // A handshake on a new Noise channel means the phone started over (reconnect, network switch): give it a fresh
            // connection; CompanionSessionHost supersedes the old session for the same device.
            bool startsNewSession = frame.Header.Type == FrameType.Handshake &&
                (peer is null || peer.IsClosed || !string.Equals(peer.ChannelId, frame.Header.Channel, StringComparison.Ordinal));
            if (startsNewSession)
            {
                if (peer is not null)
                {
                    await peer.CloseAsync(ProtocolErrorCode.Superseded, CancellationToken.None).ConfigureAwait(false);
                }

                peer = new RelayPeerConnection(relay, src, frame.Header.Channel, frameOptions.MaxFrameBytes);
                peers[src] = peer;
                RelayPeerConnection started = peer;
                _ = Task.Run(() => RunPeerAsync(started, ct), CancellationToken.None);
            }
            else if (peer is null || peer.IsClosed)
            {
                continue; // Stray frame for a session that no longer exists.
            }

            if (!peer.TryDeliver(raw))
            {
                await peer.CloseAsync(ProtocolErrorCode.RateLimited, CancellationToken.None).ConfigureAwait(false);
            }
        }
    }

    private async Task RunPeerAsync(RelayPeerConnection peer, CancellationToken ct)
    {
        try
        {
            await sessionHost.HandleConnectionAsync(new ListenerConnectionContext(peer, NoiseMode.Relay), ct).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is OperationCanceledException or ProtocolException or ObjectDisposedException)
        {
            // Session ended.
        }
        finally
        {
            await peer.CloseAsync(null, CancellationToken.None).ConfigureAwait(false);
            peers.TryRemove(new KeyValuePair<string, RelayPeerConnection>(peer.PeerDeviceId, peer));
        }
    }

    private async Task ClosePeersAsync()
    {
        foreach (RelayPeerConnection peer in peers.Values)
        {
            await peer.CloseAsync(ProtocolErrorCode.Superseded, CancellationToken.None).ConfigureAwait(false);
        }

        peers.Clear();
    }

    private void SetState(RelayLinkState newState, RelayProblem? newProblem)
    {
        lock (stateGate)
        {
            state = newState;
            problem = newProblem;
        }
    }
}
