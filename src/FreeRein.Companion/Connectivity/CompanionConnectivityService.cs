using System.Net;
using System.Net.Sockets;
using FreeRein.Connectivity;
using FreeRein.Connectivity.Listener;
using FreeRein.Connectivity.Protocol;
using FreeRein.Connectivity.Security;
using FreeRein.Connectivity.Transport;
using FreeRein.Connectivity.Windows;

namespace FreeRein.Companion.Connectivity;

/// <summary>Runtime configuration for the PC Companion connectivity host (roadmap 7A).</summary>
public sealed class CompanionOptions
{
    /// <summary>Base directory for persistent DPAPI keys, pair store, policies, and audit logs.</summary>
    public string DataDir { get; set; } =
        Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "FreeRein");

    /// <summary>Localhost-only dashboard UI port. Default 47322.</summary>
    public int UiPort { get; set; } = 47322;

    /// <summary>WebSocket listener port for Mobile connections (Mode A / B). Default 47321; 0 selects an ephemeral port.</summary>
    public int ListenerPort { get; set; } = 47321;

    /// <summary>Optional explicit bind addresses (never 0.0.0.0 by default).</summary>
    public string[]? BindAddresses { get; set; }

    /// <summary>Whether to advertise via Windows DNS-SD (<c>_freerein._tcp</c>) on Mode A LAN.</summary>
    public bool EnableMdns { get; set; } = true;

    /// <summary>
    /// Legacy Mode C Relay WebSocket URL (for example <c>wss://relay.example/ws</c>), used only when no server was connected
    /// from the dashboard ("Connect to server" saves the Relay in <c>relay.json</c>, remote access plan 10B).
    /// </summary>
    public string? RelayUrl { get; set; }

    /// <summary>Optional path override for the Google Antigravity CLI (<c>agy.exe</c>).</summary>
    public string? AntigravityExecutable { get; set; }

    /// <summary>Optional path override for the Antigravity conversation brain directory (<c>~/.gemini/antigravity/brain</c>).</summary>
    public string? AntigravityBrainDirectory { get; set; }

    /// <summary>Optional path override for the Claude Code CLI binary.</summary>
    public string? ClaudeExecutable { get; set; }

    /// <summary>Optional path override for the Claude Code projects directory (<c>~/.claude/projects</c>).</summary>
    public string? ClaudeProjectsDirectory { get; set; }

    /// <summary>
    /// Claude Code settings file that "Connect Claude Code" adds FreeRein's hooks to (Phase 11C, decision D11C-5).
    /// Default: <c>~/.claude/settings.json</c>.
    /// </summary>
    public string? ClaudeSettingsPath { get; set; }

    /// <summary>
    /// Codex hooks file that "Connect Codex" adds FreeRein's approval hook to (Phase 11C-6).
    /// Default: <c>$CODEX_HOME/hooks.json</c>, else <c>~/.codex/hooks.json</c>.
    /// </summary>
    public string? CodexHooksPath { get; set; }

    /// <summary>
    /// How long Claude Code waits for an answer from the user's devices, in minutes, until the user picks a wait in the
    /// dashboard (5–180). Default 60 (decision D11C-3).
    /// </summary>
    public int ClaudeDefaultWaitMinutes { get; set; } = 60;

    /// <summary>Optional path override for the OpenAI Codex CLI binary.</summary>
    public string? CodexExecutable { get; set; }

    /// <summary>Optional path override for the OpenAI Codex sessions directory (<c>~/.codex/sessions</c>).</summary>
    public string? CodexSessionsDirectory { get; set; }
}

/// <summary>
/// Hosted background service running the PC Companion's live <see cref="KestrelWebSocketListener"/>,
/// <see cref="CompanionSessionHost"/>, optional <see cref="WindowsDnsSdAdvertiser"/>, and read-only
/// <see cref="NetworkDiagnostics"/> (roadmap 7A).
/// </summary>
public sealed class CompanionConnectivityService : IHostedService, IAsyncDisposable
{
    private readonly CompanionOptions options;
    private readonly DeviceIdentity identity;
    private readonly CompanionSessionHost sessionHost;
    private readonly IPairPolicyStore policyStore;
    private readonly NetworkDiagnostics? networkDiagnostics;
    private readonly IHostEnvironment environment;
    private readonly CompanionRelayHub relayHub;

    private KestrelWebSocketListener? listener;
    private WindowsDnsSdAdvertiser? mdnsAdvertiser;
    private IReadOnlyList<IPEndPoint> boundEndpoints = [];
    private bool disposed;

    /// <summary>Creates the hosted connectivity service.</summary>
    public CompanionConnectivityService(
        CompanionOptions options,
        DeviceIdentity identity,
        CompanionSessionHost sessionHost,
        IPairPolicyStore policyStore,
        IHostEnvironment environment,
        CompanionRelayHub relayHub)
    {
        ArgumentNullException.ThrowIfNull(options);
        ArgumentNullException.ThrowIfNull(identity);
        ArgumentNullException.ThrowIfNull(sessionHost);
        ArgumentNullException.ThrowIfNull(policyStore);
        ArgumentNullException.ThrowIfNull(environment);
        ArgumentNullException.ThrowIfNull(relayHub);

        this.options = options;
        this.relayHub = relayHub;
        this.identity = identity;
        this.sessionHost = sessionHost;
        this.policyStore = policyStore;
        this.environment = environment;
        if (OperatingSystem.IsWindows())
        {
            networkDiagnostics = NetworkDiagnostics.CreateDefault();
        }
    }

    /// <summary>Live listening endpoints of the PC Companion's WebSocket listener.</summary>
    public IReadOnlyList<IPEndPoint> ListeningEndpoints => boundEndpoints;

    /// <summary>Shareable <c>host:port</c> strings embedded in QR pairing codes (strips IPv6 zone IDs).</summary>
    public IReadOnlyList<string> AdvertisedEndpoints =>
        boundEndpoints.Select(ep => EndpointParser.FormatShareableHostPort(ep.Address, ep.Port)).ToArray();

    /// <summary>Device IDs that currently have an active authenticated Noise session.</summary>
    public IReadOnlyCollection<string> ActiveDeviceIds => sessionHost.ActiveDeviceIds;

    /// <summary>Current Mode C Relay link status.</summary>
    public RelayLinkStatus RelayStatus => relayHub.Status;

    /// <summary>Configured Mode C Relay URL, if any.</summary>
    public string? ConfiguredRelayUrl => relayHub.Status.RelayUrl;

    /// <inheritdoc />
    public async Task StartAsync(CancellationToken cancellationToken)
    {
        IReadOnlyList<IPAddress> bindAddresses = ResolveBindAddresses();

        listener = new KestrelWebSocketListener(
            new WebSocketListenerOptions
            {
                BindAddresses = bindAddresses,
                Port = options.ListenerPort,
            },
            sessionHost.HandleConnectionAsync);

        await listener.StartAsync(cancellationToken).ConfigureAwait(false);
        boundEndpoints = listener.ListeningEndpoints;
        await relayHub.StartAsync(cancellationToken).ConfigureAwait(false);

        if (options.EnableMdns &&
            !environment.IsEnvironment("Testing") &&
            OperatingSystem.IsWindows() &&
            boundEndpoints.Count > 0)
        {
            List<IPAddress> nonLoopback = boundEndpoints
                .Select(e => e.Address)
                .Where(a => !IPAddress.IsLoopback(a))
                .Distinct()
                .ToList();

            if (nonLoopback.Count > 0)
            {
                try
                {
                    mdnsAdvertiser = new WindowsDnsSdAdvertiser();
                    string fpHex = identity.Fingerprint.Replace(":", "", StringComparison.Ordinal).ToUpperInvariant();
                    var record = new MdnsServiceRecord
                    {
                        InstanceName = $"FreeRein-{identity.DeviceId[..Math.Min(8, identity.DeviceId.Length)]}",
                        DeviceId = identity.DeviceId,
                        Port = boundEndpoints[0].Port,
                        ProtocolVersion = ProtocolConstants.MajorVersion,
                        FingerprintPrefix = fpHex.Length >= 8 ? fpHex[..8] : null,
                        Addresses = nonLoopback,
                    };
                    await mdnsAdvertiser.StartAsync(record, cancellationToken).ConfigureAwait(false);
                }
                catch
                {
                    // Best-effort mDNS advertisement: QR & manual endpoints remain usable (ADR-011).
                    if (mdnsAdvertiser is not null)
                    {
                        await mdnsAdvertiser.DisposeAsync().ConfigureAwait(false);
                        mdnsAdvertiser = null;
                    }
                }
            }
        }
    }

    /// <inheritdoc />
    public async Task StopAsync(CancellationToken cancellationToken)
    {
        if (mdnsAdvertiser is not null && OperatingSystem.IsWindows())
        {
            await mdnsAdvertiser.DisposeAsync().ConfigureAwait(false);
            mdnsAdvertiser = null;
        }

        await relayHub.StopAsync(cancellationToken).ConfigureAwait(false);

        if (listener is not null)
        {
            await listener.DisposeAsync().ConfigureAwait(false);
            listener = null;
        }

        boundEndpoints = [];
    }

    /// <summary>
    /// Revokes <paramref name="deviceId"/> immediately: closes any active Noise session with
    /// <see cref="ProtocolErrorCode.DeviceRevoked"/>, marks it revoked in the pair store, removes its policy,
    /// and revokes its Relay grant if connected to a Relay.
    /// </summary>
    public async ValueTask<bool> RevokeDeviceAsync(string deviceId, CancellationToken cancellationToken)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(deviceId);
        bool revoked = await sessionHost.RevokeDeviceAsync(deviceId, cancellationToken).ConfigureAwait(false);
        await policyStore.RemovePolicyAsync(deviceId, cancellationToken).ConfigureAwait(false);

        await relayHub.TryRevokeGrantAsync(deviceId, cancellationToken).ConfigureAwait(false);

        return revoked;
    }

    /// <summary>Runs the read-only Windows network &amp; firewall diagnostics report (ADR-011).</summary>
    public NetworkDiagnosticsReport? InspectNetwork() =>
        networkDiagnostics?.DiagnoseEnvironment(boundEndpoints);

    /// <summary>Runs a local non-invasive TCP reachability self-test against all currently bound endpoints.</summary>
    public Task<IReadOnlyList<ReachabilitySelfTestResult>> RunReachabilitySelfTestAsync(CancellationToken cancellationToken) =>
        networkDiagnostics is not null
            ? networkDiagnostics.RunReachabilitySelfTestAsync(boundEndpoints, TimeSpan.FromSeconds(2), cancellationToken)
            : Task.FromResult<IReadOnlyList<ReachabilitySelfTestResult>>([]);

    /// <summary>Whether mDNS auto-discovery advertisement is currently active.</summary>
    public bool IsMdnsAdvertising => mdnsAdvertiser is not null;

    /// <inheritdoc />
    public async ValueTask DisposeAsync()
    {
        if (disposed)
        {
            return;
        }

        disposed = true;
        await StopAsync(CancellationToken.None).ConfigureAwait(false);
    }

    private List<IPAddress> ResolveBindAddresses()
    {
        if (options.BindAddresses is { Length: > 0 })
        {
            List<IPAddress> parsed = [];
            foreach (string raw in options.BindAddresses)
            {
                if (IPAddress.TryParse(raw.Trim(), out IPAddress? ip))
                {
                    parsed.Add(ip);
                }
            }

            if (parsed.Count > 0)
            {
                return parsed;
            }
        }

        if (environment.IsEnvironment("Testing"))
        {
            return [IPAddress.Loopback];
        }

        if (networkDiagnostics is not null)
        {
            NetworkDiagnosticsReport report = networkDiagnostics.DiagnoseEnvironment([]);
            List<IPAddress> recommended = report.RecommendedBindAddresses
                .Where(a => a.AddressFamily is AddressFamily.InterNetwork or AddressFamily.InterNetworkV6)
                .Distinct()
                .ToList();
            if (recommended.Count > 0)
            {
                return recommended;
            }
        }

        return [IPAddress.Loopback];
    }
}
