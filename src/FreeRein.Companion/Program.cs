using System.Net;
using FreeRein.Companion.Adapters;
using FreeRein.Companion.Connectivity;
using FreeRein.Companion.Storage;
using FreeRein.Connectivity;
using FreeRein.Connectivity.Listener;
using FreeRein.Connectivity.Security;
using FreeRein.Connectivity.Security.Windows;
using FreeRein.Connectivity.Transport;
using FreeRein.Connectivity.Windows;

namespace FreeRein.Companion;

/// <summary>
/// User-session PC Companion host (roadmap 6B / 7A):
/// persists device identity and paired devices via Windows DPAPI and policies via atomic JSON,
/// runs <see cref="CompanionConnectivityService"/> (live <see cref="KestrelWebSocketListener"/>,
/// <see cref="CompanionSessionHost"/>, optional Windows DNS-SD, and read-only firewall diagnostics),
/// and serves the localhost-only (<c>127.0.0.1</c>) dashboard &amp; REST API.
/// </summary>
public sealed class Program
{
    /// <summary>Entry point.</summary>
    public static async Task Main(string[] args)
    {
        WebApplicationBuilder builder = WebApplication.CreateBuilder(args);

        builder.WebHost.ConfigureKestrel((ctx, kestrel) =>
        {
            kestrel.AddServerHeader = false;
            if (!ctx.HostingEnvironment.IsEnvironment("Testing"))
            {
                CompanionOptions opts = LoadOptions(ctx.Configuration, ctx.HostingEnvironment);
                kestrel.Listen(IPAddress.Loopback, opts.UiPort);
            }
        });

        builder.Services.AddSingleton(sp =>
            LoadOptions(sp.GetRequiredService<IConfiguration>(), sp.GetRequiredService<IHostEnvironment>()));

        // Persistent device identity (Windows DPAPI CurrentUser; in-memory fallback on non-Windows).
        builder.Services.AddSingleton<IKeyStore>(sp =>
        {
            CompanionOptions opts = sp.GetRequiredService<CompanionOptions>();
            string keyDir = Path.Combine(opts.DataDir, "keys");
            return OperatingSystem.IsWindows()
                ? new DpapiKeyStore(keyDir)
                : new InMemoryKeyStore();
        });

        builder.Services.AddSingleton(sp =>
        {
            IKeyStore keyStore = sp.GetRequiredService<IKeyStore>();
            DeviceIdentity? existing = keyStore.LoadAsync(CancellationToken.None).AsTask().GetAwaiter().GetResult();
            if (existing is not null)
            {
                return existing;
            }

            DeviceIdentity created = DeviceIdentity.Generate();
            keyStore.SaveAsync(created, CancellationToken.None).AsTask().GetAwaiter().GetResult();
            return created;
        });

        // Persistent pair store (Windows DPAPI integrity-protected pairs.dat).
        builder.Services.AddSingleton<IPairStore>(sp =>
        {
            CompanionOptions opts = sp.GetRequiredService<CompanionOptions>();
            string keyDir = Path.Combine(opts.DataDir, "keys");
            return OperatingSystem.IsWindows()
                ? new DpapiPairStore(keyDir)
                : new InMemoryPairStore();
        });

        // Persistent per-pair authorization policies (atomic policies.json).
        builder.Services.AddSingleton<IPairPolicyStore>(sp =>
        {
            CompanionOptions opts = sp.GetRequiredService<CompanionOptions>();
            return new FilePairPolicyStore(opts.DataDir);
        });

        builder.Services.AddSingleton<PermissionRequestTracker>();
        builder.Services.AddSingleton<PendingSasCoordinator>();
        builder.Services.AddSingleton(sp =>
        {
            CompanionOptions opts = sp.GetRequiredService<CompanionOptions>();
            return new ProjectRegistry(opts.DataDir);
        });
        builder.Services.AddSingleton(_ => new PeerStreamBridge());

        builder.Services.AddSingleton(sp =>
        {
            CompanionOptions opts = sp.GetRequiredService<CompanionOptions>();
            string auditDir = Path.Combine(opts.DataDir, "audit");
            return new AppendOnlyAuditLog(new AuditLogOptions { LogDirectory = auditDir });
        });
        builder.Services.AddSingleton<IAuditLog>(sp => sp.GetRequiredService<AppendOnlyAuditLog>());

        builder.Services.AddSingleton(_ =>
        {
            var registry = new AgentAdapterRegistry();
            registry.Register(new LocalProcessAgentAdapter("claude-code", "Claude Code", "claude"));
            registry.Register(new LocalProcessAgentAdapter("codex", "OpenAI Codex CLI", "codex"));
            registry.Register(new LocalProcessAgentAdapter("opencode", "OpenCode", "opencode"));
            return registry;
        });

        builder.Services.AddSingleton(sp =>
        {
            var router = new MessageRouter();
            AgentAdapterMessageWiring.RegisterHandlers(
                router,
                sp.GetRequiredService<AgentAdapterRegistry>(),
                sp.GetRequiredService<PermissionRequestTracker>(),
                sp.GetRequiredService<PeerStreamBridge>());
            return router;
        });

        builder.Services.AddSingleton<IMessageRouter>(sp =>
        {
            AgentAdapterRegistry reg = sp.GetRequiredService<AgentAdapterRegistry>();
            return new AuthorizedMessageRouter(
                sp.GetRequiredService<MessageRouter>(),
                sp.GetRequiredService<IPairPolicyStore>(),
                sp.GetRequiredService<IAuditLog>(),
                sessionProjectResolver: reg.ResolveProjectId);
        });

        builder.Services.AddSingleton(sp => new QrPairingService(
            sp.GetRequiredService<DeviceIdentity>(),
            sp.GetRequiredService<IPairStore>()));

        builder.Services.AddSingleton(sp =>
        {
            PendingSasCoordinator sas = sp.GetRequiredService<PendingSasCoordinator>();
            PeerStreamBridge bridge = sp.GetRequiredService<PeerStreamBridge>();
            return new CompanionSessionHost(
                sp.GetRequiredService<DeviceIdentity>(),
                sp.GetRequiredService<IPairStore>(),
                sp.GetRequiredService<QrPairingService>(),
                sp.GetRequiredService<IMessageRouter>(),
                sas.ConfirmSasAsync,
                onSessionAttached: bridge.AttachChannel,
                onSessionDetached: bridge.DetachChannel);
        });

        builder.Services.AddSingleton<CompanionConnectivityService>();
        builder.Services.AddHostedService(sp => sp.GetRequiredService<CompanionConnectivityService>());

        WebApplication app = builder.Build();
        app.UseDefaultFiles();
        app.UseStaticFiles();

        // Loopback-only guard for management APIs (never exposed on LAN or WAN).
        app.Use(async (ctx, next) =>
        {
            IPAddress? remote = ctx.Connection.RemoteIpAddress;
            if (remote is not null && !IPAddress.IsLoopback(remote))
            {
                ctx.Response.StatusCode = StatusCodes.Status403Forbidden;
                return;
            }

            await next().ConfigureAwait(false);
        });

        app.MapGet("/api/diagnostics", async (
            DeviceIdentity id,
            IPairStore pairs,
            AgentAdapterRegistry reg,
            AppendOnlyAuditLog audit,
            CompanionConnectivityService conn,
            CancellationToken ct) =>
        {
            IReadOnlyList<PairedDeviceRecord> pairList = await pairs.ListAsync(ct).ConfigureAwait(false);
            NetworkDiagnosticsReport? net = conn.InspectNetwork();
            return Results.Ok(new
            {
                deviceId = id.DeviceId,
                fingerprint = id.Fingerprint,
                pairedCount = pairList.Count(p => !p.RevokedAt.HasValue),
                listeningEndpoints = conn.AdvertisedEndpoints,
                activeDeviceIds = conn.ActiveDeviceIds,
                relayState = conn.RelayState.ToString(),
                adapters = reg.ListAdapters().Select(a => new { a.AgentId, a.DisplayName }),
                auditSegments = audit.SegmentCount,
                firewallHints = net?.Hints.Select(h => new { h.Code, h.Title, h.Message, h.SuggestedAction }),
                boundFirewall = net?.BoundEndpoints.Select(b => new
                {
                    endpoint = EndpointParser.FormatShareableHostPort(b.Endpoint.Address, b.Endpoint.Port),
                    adapterKind = b.AdapterKind?.ToString(),
                    interfaceName = b.InterfaceName,
                    firewallStatus = b.Firewall?.Status.ToString(),
                    firewallSummary = b.Firewall?.UserSummary,
                    optionA = b.Firewall?.OptionA?.AddCommandText,
                }),
            });
        });

        app.MapGet("/api/pairs", async (IPairStore pairs, CompanionConnectivityService conn, CancellationToken ct) =>
        {
            IReadOnlyList<PairedDeviceRecord> list = await pairs.ListAsync(ct).ConfigureAwait(false);
            HashSet<string> active = new(conn.ActiveDeviceIds, StringComparer.Ordinal);
            return Results.Ok(list.Select(p => new
            {
                p.DeviceId,
                p.Fingerprint,
                p.DisplayName,
                p.Platform,
                p.PairedAt,
                revoked = p.RevokedAt.HasValue,
                p.RevokedAt,
                connected = active.Contains(p.DeviceId),
            }));
        });

        app.MapPost("/api/pairs/{deviceId}/revoke", async (
            string deviceId,
            CompanionConnectivityService conn,
            CancellationToken ct) =>
        {
            bool revoked = await conn.RevokeDeviceAsync(deviceId, ct).ConfigureAwait(false);
            return revoked ? Results.Ok(new { deviceId, revoked = true }) : Results.NotFound();
        });

        app.MapGet("/api/policies", async (IPairPolicyStore store, CancellationToken ct) =>
            Results.Ok(await store.ListPoliciesAsync(ct).ConfigureAwait(false)));

        app.MapGet("/api/policies/{deviceId}", async (string deviceId, IPairPolicyStore store, CancellationToken ct) =>
        {
            PairPolicy? policy = await store.GetPolicyAsync(deviceId, ct).ConfigureAwait(false);
            return policy is null ? Results.NotFound() : Results.Ok(policy);
        });

        app.MapPut("/api/policies/{deviceId}", async (string deviceId, PairPolicyUpdateRequest req, IPairPolicyStore store, CancellationToken ct) =>
        {
            var policy = new PairPolicy
            {
                PeerDeviceId = deviceId,
                AllowedProjects = new HashSet<string>(req.AllowedProjects ?? [], StringComparer.Ordinal),
                MayStartAgents = req.MayStartAgents,
                MayStopAgents = req.MayStopAgents,
                MaySendPrompts = req.MaySendPrompts,
                MayApprovePermissions = req.MayApprovePermissions,
                MayReadSessions = req.MayReadSessions,
            };
            await store.SetPolicyAsync(policy, ct).ConfigureAwait(false);
            return Results.Ok(policy);
        });

        app.MapGet("/api/audit", async (int? limit, IAuditLog auditLog, CancellationToken ct) =>
        {
            int cap = Math.Clamp(limit ?? 200, 1, 1000);
            IReadOnlyList<AuditEntry> entries = await auditLog.ReadEntriesAsync(sinceUtc: null, maxEntries: cap, ct).ConfigureAwait(false);
            return Results.Ok(entries);
        });

        app.MapGet("/api/sessions", async (AgentAdapterRegistry reg, CancellationToken ct) =>
        {
            List<AgentSessionInfo> all = [];
            foreach (IAgentAdapter adapter in reg.ListAdapters())
            {
                all.AddRange(await adapter.ListSessionsAsync(ct).ConfigureAwait(false));
            }

            return Results.Ok(all);
        });

        app.MapGet("/api/projects", async (ProjectRegistry projects, CancellationToken ct) =>
            Results.Ok(await projects.ListAsync(ct).ConfigureAwait(false)));

        app.MapPut("/api/projects/{projectId}", async (string projectId, ProjectUpsertRequest req, ProjectRegistry projects, CancellationToken ct) =>
        {
            try
            {
                RegisteredProject saved = await projects.UpsertAsync(projectId, req.WorkingDirectory, req.DisplayName, ct).ConfigureAwait(false);
                return Results.Ok(saved);
            }
            catch (ArgumentException ex)
            {
                return Results.BadRequest(new { error = ex.Message });
            }
        });

        app.MapDelete("/api/projects/{projectId}", async (string projectId, ProjectRegistry projects, CancellationToken ct) =>
            await projects.RemoveAsync(projectId, ct).ConfigureAwait(false)
                ? Results.Ok(new { projectId, removed = true })
                : Results.NotFound());

        app.MapPost("/api/pairing/start", (QrPairingService pairing, CompanionConnectivityService conn) =>
        {
            try
            {
                IReadOnlyList<string> endpoints = conn.AdvertisedEndpoints.Count > 0
                    ? conn.AdvertisedEndpoints
                    : ["127.0.0.1:47321"];
                ActivePairingSession session = pairing.BeginSession(
                    lanEndpoints: endpoints,
                    relayUrl: conn.ConfiguredRelayUrl);
                return Results.Ok(new
                {
                    session.SessionId,
                    session.ExpiresAt,
                    qrUri = session.QrUri,
                    endpoints,
                });
            }
            catch (InvalidOperationException ex)
            {
                return Results.Conflict(new { error = ex.Message });
            }
        });

        app.MapPost("/api/pairing/cancel", (QrPairingService pairing) =>
        {
            pairing.CancelActiveSession();
            return Results.Ok(new { cancelled = true });
        });

        app.MapGet("/api/pairing/sas", (PendingSasCoordinator sas) =>
            Results.Ok(sas.ListPending()));

        app.MapPost("/api/pairing/sas/{requestId}", (string requestId, SasDecisionRequest req, PendingSasCoordinator sas) =>
            sas.TryResolve(requestId, req.Approved)
                ? Results.Ok(new { requestId, req.Approved })
                : Results.NotFound());

        await app.RunAsync().ConfigureAwait(false);
    }

    private static CompanionOptions LoadOptions(IConfiguration configuration, IHostEnvironment env)
    {
        var opts = new CompanionOptions();
        configuration.GetSection("FREEREIN_COMPANION").Bind(opts);
        if (env.IsEnvironment("Testing") && configuration["FREEREIN_COMPANION:ListenerPort"] is null)
        {
            opts.ListenerPort = 0;
            opts.EnableMdns = false;
        }

        return opts;
    }

    /// <summary>Request payload for updating a device's <see cref="PairPolicy"/>.</summary>
    public sealed record PairPolicyUpdateRequest(
        string[]? AllowedProjects,
        bool MayStartAgents,
        bool MayStopAgents,
        bool MaySendPrompts,
        bool MayApprovePermissions,
        bool MayReadSessions);

    /// <summary>Request payload for approving or rejecting a live pairing SAS code.</summary>
    public sealed record SasDecisionRequest(bool Approved);

    /// <summary>Request payload for registering a local PC project directory.</summary>
    public sealed record ProjectUpsertRequest(string WorkingDirectory, string? DisplayName = null);
}
