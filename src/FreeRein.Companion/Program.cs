using System.Net;
using FreeRein.Companion.Adapters;
using FreeRein.Connectivity;
using FreeRein.Connectivity.Protocol;
using FreeRein.Connectivity.Security;
using FreeRein.Connectivity.Transport;

namespace FreeRein.Companion;

/// <summary>
/// User-session PC Companion host (roadmap 6B):
/// serves the localhost-only (127.0.0.1) management dashboard (Pair Policy UI, Audit Log Viewer,
/// Pairing &amp; Revocation, Diagnostics) and wires <see cref="AuthorizedMessageRouter"/> to local
/// <see cref="IAgentAdapter"/>s.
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
                int uiPort = ctx.Configuration.GetValue("FREEREIN_COMPANION:UiPort", 47322);
                kestrel.Listen(IPAddress.Loopback, uiPort);
            }
        });

        builder.Services.AddSingleton(_ => DeviceIdentity.Generate());
        builder.Services.AddSingleton<IPairStore, InMemoryPairStore>();
        builder.Services.AddSingleton<IPairPolicyStore, InMemoryPairPolicyStore>();
        builder.Services.AddSingleton<PermissionRequestTracker>();
        builder.Services.AddSingleton(sp =>
        {
            IConfiguration cfg = sp.GetRequiredService<IConfiguration>();
            string dataDir = cfg["FREEREIN_COMPANION:DataDir"]
                ?? Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "FreeRein", "audit");
            return new AppendOnlyAuditLog(new AuditLogOptions { LogDirectory = dataDir });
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
                sp.GetRequiredService<PermissionRequestTracker>());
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

        WebApplication app = builder.Build();
        app.UseDefaultFiles();
        app.UseStaticFiles();

        // Loopback-only guard for management APIs.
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

        app.MapGet("/api/diagnostics", async (DeviceIdentity id, IPairStore pairs, AgentAdapterRegistry reg, AppendOnlyAuditLog audit, CancellationToken ct) =>
            Results.Ok(new
            {
                deviceId = id.DeviceId,
                fingerprint = id.Fingerprint,
                pairedCount = (await pairs.ListAsync(ct).ConfigureAwait(false)).Count,
                adapters = reg.ListAdapters().Select(a => new { a.AgentId, a.DisplayName }),
                auditSegments = audit.SegmentCount,
            }));

        app.MapGet("/api/pairs", async (IPairStore pairs, CancellationToken ct) =>
            Results.Ok(await pairs.ListAsync(ct).ConfigureAwait(false)));

        app.MapPost("/api/pairs/{deviceId}/revoke", async (string deviceId, IPairStore pairs, IPairPolicyStore policies, CancellationToken ct) =>
        {
            bool revoked = await pairs.RevokeAsync(deviceId, DateTimeOffset.UtcNow, ct).ConfigureAwait(false);
            await policies.RemovePolicyAsync(deviceId, ct).ConfigureAwait(false);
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

        app.MapPost("/api/pairing/start", (QrPairingService pairing) =>
        {
            try
            {
                ActivePairingSession session = pairing.BeginSession(lanEndpoints: ["127.0.0.1:47321"]);
                return Results.Ok(new { session.SessionId, session.ExpiresAt, qrUri = session.QrUri });
            }
            catch (InvalidOperationException ex)
            {
                return Results.Conflict(new { error = ex.Message });
            }
        });

        await app.RunAsync().ConfigureAwait(false);
    }

    /// <summary>Request payload for updating a device's <see cref="PairPolicy"/>.</summary>
    public sealed record PairPolicyUpdateRequest(
        string[]? AllowedProjects,
        bool MayStartAgents,
        bool MayStopAgents,
        bool MaySendPrompts,
        bool MayApprovePermissions,
        bool MayReadSessions);
}
