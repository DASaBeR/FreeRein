using System.Net;
using FreeRein.Companion.Adapters;
using FreeRein.Companion.Bridge;
using FreeRein.Companion.Connectivity;
using FreeRein.Companion.Hooks;
using FreeRein.Companion.Models;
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
        builder.Services.AddSingleton<QuestionRequestTracker>();
        builder.Services.AddSingleton<SessionActivityStore>();
        builder.Services.AddSingleton<PendingSasCoordinator>();
        builder.Services.AddSingleton(sp =>
        {
            CompanionOptions opts = sp.GetRequiredService<CompanionOptions>();
            return new ProjectRegistry(opts.DataDir);
        });
        builder.Services.AddSingleton(sp =>
        {
            CompanionOptions opts = sp.GetRequiredService<CompanionOptions>();
            return new NotificationPreferencesStore(opts.DataDir);
        });
        builder.Services.AddSingleton(_ => new PeerStreamBridge());
        builder.Services.AddSingleton(sp =>
        {
            CompanionOptions opts = sp.GetRequiredService<CompanionOptions>();
            return new BridgedSessionMetadataStore(opts.DataDir);
        });
        builder.Services.AddSingleton<SessionPromptScheduler>();
        builder.Services.AddSingleton(sp =>
        {
            CompanionOptions opts = sp.GetRequiredService<CompanionOptions>();
            bool isTesting = sp.GetRequiredService<IHostEnvironment>().IsEnvironment("Testing");
            var bridgeOpts = new AntigravityBridgeOptions
            {
                ExecutablePath = opts.AntigravityExecutable,
                BrainDirectory = string.IsNullOrWhiteSpace(opts.AntigravityBrainDirectory)
                    ? new AntigravityBridgeOptions().BrainDirectory
                    : opts.AntigravityBrainDirectory!,
                AdditionalBrainDirectories = isTesting ? [] : null,
                EnableCliConversationList = !isTesting,
                ConversationServiceAddress = isTesting ? string.Empty : null,
                ConversationServiceCsrfToken = isTesting ? string.Empty : null,
            };
            return new AntigravitySessionBridgeProvider(
                sp.GetRequiredService<BridgedSessionMetadataStore>(),
                bridgeOpts);
        });
        builder.Services.AddSingleton(sp =>
        {
            CompanionOptions opts = sp.GetRequiredService<CompanionOptions>();
            bool isTesting = sp.GetRequiredService<IHostEnvironment>().IsEnvironment("Testing");
            var claudeOpts = new ClaudeCodeBridgeOptions
            {
                ExecutablePath = opts.ClaudeExecutable,
                ProjectsDirectory = !string.IsNullOrWhiteSpace(opts.ClaudeProjectsDirectory)
                    ? opts.ClaudeProjectsDirectory!
                    : (isTesting ? Path.Combine(opts.DataDir, "_test-claude-projects") : new ClaudeCodeBridgeOptions().ProjectsDirectory),
            };
            var claudeProvider = new ClaudeCodeSessionBridgeProvider(
                sp.GetRequiredService<BridgedSessionMetadataStore>(),
                claudeOpts);

            // Sessions running in VS Code can be stopped through the hooks (11C-7b); resolved on use to avoid a cycle.
            claudeProvider.ExternalStopAvailable = (sessionId, running) =>
                sp.GetRequiredService<ClaudeSessionStopper>().CanStop(sessionId, running);
            return claudeProvider;
        });
        builder.Services.AddSingleton(sp =>
        {
            CompanionOptions opts = sp.GetRequiredService<CompanionOptions>();
            bool isTesting = sp.GetRequiredService<IHostEnvironment>().IsEnvironment("Testing");
            var codexOpts = new CodexBridgeOptions
            {
                ExecutablePath = opts.CodexExecutable,
                SessionsDirectory = !string.IsNullOrWhiteSpace(opts.CodexSessionsDirectory)
                    ? opts.CodexSessionsDirectory!
                    : (isTesting ? Path.Combine(opts.DataDir, "_test-codex-sessions") : new CodexBridgeOptions().SessionsDirectory),
            };
            return new CodexSessionBridgeProvider(
                sp.GetRequiredService<BridgedSessionMetadataStore>(),
                codexOpts);
        });
        builder.Services.AddSingleton(sp =>
        {
            var coordinator = new SessionBridgeCoordinator(
                sp.GetRequiredService<ProjectRegistry>(),
                sp.GetRequiredService<PeerStreamBridge>(),
                sp.GetRequiredService<BridgedSessionMetadataStore>(),
                sp.GetRequiredService<SessionPromptScheduler>());
            coordinator.RegisterProvider(sp.GetRequiredService<AntigravitySessionBridgeProvider>());
            coordinator.RegisterProvider(sp.GetRequiredService<ClaudeCodeSessionBridgeProvider>());
            coordinator.RegisterProvider(sp.GetRequiredService<CodexSessionBridgeProvider>());
            return coordinator;
        });

        builder.Services.AddSingleton(sp =>
        {
            CompanionOptions opts = sp.GetRequiredService<CompanionOptions>();
            string auditDir = Path.Combine(opts.DataDir, "audit");
            return new AppendOnlyAuditLog(new AuditLogOptions { LogDirectory = auditDir });
        });
        builder.Services.AddSingleton<IAuditLog>(sp => sp.GetRequiredService<AppendOnlyAuditLog>());

        builder.Services.AddSingleton(sp =>
        {
            CompanionOptions opts = sp.GetRequiredService<CompanionOptions>();
            return new AntigravityAgentAdapter(
                sp.GetRequiredService<ProjectRegistry>(),
                sp.GetRequiredService<PeerStreamBridge>(),
                sp.GetRequiredService<PermissionRequestTracker>(),
                executablePath: opts.AntigravityExecutable,
                questionTracker: sp.GetRequiredService<QuestionRequestTracker>(),
                activityStore: sp.GetRequiredService<SessionActivityStore>());
        });

        builder.Services.AddSingleton(sp => new GuidedDemoAgentAdapter(
            sp.GetRequiredService<PeerStreamBridge>(),
            sp.GetRequiredService<PermissionRequestTracker>(),
            sp.GetRequiredService<QuestionRequestTracker>(),
            sp.GetRequiredService<SessionActivityStore>()));

        builder.Services.AddSingleton(sp =>
        {
            var registry = new AgentAdapterRegistry();
            AntigravityAgentAdapter agy = sp.GetRequiredService<AntigravityAgentAdapter>();
            registry.Register(agy);
            registry.RegisterAlias("antigravity", agy);
            registry.Register(new LocalProcessAgentAdapter("claude-code", "Claude Code", "claude"));
            registry.Register(new LocalProcessAgentAdapter("codex", "OpenAI Codex CLI", "codex"));
            registry.Register(new LocalProcessAgentAdapter("opencode", "OpenCode", "opencode"));
            registry.Register(sp.GetRequiredService<GuidedDemoAgentAdapter>());
            return registry;
        });

        builder.Services.AddSingleton(sp =>
        {
            var router = new MessageRouter();
            AgentAdapterMessageWiring.RegisterHandlers(
                router,
                sp.GetRequiredService<AgentAdapterRegistry>(),
                sp.GetRequiredService<PermissionRequestTracker>(),
                sp.GetRequiredService<PeerStreamBridge>(),
                sp.GetRequiredService<ProjectRegistry>(),
                sp.GetRequiredService<IPairPolicyStore>(),
                sp.GetRequiredService<QuestionRequestTracker>(),
                sp.GetRequiredService<SessionActivityStore>(),
                sp.GetRequiredService<SessionBridgeCoordinator>(),
                sp.GetRequiredService<ClaudeQuestionBroker>(),
                sp.GetRequiredService<ClaudeApprovalBroker>(),
                sp.GetRequiredService<ClaudeSessionStopper>());
            return router;
        });

        builder.Services.AddSingleton<IMessageRouter>(sp =>
        {
            AgentAdapterRegistry reg = sp.GetRequiredService<AgentAdapterRegistry>();
            SessionBridgeCoordinator bridge = sp.GetRequiredService<SessionBridgeCoordinator>();
            return new AuthorizedMessageRouter(
                sp.GetRequiredService<MessageRouter>(),
                sp.GetRequiredService<IPairPolicyStore>(),
                sp.GetRequiredService<IAuditLog>(),
                sessionProjectResolver: sid => reg.ResolveProjectId(sid) ?? bridge.ResolveProjectId(sid));
        });

        builder.Services.AddSingleton(sp => new QrPairingService(
            sp.GetRequiredService<DeviceIdentity>(),
            sp.GetRequiredService<IPairStore>()));

        builder.Services.AddSingleton(sp =>
        {
            PendingSasCoordinator sas = sp.GetRequiredService<PendingSasCoordinator>();
            PeerStreamBridge streamBridge = sp.GetRequiredService<PeerStreamBridge>();
            SessionBridgeCoordinator sessionBridge = sp.GetRequiredService<SessionBridgeCoordinator>();
            return new CompanionSessionHost(
                sp.GetRequiredService<DeviceIdentity>(),
                sp.GetRequiredService<IPairStore>(),
                sp.GetRequiredService<QrPairingService>(),
                sp.GetRequiredService<IMessageRouter>(),
                sas.ConfirmSasAsync,
                onSessionAttached: channel =>
                {
                    streamBridge.AttachChannel(channel);

                    // Claude Code questions still waiting go to the device again (Phase 11C-3, decision D11C-3).
                    ClaudeQuestionBroker claudeQuestions = sp.GetRequiredService<ClaudeQuestionBroker>();
                    ClaudeApprovalBroker claudeApprovals = sp.GetRequiredService<ClaudeApprovalBroker>();
                    _ = Task.Run(async () =>
                    {
                        try
                        {
                            await claudeQuestions.SendAwayStateAsync(channel.PeerDeviceId).ConfigureAwait(false);
                            await claudeQuestions.RedeliverAsync(channel.PeerDeviceId).ConfigureAwait(false);
                            await claudeApprovals.RedeliverAsync(channel.PeerDeviceId).ConfigureAwait(false);
                        }
                        catch (Exception)
                        {
                            // Best effort: the device can still see the question in the next reconnect.
                        }
                    });
                },
                onSessionDetached: deviceId =>
                {
                    streamBridge.DetachChannel(deviceId);
                    _ = sessionBridge.DetachPeerAsync(deviceId);
                });
        });

        // Self-hosted Relay link (remote access plan 10B): "Connect to server" in the dashboard saves it in relay.json.
        builder.Services.AddSingleton(sp => new RelayConfigStore(sp.GetRequiredService<CompanionOptions>().DataDir));

        // Claude Code hooks (Phase 11C): per-install secret, settings-file installer and the loopback hook endpoints.
        builder.Services.AddSingleton(sp => new ClaudeHookSecretStore(sp.GetRequiredService<CompanionOptions>().DataDir));
        builder.Services.AddSingleton(sp =>
        {
            CompanionOptions opts = sp.GetRequiredService<CompanionOptions>();
            return new ClaudeHookInstaller(
                string.IsNullOrWhiteSpace(opts.ClaudeSettingsPath) ? ClaudeHookInstaller.DefaultSettingsPath : opts.ClaudeSettingsPath,
                opts.UiPort,
                sp.GetRequiredService<ClaudeHookSecretStore>(),
                () => sp.GetRequiredService<ClaudeForwardingSwitch>().HookTimeoutSeconds);
        });
        builder.Services.AddSingleton(sp =>
        {
            CompanionOptions opts = sp.GetRequiredService<CompanionOptions>();
            return new CodexHookInstaller(
                string.IsNullOrWhiteSpace(opts.CodexHooksPath) ? CodexHookInstaller.DefaultHooksPath : opts.CodexHooksPath,
                opts.DataDir,
                opts.UiPort,
                sp.GetRequiredService<ClaudeHookSecretStore>());
        });
        builder.Services.AddSingleton(sp =>
        {
            CompanionOptions opts = sp.GetRequiredService<CompanionOptions>();
            return new ClaudeForwardingSwitch(opts.DataDir, opts.ClaudeDefaultWaitMinutes);
        });
        builder.Services.AddSingleton<IClaudeDesktopAlert>(sp => OperatingSystem.IsWindows() && !sp.GetRequiredService<IHostEnvironment>().IsEnvironment("Testing")
            ? new WindowsToastAlert(sp.GetRequiredService<CompanionOptions>().UiPort)
            : new NoDesktopAlert());
        builder.Services.AddSingleton<IClaudeQuestionNotifier>(sp => new PeerStreamQuestionNotifier(sp.GetRequiredService<PeerStreamBridge>()));
        // The broker waits the user's chosen time; Claude Code's hook timeout is set a minute longer (ClaudeForwardingSwitch).
        builder.Services.AddSingleton(sp => new ClaudeQuestionBroker(
            sp.GetRequiredService<QuestionRequestTracker>(),
            sp.GetRequiredService<ProjectRegistry>(),
            sp.GetRequiredService<IPairStore>(),
            sp.GetRequiredService<IPairPolicyStore>(),
            sp.GetRequiredService<IClaudeQuestionNotifier>(),
            sp.GetRequiredService<ClaudeForwardingSwitch>(),
            maxWait: null,
            desktopAlert: sp.GetRequiredService<IClaudeDesktopAlert>()));
        builder.Services.AddSingleton(sp => new ClaudeApprovalBroker(
            sp.GetRequiredService<ProjectRegistry>(),
            sp.GetRequiredService<IPairStore>(),
            sp.GetRequiredService<IPairPolicyStore>(),
            sp.GetRequiredService<IClaudeQuestionNotifier>(),
            sp.GetRequiredService<ClaudeForwardingSwitch>(),
            sp.GetRequiredService<IAuditLog>(),
            desktopAlert: sp.GetRequiredService<IClaudeDesktopAlert>()));
        builder.Services.AddSingleton(sp => new ClaudeSessionStopper(
            sp.GetRequiredService<ClaudeQuestionBroker>(),
            sp.GetRequiredService<ClaudeApprovalBroker>(),
            () => sp.GetRequiredService<ClaudeHookInstaller>().GetStatus().State == ClaudeHookState.Installed,
            sp.GetRequiredService<IClaudeQuestionNotifier>()));
        builder.Services.AddSingleton(sp => new ClaudeHookGateway(
            sp.GetRequiredService<ClaudeHookSecretStore>(),
            sp.GetRequiredService<ClaudeQuestionBroker>(),
            approvals: sp.GetRequiredService<ClaudeApprovalBroker>(),
            stopper: sp.GetRequiredService<ClaudeSessionStopper>()));
        builder.Services.AddSingleton(sp =>
        {
            CompanionSessionHost host = sp.GetRequiredService<CompanionSessionHost>();
            var hub = new CompanionRelayHub(
                sp.GetRequiredService<DeviceIdentity>(),
                host,
                sp.GetRequiredService<RelayConfigStore>(),
                legacyRelayUrl: sp.GetRequiredService<CompanionOptions>().RelayUrl);

            // A phone that paired through the Relay can only reach this PC again once the Relay holds the dual-signed grant.
            host.PairingCompleted = async (completion, mode, ct) =>
            {
                if (mode == NoiseMode.Relay)
                {
                    await hub.TryCreateGrantAsync(completion, ct).ConfigureAwait(false);
                }
            };
            return hub;
        });

        builder.Services.AddSingleton<CompanionConnectivityService>();
        builder.Services.AddHostedService(sp => sp.GetRequiredService<CompanionConnectivityService>());

        // Serve the dashboard from the embedded copy of wwwroot: works from any working directory and in a
        // single-file publish (no loose wwwroot folder next to the .exe).
        builder.Environment.WebRootFileProvider =
            new Microsoft.Extensions.FileProviders.ManifestEmbeddedFileProvider(typeof(Program).Assembly, "wwwroot");

        WebApplication app = builder.Build();

        // Guard for the dashboard and management APIs, ahead of everything else (static files included): loopback
        // peers only, a loopback Host header (against DNS rebinding), and same-origin state-changing requests
        // (against cross-site POSTs). Never exposed on LAN or WAN.
        app.Use(async (ctx, next) =>
        {
            LocalApiRefusal refusal = LocalApiGuard.Evaluate(ctx);
            if (refusal != LocalApiRefusal.None)
            {
                ctx.Response.StatusCode = refusal == LocalApiRefusal.ForeignHost
                    ? StatusCodes.Status421MisdirectedRequest
                    : StatusCodes.Status403Forbidden;
                return;
            }

            await next().ConfigureAwait(false);
        });

        app.UseDefaultFiles();
        app.UseStaticFiles();

        app.MapGet("/api/diagnostics", async (
            DeviceIdentity id,
            IPairStore pairs,
            AgentAdapterRegistry reg,
            SessionBridgeCoordinator bridge,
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
                hostName = Environment.MachineName,
                pairedCount = pairList.Count(p => !p.RevokedAt.HasValue),
                listeningEndpoints = conn.AdvertisedEndpoints,
                activeDeviceIds = conn.ActiveDeviceIds,
                relayState = conn.RelayStatus.State.ToString(),
                relayConfigured = !string.IsNullOrWhiteSpace(conn.ConfiguredRelayUrl),
                mdnsActive = conn.IsMdnsAdvertising,
                hasUsableLan = net?.HasUsableLan ?? false,
                hasUsablePrivateNetwork = net?.HasUsablePrivateNetwork ?? false,
                privateNetworks = net?.Interfaces
                    .Where(i => i.Kind is NetworkAdapterKind.Tailscale or NetworkAdapterKind.WireGuard or NetworkAdapterKind.ZeroTier or NetworkAdapterKind.OtherVpn)
                    .Select(i => new
                    {
                        kind = i.Kind.ToString(),
                        interfaceName = i.InterfaceName,
                        state = i.State.ToString(),
                        note = i.StatusNote,
                    }),
                adapters = reg.ListCapabilities(),
                bridgeProviders = bridge.ListProviders(),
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

        app.MapPost("/api/diagnostics/selftest", async (CompanionConnectivityService conn, CancellationToken ct) =>
        {
            IReadOnlyList<ReachabilitySelfTestResult> results = await conn.RunReachabilitySelfTestAsync(ct).ConfigureAwait(false);
            return Results.Ok(results.Select(r => new
            {
                endpoint = EndpointParser.FormatShareableHostPort(r.Endpoint.Address, r.Endpoint.Port),
                r.Reachable,
                elapsedMs = Math.Round(r.Elapsed.TotalMilliseconds, 1),
                r.Error,
                firewallStatus = r.Firewall?.Status.ToString(),
                firewallSummary = r.Firewall?.UserSummary,
            }));
        });

        app.MapGet("/api/diagnostics/export", async (
            DeviceIdentity id,
            IPairStore pairs,
            AgentAdapterRegistry reg,
            CompanionConnectivityService conn,
            CancellationToken ct) =>
        {
            IReadOnlyList<PairedDeviceRecord> pairList = await pairs.ListAsync(ct).ConfigureAwait(false);
            NetworkDiagnosticsReport? net = conn.InspectNetwork();
            return Results.Ok(new
            {
                generatedAtUtc = DateTimeOffset.UtcNow,
                note = "Sanitized support diagnostics bundle. Contains no private keys, pairing secrets, or prompt contents.",
                hostName = Environment.MachineName,
                os = Environment.OSVersion.VersionString,
                deviceFingerprint = id.Fingerprint,
                pairedDeviceCount = pairList.Count(p => !p.RevokedAt.HasValue),
                activeConnections = conn.ActiveDeviceIds.Count,
                mdnsActive = conn.IsMdnsAdvertising,
                relayConfigured = !string.IsNullOrWhiteSpace(conn.ConfiguredRelayUrl),
                relayState = conn.RelayStatus.State.ToString(),
                hasUsableLan = net?.HasUsableLan ?? false,
                hasUsablePrivateNetwork = net?.HasUsablePrivateNetwork ?? false,
                hints = net?.Hints.Select(h => new { h.Code, h.Title, h.Message }),
                adapters = reg.ListCapabilities().Select(a => new { a.AgentId, a.DisplayName, a.IsAvailable, a.IntegrationType }),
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

        app.MapPut("/api/policies/{deviceId}", async (
            string deviceId,
            PairPolicyUpdateRequest req,
            IPairPolicyStore store,
            ProjectRegistry projects,
            SessionBridgeCoordinator bridge,
            PeerStreamBridge streamBridge,
            CompanionConnectivityService conn,
            CancellationToken ct) =>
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

            // If this phone is currently connected, push updated project list & bridged sessions immediately.
            if (conn.ActiveDeviceIds.Contains(deviceId))
            {
                IReadOnlyList<RegisteredProject> allProjects = await projects.ListAsync(ct).ConfigureAwait(false);
                RegisteredProject[] allowed = allProjects
                    .Where(p => policy.AllowedProjects.Contains(p.ProjectId))
                    .ToArray();
                await streamBridge.EnqueueSessionStatusAsync(
                    deviceId,
                    corr: null,
                    new
                    {
                        type = "project_list",
                        projects = allowed.Select(p => new
                        {
                            projectId = p.ProjectId,
                            displayName = p.DisplayName ?? p.ProjectId,
                        }),
                    },
                    ct).ConfigureAwait(false);

                if (policy.MayReadSessions)
                {
                    IReadOnlyList<BridgedSessionSummary> discovered = await bridge.DiscoverSessionsAsync(
                        projectIdFilter: null,
                        providerIdFilter: null,
                        allowedProjects: policy.AllowedProjects,
                        cancellationToken: ct).ConfigureAwait(false);
                    await streamBridge.EnqueueBridgedSessionsAsync(
                        deviceId,
                        corr: null,
                        projectId: null,
                        discovered,
                        bridge.ListProviders(),
                        ct).ConfigureAwait(false);
                }
            }

            return Results.Ok(policy);
        });

        app.MapGet("/api/audit", async (int? limit, IAuditLog auditLog, CancellationToken ct) =>
        {
            int cap = Math.Clamp(limit ?? 200, 1, 1000);
            IReadOnlyList<AuditEntry> entries = await auditLog.ReadEntriesAsync(sinceUtc: null, maxEntries: cap, ct).ConfigureAwait(false);
            return Results.Ok(entries);
        });

        app.MapGet("/api/sessions", async (
            AgentAdapterRegistry reg,
            SessionActivityStore activityStore,
            QuestionRequestTracker questionTracker,
            CancellationToken ct) =>
        {
            List<object> all = [];
            foreach (IAgentAdapter adapter in reg.ListAdapters())
            {
                foreach (AgentSessionInfo s in await adapter.ListSessionsAsync(ct).ConfigureAwait(false))
                {
                    (string? title, DateTimeOffset? lastAct, int count, string? lastSummary) = activityStore.GetSessionMeta(s.SessionId);
                    int pendingQuestions = questionTracker.List(s.SessionId).Count(q => q.Status == "pending");
                    int pendingPermissions = activityStore.ListPermissions(pendingOnly: true, s.SessionId).Count;
                    string effectiveState = pendingQuestions > 0 || pendingPermissions > 0
                        ? (s.State == "exited" ? "exited" : "waiting_for_input")
                        : s.State;

                    all.Add(new
                    {
                        s.SessionId,
                        s.Agent,
                        agentDisplayName = adapter.DisplayName,
                        s.ProjectId,
                        state = effectiveState,
                        s.StartedAtUtc,
                        title = title ?? $"{adapter.DisplayName} · {s.ProjectId}",
                        lastActivityUtc = lastAct ?? s.StartedAtUtc,
                        eventCount = count,
                        lastSummary,
                        pendingQuestionCount = pendingQuestions,
                        pendingPermissionCount = pendingPermissions,
                    });
                }
            }

            return Results.Ok(all);
        });

        app.MapPost("/api/sessions", async (
            LocalSessionStartRequest req,
            AgentAdapterRegistry reg,
            SessionActivityStore activityStore,
            CancellationToken ct) =>
        {
            if (string.IsNullOrWhiteSpace(req.Agent) || !reg.TryGetAdapter(req.Agent, out IAgentAdapter? adapter) || adapter is null)
            {
                return Results.BadRequest(new { error = "Unknown agent adapter." });
            }

            string projectId = string.IsNullOrWhiteSpace(req.ProjectId)
                ? (adapter is GuidedDemoAgentAdapter ? "demo-workspace" : string.Empty)
                : req.ProjectId.Trim();
            if (string.IsNullOrWhiteSpace(projectId))
            {
                return Results.BadRequest(new { error = "Please select a registered project workspace first." });
            }

            try
            {
                AgentSessionInfo started = await adapter.StartSessionAsync(projectId, req.Options, ct).ConfigureAwait(false);
                reg.TrackSession(started);
                activityStore.UpsertSession(started.SessionId, started.Agent, started.ProjectId, started.State, started.StartedAtUtc, req.Title);
                return Results.Ok(started);
            }
            catch (Exception ex) when (ex is ArgumentException or InvalidOperationException or System.ComponentModel.Win32Exception)
            {
                return Results.BadRequest(new { error = ex.Message });
            }
        });

        app.MapPatch("/api/sessions/{sessionId}", (string sessionId, SessionRenameRequest req, SessionActivityStore activityStore) =>
            activityStore.RenameSession(sessionId, req.Title)
                ? Results.Ok(new { sessionId, title = req.Title.Trim() })
                : Results.NotFound());

        app.MapPost("/api/sessions/{sessionId}/stop", async (
            string sessionId,
            AgentAdapterRegistry reg,
            QuestionRequestTracker questionTracker,
            CancellationToken ct) =>
        {
            IAgentAdapter? adapter = reg.ResolveAdapterForSession(sessionId);
            if (adapter is null)
            {
                return Results.NotFound();
            }

            bool stopped = await adapter.StopSessionAsync(sessionId, ct).ConfigureAwait(false);
            if (stopped)
            {
                questionTracker.CancelSessionQuestions(sessionId);
            }

            return stopped ? Results.Ok(new { sessionId, stopped = true }) : Results.NotFound();
        });

        app.MapPost("/api/sessions/{sessionId}/prompt", async (
            string sessionId,
            SessionPromptRequest req,
            AgentAdapterRegistry reg,
            SessionActivityStore activityStore,
            CancellationToken ct) =>
        {
            if (string.IsNullOrWhiteSpace(req.Text))
            {
                return Results.BadRequest(new { error = "Message text cannot be empty." });
            }

            IAgentAdapter? adapter = reg.ResolveAdapterForSession(sessionId);
            if (adapter is null)
            {
                return Results.NotFound();
            }

            bool sent = await adapter.SendPromptAsync(sessionId, req.Text, ct).ConfigureAwait(false);
            if (sent && adapter is not GuidedDemoAgentAdapter)
            {
                activityStore.AppendEvent(sessionId, "message", "You", req.Text, status: "sent");
            }

            return sent ? Results.Ok(new { sessionId, sent = true }) : Results.BadRequest(new { error = "Session is no longer active." });
        });

        app.MapGet("/api/sessions/{sessionId}/activity", (string sessionId, long? afterSeq, SessionActivityStore activityStore) =>
            Results.Ok(new
            {
                sessionId,
                events = activityStore.GetEvents(sessionId, afterSeq ?? 0),
                rawOutput = activityStore.GetRawOutput(sessionId),
            }));

        app.MapGet("/api/questions", (string? sessionId, QuestionRequestTracker questionTracker) =>
            Results.Ok(questionTracker.List(sessionId)));

        app.MapPost("/api/questions/{questionId}/answer", async (
            string questionId,
            LocalQuestionAnswerRequest req,
            QuestionRequestTracker questionTracker,
            AgentAdapterRegistry reg,
            ClaudeQuestionBroker claudeQuestions,
            CancellationToken ct) =>
        {
            AgentQuestion? existing = questionTracker.Get(questionId);
            if (existing is null)
            {
                return Results.NotFound(new { error = "Question not found." });
            }

            var payload = new QuestionAnswerPayload(
                questionId,
                existing.SessionId,
                req.SubmissionId,
                req.SelectedOptionIds ?? [],
                req.OtherSelected,
                req.CustomText);

            QuestionResolutionResult res = questionTracker.TrySubmitAnswer(payload, "LOCAL_COMPANION");
            if (res.Status != QuestionResolutionStatus.Accepted)
            {
                int code = res.Status is QuestionResolutionStatus.Expired or QuestionResolutionStatus.AlreadyResolved or QuestionResolutionStatus.DuplicateSubmission
                    ? StatusCodes.Status409Conflict
                    : StatusCodes.Status400BadRequest;
                return Results.Json(new { status = res.Status.ToString(), error = res.ErrorMessage, question = res.Question }, statusCode: code);
            }

            if (claudeQuestions.Owns(questionId) || existing.QuestionId.StartsWith(ClaudeQuestionMapper.SetIdPrefix, StringComparison.Ordinal))
            {
                // A Claude Code hook question: the broker hands the answer to the waiting hook call.
                return Results.Ok(new { status = "answered", delivered = true, question = res.Question, formattedAnswer = res.FormattedAnswerText });
            }

            IAgentAdapter? adapter = reg.ResolveAdapterForSession(existing.SessionId);
            bool delivered = adapter is IInteractiveAgentAdapter interactive
                ? await interactive.SubmitQuestionAnswerAsync(res.Question!, payload, res.FormattedAnswerText!, ct).ConfigureAwait(false)
                : adapter is not null && await adapter.SendPromptAsync(existing.SessionId, $"[Answer to {res.Question!.TabLabel}] {res.FormattedAnswerText}", ct).ConfigureAwait(false);

            return Results.Ok(new
            {
                status = "answered",
                delivered,
                question = res.Question,
                formattedAnswer = res.FormattedAnswerText,
            });
        });

        app.MapGet("/api/permissions", (string? sessionId, bool? all, SessionActivityStore activityStore) =>
            Results.Ok(activityStore.ListPermissions(pendingOnly: all != true, sessionId)));

        app.MapPost("/api/permissions/{requestId}/decision", async (
            string requestId,
            LocalPermissionDecisionRequest req,
            PermissionRequestTracker permTracker,
            SessionActivityStore activityStore,
            AgentAdapterRegistry reg,
            CancellationToken ct) =>
        {
            if (req.Decision is not ("allow" or "deny"))
            {
                return Results.BadRequest(new { error = "Decision must be 'allow' or 'deny'." });
            }

            string scope = string.IsNullOrWhiteSpace(req.Scope) ? "once" : req.Scope;
            PendingPermissionInfo? info = activityStore.ListPermissions(pendingOnly: true)
                .FirstOrDefault(p => string.Equals(p.RequestId, requestId, StringComparison.Ordinal));
            if (info is null || !permTracker.TryResolveDecision(requestId, info.PeerDeviceId, req.Decision))
            {
                return Results.Conflict(new { error = "Permission request was already resolved or expired." });
            }

            activityStore.MarkPermissionResolved(requestId, req.Decision);
            foreach (IAgentAdapter adapter in reg.ListAdapters())
            {
                if (await adapter.ApplyPermissionDecisionAsync(requestId, req.Decision, scope, ct).ConfigureAwait(false))
                {
                    break;
                }
            }

            return Results.Ok(new { requestId, decision = req.Decision, scope });
        });

        app.MapGet("/api/notifications/preferences", async (NotificationPreferencesStore store, CancellationToken ct) =>
            Results.Ok(await store.GetAsync(ct).ConfigureAwait(false)));

        app.MapPut("/api/notifications/preferences", async (NotificationPreferences req, NotificationPreferencesStore store, CancellationToken ct) =>
            Results.Ok(await store.SaveAsync(req, ct).ConfigureAwait(false)));

        app.MapGet("/api/projects", async (ProjectRegistry projects, CancellationToken ct) =>
            Results.Ok(await projects.ListAsync(ct).ConfigureAwait(false)));

        app.MapGet("/api/bridge/providers", (SessionBridgeCoordinator bridge) =>
            Results.Ok(bridge.ListProviders()));

        app.MapGet("/api/bridge/sessions", async (
            string? projectId,
            string? providerId,
            SessionBridgeCoordinator bridge,
            CancellationToken ct) =>
        {
            IReadOnlyList<BridgedSessionSummary> sessions = await bridge.DiscoverSessionsAsync(
                projectIdFilter: projectId,
                providerIdFilter: providerId,
                allowedProjects: null,
                cancellationToken: ct).ConfigureAwait(false);
            return Results.Ok(sessions);
        });

        app.MapPost("/api/bridge/sessions/{sessionId}/link", async (
            string sessionId,
            LinkBridgedSessionRequest req,
            ProjectRegistry projects,
            BridgedSessionMetadataStore metadataStore,
            SessionBridgeCoordinator bridge,
            CancellationToken ct) =>
        {
            if (string.IsNullOrWhiteSpace(req.ProjectId))
            {
                return Results.BadRequest(new { error = "ProjectId is required." });
            }

            RegisteredProject? project = await projects.GetAsync(req.ProjectId, ct).ConfigureAwait(false);
            if (project is null)
            {
                return Results.BadRequest(new { error = $"Project '{req.ProjectId}' is not registered." });
            }

            (ISessionBridgeProvider Provider, BridgedSessionSummary Summary)? resolved =
                await bridge.ResolveSessionAsync(sessionId, ct).ConfigureAwait(false);
            if (resolved is null)
            {
                return Results.NotFound(new { error = "Bridged session was not found." });
            }

            await metadataStore.UpsertAsync(
                new BridgedSessionLink(
                    sessionId,
                    resolved.Value.Provider.ProviderId,
                    project.ProjectId,
                    resolved.Value.Summary.Source,
                    resolved.Value.Summary.CreatedAtUtc,
                    req.Title),
                ct).ConfigureAwait(false);

            return Results.Ok(new { sessionId, projectId = project.ProjectId, linked = true });
        });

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

        app.MapPost("/api/pairing/start", async (
            QrPairingService pairing,
            CompanionConnectivityService conn,
            CompanionRelayHub relayHub,
            PendingSasCoordinator sas,
            CancellationToken ct) =>
        {
            try
            {
                // Every QR is single-use. To pair another phone (or after a page reload) the user just asks for a
                // fresh QR: any unused window is replaced. Only refuse while a phone is waiting for SAS approval,
                // otherwise we would silently kill that in-flight pairing.
                if (sas.ListPending().Count > 0)
                {
                    return Results.Conflict(new
                    {
                        error = "A phone is waiting for your approval. Approve or reject it below first, then generate a new QR for the next phone.",
                    });
                }

                pairing.CancelActiveSession();

                IReadOnlyList<string> endpoints = conn.AdvertisedEndpoints.Count > 0
                    ? conn.AdvertisedEndpoints
                    : ["127.0.0.1:47321"];

                // With a connected server, the QR also lets the phone pair from any network: it carries the Relay, a
                // single-use rendezvous valid as long as the QR, the server's pin, and a one-time invite for the phone.
                DateTimeOffset now = DateTimeOffset.UtcNow;
                RelayPairingTicket? ticket = await relayHub.PreparePairingAsync(now + PairingUri.MaxLifetime, ct).ConfigureAwait(false);
                TimeSpan ttl = ticket is null ? PairingUri.MaxLifetime : PairingUri.MaxLifetime - (DateTimeOffset.UtcNow - now);
                ActivePairingSession session = pairing.BeginSession(
                    lanEndpoints: endpoints,
                    relayUrl: ticket?.RelayUrl,
                    rendezvousId: ticket?.RendezvousId,
                    ttl: ttl > TimeSpan.Zero ? ttl : PairingUri.MaxLifetime,
                    relaySpkiPin: ticket?.SpkiPin,
                    relayInvite: ticket?.PhoneInvite);
                // A server with a publicly trusted certificate also hosts the browser app: the QR becomes an https link
                // that an iPhone's (or any phone's) camera opens there. The FreeRein app reads both forms.
                bool webLink = ticket is { SpkiPin: null };
                return Results.Ok(new
                {
                    session.SessionId,
                    session.ExpiresAt,
                    qrUri = webLink ? PairingUri.ToWebLink(session.QrUri, ticket!.RelayUrl) : session.QrUri,
                    endpoints,
                    viaServer = ticket is not null,
                    opensInBrowser = webLink,
                });
            }
            catch (InvalidOperationException ex)
            {
                return Results.Conflict(new { error = ex.Message });
            }
        });

        ClaudeHookGateway.Map(app);
        app.MapGet("/api/hooks/claude", (ClaudeHookInstaller installer, ClaudeHookGateway gateway) =>
            Results.Ok(ToHookDto(installer.GetStatus(), gateway.LastCallPerEvent)));
        app.MapPost("/api/hooks/claude/install", (ClaudeHookInstaller installer, ClaudeHookGateway gateway) =>
            ToHookChangeResult(installer.Install(), gateway.LastCallPerEvent));
        // Away switch, wait and PC notification (11C-3, decisions D11C-3/D11C-4); remembered in the data folder.
        app.MapGet("/api/hooks/claude/away", (ClaudeForwardingSwitch away) => Results.Ok(ToForwardingDto(away)));
        app.MapPost("/api/hooks/claude/away", (ForwardingRequest req, ClaudeForwardingSwitch away) =>
        {
            if (req.Away is { } a)
            {
                away.Set(a);
            }

            if (req.WaitMinutes is { } w)
            {
                away.SetWaitMinutes(w);
            }

            if (req.PcNotifications is { } n)
            {
                away.SetPcNotifications(n);
            }

            return Results.Ok(ToForwardingDto(away));
        });

        // Questions waiting in a hook, for the dashboard's "Claude is waiting" panel; answers use /api/questions/{id}/answer.
        app.MapGet("/api/hooks/claude/questions", (ClaudeQuestionBroker broker) => Results.Ok(broker.ListOpen()));
        app.MapPost("/api/hooks/claude/questions/{setId}/release", (string setId, ClaudeQuestionBroker broker) =>
            broker.Release(setId) ? Results.Ok(new { released = true }) : Results.NotFound(new { error = "This question is no longer waiting." }));

        // Tool approvals waiting in a hook (11C-4). A decision here is the user's own at this PC; it is audited by the broker.
        app.MapGet("/api/hooks/claude/approvals", (ClaudeApprovalBroker broker) => Results.Ok(broker.ListOpen()));
        app.MapPost("/api/hooks/claude/approvals/{requestId}/decision", (string requestId, ApprovalDecisionRequest req, ClaudeApprovalBroker broker) =>
        {
            if (req.Decision is not ("allow" or "deny"))
            {
                return Results.BadRequest(new { error = "Decision must be allow or deny." });
            }

            return broker.Decide(requestId, req.Decision, ClaudeApprovalBroker.LocalPeer)
                ? Results.Ok(new { decided = req.Decision })
                : Results.NotFound(new { error = "This approval is no longer waiting." });
        });
        app.MapPost("/api/hooks/claude/approvals/{requestId}/release", (string requestId, ClaudeApprovalBroker broker) =>
            broker.Release(requestId) ? Results.Ok(new { released = true }) : Results.NotFound(new { error = "This approval is no longer waiting." }));
        app.MapPost("/api/hooks/claude/uninstall", (ClaudeHookInstaller installer, ClaudeHookGateway gateway) =>
            ToHookChangeResult(installer.Uninstall(), gateway.LastCallPerEvent));

        // Codex approvals (11C-6): one PermissionRequest hook in ~/.codex/hooks.json that runs FreeRein's forwarder.
        app.MapGet("/api/hooks/codex", (CodexHookInstaller installer, ClaudeHookGateway gateway) =>
            Results.Ok(ToCodexHookDto(installer.GetStatus(), gateway.LastCodexCall)));
        app.MapPost("/api/hooks/codex/install", (CodexHookInstaller installer, ClaudeHookGateway gateway) =>
            ToCodexHookChangeResult(installer.Install(), gateway.LastCodexCall));
        app.MapPost("/api/hooks/codex/uninstall", (CodexHookInstaller installer, ClaudeHookGateway gateway) =>
            ToCodexHookChangeResult(installer.Uninstall(), gateway.LastCodexCall));

        app.MapGet("/api/relay", (CompanionRelayHub relayHub) => Results.Ok(ToRelayDto(relayHub.Status)));

        app.MapPost("/api/relay/connect", async (RelayConnectRequest req, CompanionRelayHub relayHub, CancellationToken ct) =>
        {
            RelayProblem? connectProblem = await relayHub.ConnectWithLinkAsync(req.Link ?? string.Empty, ct).ConfigureAwait(false);
            return connectProblem is null
                ? Results.Ok(ToRelayDto(relayHub.Status))
                : Results.BadRequest(new { error = connectProblem.Message, hint = connectProblem.Hint, code = connectProblem.Code });
        });

        app.MapPost("/api/relay/forget", async (CompanionRelayHub relayHub, CancellationToken ct) =>
        {
            await relayHub.ForgetAsync(ct).ConfigureAwait(false);
            return Results.Ok(ToRelayDto(relayHub.Status));
        });

        app.MapGet("/api/pairing/status", (QrPairingService pairing, PendingSasCoordinator sas) =>
        {
            (string SessionId, DateTimeOffset ExpiresAt)? info = pairing.GetActiveSessionInfo();
            return Results.Ok(new
            {
                active = info is not null,
                sessionId = info?.SessionId,
                expiresAt = info?.ExpiresAt,
                pendingApprovals = sas.ListPending().Count,
            });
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

    private static object ToHookDto(ClaudeHookStatus status, IReadOnlyList<ClaudeHookCall> calls) => new
    {
        state = status.State switch
        {
            ClaudeHookState.Installed => "installed",
            ClaudeHookState.Outdated => "outdated",
            ClaudeHookState.Unreadable => "unreadable",
            _ => "notInstalled",
        },
        settingsPath = status.SettingsPath,
        error = status.Error,
        lastCall = calls.Count == 0 ? null : new { calls[0].Event, calls[0].ToolName, calls[0].AtUtc },
        recentCalls = calls.Select(c => new { c.Event, c.ToolName, c.AtUtc }),
    };

    private static object ToCodexHookDto(ClaudeHookStatus status, ClaudeHookCall? last) => new
    {
        state = status.State switch
        {
            ClaudeHookState.Installed => "installed",
            ClaudeHookState.Outdated => "outdated",
            ClaudeHookState.Unreadable => "unreadable",
            _ => "notInstalled",
        },
        hooksPath = status.SettingsPath,
        error = status.Error,
        lastCall = last is null ? null : new { last.Event, last.ToolName, last.AtUtc },
    };

    private static IResult ToCodexHookChangeResult(ClaudeHookChangeResult result, ClaudeHookCall? last) =>
        result.Ok
            ? Results.Ok(new { status = ToCodexHookDto(result.Status, last), backupPath = result.BackupPath })
            : Results.Conflict(new { error = result.Error, status = ToCodexHookDto(result.Status, last) });

    private static object ToForwardingDto(ClaudeForwardingSwitch away) => new
    {
        away = away.IsAway,
        waitMinutes = away.WaitMinutes,
        minWaitMinutes = ClaudeForwardingSwitch.MinWaitMinutes,
        maxWaitMinutes = ClaudeForwardingSwitch.MaxWaitMinutes,
        pcNotifications = away.PcNotifications,
    };

    private static IResult ToHookChangeResult(ClaudeHookChangeResult result, IReadOnlyList<ClaudeHookCall> calls) =>
        result.Ok
            ? Results.Ok(new { status = ToHookDto(result.Status, calls), backupPath = result.BackupPath })
            : Results.Conflict(new { error = result.Error, status = ToHookDto(result.Status, calls) });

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

    /// <summary>Request payload for a dashboard decision on a waiting tool approval.</summary>
    public sealed record ApprovalDecisionRequest(string? Decision);

    /// <summary>Request payload for the Away switch, the wait and the PC notification; omitted fields stay as they are.</summary>
    public sealed record ForwardingRequest(bool? Away, int? WaitMinutes, bool? PcNotifications);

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

    /// <summary>Request payload for "Connect to server": the <c>freerein+server://</c> link printed by the server installer.</summary>
    public sealed record RelayConnectRequest(string? Link);

    private static object ToRelayDto(RelayLinkStatus status) => new
    {
        state = status.State.ToString(),
        relayUrl = status.RelayUrl,
        pinned = status.Pinned,
        connectedSince = status.ConnectedSince,
        activePhones = status.ActivePeers,
        problem = status.Problem is null ? null : new { code = status.Problem.Code, message = status.Problem.Message, hint = status.Problem.Hint },
    };

    /// <summary>Request payload for registering a local PC project directory.</summary>
    public sealed record ProjectUpsertRequest(string WorkingDirectory, string? DisplayName = null);

    /// <summary>Request payload for starting a local agent session from the PC dashboard.</summary>
    public sealed record LocalSessionStartRequest(string Agent, string? ProjectId = null, string? Title = null, Dictionary<string, string>? Options = null);

    /// <summary>Request payload for renaming a session.</summary>
    public sealed record SessionRenameRequest(string Title);

    /// <summary>Request payload for sending a prompt to an active session.</summary>
    public sealed record SessionPromptRequest(string Text);

    /// <summary>Request payload for submitting an answer to a pending agent question tab.</summary>
    public sealed record LocalQuestionAnswerRequest(string[]? SelectedOptionIds, bool OtherSelected, string? CustomText, string? SubmissionId = null);

    /// <summary>Request payload for approving or denying a pending permission request locally.</summary>
    public sealed record LocalPermissionDecisionRequest(string Decision, string? Scope = "once");

    /// <summary>Request payload for explicitly linking an external PC conversation to an approved workspace folder.</summary>
    public sealed record LinkBridgedSessionRequest(string ProjectId, string? Title = null);
}
