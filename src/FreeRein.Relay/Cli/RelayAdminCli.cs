using System.Globalization;
using FreeRein.Connectivity.Security;
using FreeRein.Relay.Storage;
using QRCoder;

namespace FreeRein.Relay.Cli;

/// <summary>
/// Admin CLI subcommands executed via <c>docker compose exec relay dotnet FreeRein.Relay.dll &lt;command&gt;</c>
/// (deployment doc section 7).
/// </summary>
public static class RelayAdminCli
{
    private static readonly HashSet<string> RootCommands = new(StringComparer.OrdinalIgnoreCase)
    {
        "tenant", "invite", "device", "grant", "healthcheck", "setup",
    };

    /// <summary>Returns <see langword="true"/> when <paramref name="args"/> invokes an admin subcommand.</summary>
    public static bool IsAdminCommand(string[] args) =>
        args.Length > 0 && RootCommands.Contains(args[0]);

    /// <summary>Executes an admin CLI command and returns a process exit code (0 = success).</summary>
    public static async Task<int> ExecuteAsync(
        string[] args,
        RelayRegistry registry,
        TextWriter output,
        TextWriter error,
        string defaultAdminBind = "127.0.0.1:9090",
        HttpMessageHandler? healthHttpHandler = null,
        string? defaultPublicUrl = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(args);
        ArgumentNullException.ThrowIfNull(registry);
        ArgumentNullException.ThrowIfNull(output);
        ArgumentNullException.ThrowIfNull(error);

        if (args.Length == 0)
        {
            await error.WriteLineAsync("Missing command.").ConfigureAwait(false);
            return 1;
        }

        string cmd = args[0].ToLowerInvariant();
        if (cmd == "healthcheck")
        {
            string url = GetOption(args, "--url") ?? $"http://{defaultAdminBind}/healthz";
            bool printBody = args.Any(a => string.Equals(a, "--print-body", StringComparison.OrdinalIgnoreCase));
            return await RunHealthcheckAsync(url, printBody, output, error, healthHttpHandler, cancellationToken).ConfigureAwait(false);
        }

        await registry.EnsureSchemaAsync(cancellationToken).ConfigureAwait(false);

        if (cmd == "setup")
        {
            try
            {
                return await RunSetupAsync(args, registry, output, error, defaultPublicUrl, cancellationToken).ConfigureAwait(false);
            }
            catch (Exception ex) when (ex is InvalidOperationException or ArgumentException or Microsoft.Data.Sqlite.SqliteException)
            {
                await error.WriteLineAsync(ex.Message).ConfigureAwait(false);
                return 1;
            }
        }

        if (args.Length < 2)
        {
            await error.WriteLineAsync($"Missing subcommand for '{cmd}'.").ConfigureAwait(false);
            return 1;
        }

        string sub = args[1].ToLowerInvariant();

        try
        {
            switch ((cmd, sub))
            {
                case ("tenant", "create"):
                {
                    string? name = GetOption(args, "--name");
                    if (string.IsNullOrWhiteSpace(name))
                    {
                        await error.WriteLineAsync("Usage: tenant create --name <name>").ConfigureAwait(false);
                        return 1;
                    }

                    RelayTenant tenant = await registry.CreateTenantAsync(name, cancellationToken).ConfigureAwait(false);
                    await output.WriteLineAsync($"Created tenant '{tenant.Name}' (id={tenant.Id}).").ConfigureAwait(false);
                    return 0;
                }

                case ("tenant", "list"):
                {
                    IReadOnlyList<RelayTenant> tenants = await registry.ListTenantsAsync(cancellationToken).ConfigureAwait(false);
                    foreach (RelayTenant t in tenants)
                    {
                        await output.WriteLineAsync($"{t.Id}\t{t.Name}\t{t.CreatedAt:O}").ConfigureAwait(false);
                    }

                    return 0;
                }

                case ("invite", "create"):
                {
                    string? tenantName = GetOption(args, "--tenant");
                    if (string.IsNullOrWhiteSpace(tenantName))
                    {
                        await error.WriteLineAsync("Usage: invite create --tenant <name> [--ttl 24h] [--uses 1]").ConfigureAwait(false);
                        return 1;
                    }

                    string ttlRaw = GetOption(args, "--ttl") ?? "24h";
                    if (!TryParseDuration(ttlRaw, out TimeSpan ttl))
                    {
                        await error.WriteLineAsync("Invalid --ttl duration (examples: 30m, 24h, 7d).").ConfigureAwait(false);
                        return 1;
                    }

                    int uses = 1;
                    if (GetOption(args, "--uses") is { } usesRaw &&
                        (!int.TryParse(usesRaw, NumberStyles.Integer, CultureInfo.InvariantCulture, out uses) || uses <= 0))
                    {
                        await error.WriteLineAsync("Invalid --uses value.").ConfigureAwait(false);
                        return 1;
                    }

                    CreatedRelayInvite invite = await registry.CreateInviteAsync(tenantName, ttl, uses, cancellationToken).ConfigureAwait(false);
                    await output.WriteLineAsync($"Invite created (id={invite.InviteId}, tenant={invite.TenantName}, uses={invite.MaxUses}, expires={invite.ExpiresAt:O}):").ConfigureAwait(false);
                    await output.WriteLineAsync(invite.Token).ConfigureAwait(false);
                    return 0;
                }

                case ("device", "list"):
                {
                    string? tenantName = GetOption(args, "--tenant");
                    IReadOnlyList<RelayDevice> devices = await registry.ListDevicesAsync(tenantName, cancellationToken).ConfigureAwait(false);
                    foreach (RelayDevice d in devices)
                    {
                        string status = d.RevokedAt.HasValue ? $"revoked:{d.RevokedAt:O}" : "active";
                        await output.WriteLineAsync($"{d.DeviceId}\t{d.TenantName}\t{status}").ConfigureAwait(false);
                    }

                    return 0;
                }

                case ("device", "revoke"):
                {
                    if (args.Length < 3 || string.IsNullOrWhiteSpace(args[2]))
                    {
                        await error.WriteLineAsync("Usage: device revoke <deviceId>").ConfigureAwait(false);
                        return 1;
                    }

                    bool ok = await registry.RevokeDeviceAsync(args[2], "admin-cli", cancellationToken).ConfigureAwait(false);
                    if (!ok)
                    {
                        await error.WriteLineAsync($"Device '{args[2]}' not found.").ConfigureAwait(false);
                        return 1;
                    }

                    await output.WriteLineAsync($"Revoked device '{args[2]}' and its pair grants.").ConfigureAwait(false);
                    return 0;
                }

                case ("grant", "list"):
                {
                    IReadOnlyList<RelayPairGrant> grants = await registry.ListGrantsAsync(cancellationToken).ConfigureAwait(false);
                    foreach (RelayPairGrant g in grants)
                    {
                        string status = g.RevokedAt.HasValue ? $"revoked:{g.RevokedAt:O}" : "active";
                        await output.WriteLineAsync($"{g.DeviceA}\t{g.DeviceB}\ttenant={g.TenantId}\t{status}").ConfigureAwait(false);
                    }

                    return 0;
                }

                case ("grant", "revoke"):
                {
                    if (args.Length < 4 || string.IsNullOrWhiteSpace(args[2]) || string.IsNullOrWhiteSpace(args[3]))
                    {
                        await error.WriteLineAsync("Usage: grant revoke <deviceA> <deviceB>").ConfigureAwait(false);
                        return 1;
                    }

                    bool ok = await registry.RevokeGrantAsync(args[2], args[3], cancellationToken).ConfigureAwait(false);
                    if (!ok)
                    {
                        await error.WriteLineAsync("Grant not found.").ConfigureAwait(false);
                        return 1;
                    }

                    await output.WriteLineAsync($"Revoked grant ({args[2]}, {args[3]}).").ConfigureAwait(false);
                    return 0;
                }

                default:
                    await error.WriteLineAsync($"Unknown command: {string.Join(' ', args)}").ConfigureAwait(false);
                    return 1;
            }
        }
        catch (Exception ex)
        {
            await error.WriteLineAsync(ex.Message).ConfigureAwait(false);
            return 1;
        }
    }

    /// <summary>Default lifetime of the PC enrollment invite created by <c>setup</c>.</summary>
    internal static readonly TimeSpan DefaultSetupTtl = TimeSpan.FromMinutes(30);

    /// <summary>Longest lifetime <c>setup</c> accepts for an enrollment invite.</summary>
    internal static readonly TimeSpan MaxSetupTtl = TimeSpan.FromHours(24);

    internal const string DefaultSetupTenant = "default";

    private const string SetupUsage =
        "Usage: setup [--tenant default] [--ttl 30m] [--public-url wss://host/ws] [--pin sha256/<base64>] [--no-qr] [--light-terminal]";

    /// <summary>
    /// Bootstrap for the one-command install (remote access plan 10A): ensures the tenant exists, creates one
    /// single-use PC enrollment invite and prints it as a <c>freerein+server://</c> link and a terminal QR.
    /// The token is written to <paramref name="output"/> only; nothing here uses a logger.
    /// </summary>
    private static async Task<int> RunSetupAsync(
        string[] args,
        RelayRegistry registry,
        TextWriter output,
        TextWriter error,
        string? defaultPublicUrl,
        CancellationToken cancellationToken)
    {
        string tenantName = (GetOption(args, "--tenant") ?? DefaultSetupTenant).Trim();
        if (tenantName.Length == 0)
        {
            await error.WriteLineAsync(SetupUsage).ConfigureAwait(false);
            return 1;
        }

        TimeSpan ttl = DefaultSetupTtl;
        if (GetOption(args, "--ttl") is { } ttlRaw && !TryParseDuration(ttlRaw, out ttl))
        {
            await error.WriteLineAsync("Invalid --ttl duration (examples: 30m, 2h).").ConfigureAwait(false);
            return 1;
        }

        if (ttl > MaxSetupTtl)
        {
            await error.WriteLineAsync("--ttl may be at most 24h: an enrollment code should not live longer than a day.").ConfigureAwait(false);
            return 1;
        }

        string? publicUrl = GetOption(args, "--public-url") ?? defaultPublicUrl;
        if (string.IsNullOrWhiteSpace(publicUrl))
        {
            await error.WriteLineAsync("No public URL: set FREEREIN_RELAY__PUBLICURL (for example wss://relay.example.com/ws) or pass --public-url.").ConfigureAwait(false);
            return 1;
        }

        publicUrl = publicUrl.Trim();
        if (!Uri.TryCreate(publicUrl, UriKind.Absolute, out Uri? publicUri) || !string.Equals(publicUri.Scheme, "wss", StringComparison.Ordinal))
        {
            await error.WriteLineAsync($"The public URL must start with wss:// (got '{publicUrl}').").ConfigureAwait(false);
            return 1;
        }

        string? pin = GetOption(args, "--pin");
        if (pin is not null && !EnrollmentLink.IsValidSpkiPin(pin))
        {
            await error.WriteLineAsync("Invalid --pin: expected sha256/ followed by 44 base64 characters.").ConfigureAwait(false);
            return 1;
        }

        IReadOnlyList<RelayTenant> tenants = await registry.ListTenantsAsync(cancellationToken).ConfigureAwait(false);
        bool tenantExists = tenants.Any(t => string.Equals(t.Name, tenantName, StringComparison.Ordinal));
        if (!tenantExists)
        {
            await registry.CreateTenantAsync(tenantName, cancellationToken).ConfigureAwait(false);
        }

        CreatedRelayInvite invite = await registry.CreateInviteAsync(tenantName, ttl, maxUses: 1, cancellationToken).ConfigureAwait(false);
        string link = EnrollmentLink.Build(publicUrl, invite.Token, pin);

        await output.WriteLineAsync(tenantExists
            ? $"Tenant '{tenantName}' already exists; issued a new enrollment code."
            : $"Created tenant '{tenantName}'.").ConfigureAwait(false);
        await output.WriteLineAsync().ConfigureAwait(false);
        await output.WriteLineAsync(string.Create(
            CultureInfo.InvariantCulture,
            $"Enrollment link for your PC (works once, expires {invite.ExpiresAt:yyyy-MM-dd HH:mm} UTC):")).ConfigureAwait(false);
        await output.WriteLineAsync().ConfigureAwait(false);
        await output.WriteLineAsync(link).ConfigureAwait(false);
        await output.WriteLineAsync().ConfigureAwait(false);

        if (!HasFlag(args, "--no-qr"))
        {
            using var generator = new QRCodeGenerator();
            using QRCodeData data = generator.CreateQrCode(link, QRCodeGenerator.ECCLevel.L);
            bool lightTerminal = HasFlag(args, "--light-terminal");
            string qr = new AsciiQRCode(data).GetGraphicSmall(drawQuietZones: true, invert: lightTerminal, endOfLine: "\n");
            await output.WriteLineAsync(qr).ConfigureAwait(false);
            await output.WriteLineAsync().ConfigureAwait(false);
        }

        await output.WriteLineAsync("Next: in the FreeRein Companion on your PC, open 'Connect to server' and paste the link.").ConfigureAwait(false);
        if (pin is not null)
        {
            await output.WriteLineAsync($"This server uses a self-signed certificate. Its pin ({pin}) is inside the link.").ConfigureAwait(false);
        }

        return 0;
    }

    private static bool HasFlag(string[] args, string flag) =>
        args.Any(a => string.Equals(a, flag, StringComparison.OrdinalIgnoreCase));

    internal static bool TryParseDuration(string raw, out TimeSpan duration)
    {
        duration = default;
        if (string.IsNullOrWhiteSpace(raw) || raw.Length < 2)
        {
            return false;
        }

        char unit = char.ToLowerInvariant(raw[^1]);
        if (!double.TryParse(raw[..^1], NumberStyles.None, CultureInfo.InvariantCulture, out double value) || value <= 0)
        {
            return false;
        }

        duration = unit switch
        {
            's' => TimeSpan.FromSeconds(value),
            'm' => TimeSpan.FromMinutes(value),
            'h' => TimeSpan.FromHours(value),
            'd' => TimeSpan.FromDays(value),
            _ => default,
        };
        return duration > TimeSpan.Zero;
    }

    private static string? GetOption(string[] args, string flag)
    {
        for (int i = 0; i < args.Length - 1; i++)
        {
            if (string.Equals(args[i], flag, StringComparison.OrdinalIgnoreCase))
            {
                return args[i + 1];
            }
        }

        return null;
    }

    private static async Task<int> RunHealthcheckAsync(
        string url,
        bool printBody,
        TextWriter output,
        TextWriter error,
        HttpMessageHandler? handler,
        CancellationToken cancellationToken)
    {
        using var http = handler is null ? new HttpClient() : new HttpClient(handler, disposeHandler: false);
        http.Timeout = TimeSpan.FromSeconds(4);
        try
        {
            using HttpResponseMessage resp = await http.GetAsync(new Uri(url), cancellationToken).ConfigureAwait(false);
            if (resp.IsSuccessStatusCode)
            {
                if (printBody)
                {
                    string body = await resp.Content.ReadAsStringAsync(cancellationToken).ConfigureAwait(false);
                    await output.WriteAsync(body).ConfigureAwait(false);
                    return 0;
                }

                await output.WriteLineAsync("ok").ConfigureAwait(false);
                return 0;
            }

            await error.WriteLineAsync($"unhealthy: HTTP {(int)resp.StatusCode}").ConfigureAwait(false);
            return 1;
        }
        catch (Exception ex)
        {
            await error.WriteLineAsync($"unhealthy: {ex.Message}").ConfigureAwait(false);
            return 1;
        }
    }
}

