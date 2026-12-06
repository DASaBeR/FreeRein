using System.Globalization;
using FreeRein.Relay.Storage;

namespace FreeRein.Relay.Cli;

/// <summary>
/// Admin CLI subcommands executed via <c>docker compose exec relay dotnet FreeRein.Relay.dll &lt;command&gt;</c>
/// (deployment doc section 7).
/// </summary>
public static class RelayAdminCli
{
    private static readonly HashSet<string> RootCommands = new(StringComparer.OrdinalIgnoreCase)
    {
        "tenant", "invite", "device", "grant", "healthcheck",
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

