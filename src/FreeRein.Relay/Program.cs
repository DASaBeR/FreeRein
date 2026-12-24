using System.Net;
using System.Net.WebSockets;
using System.Threading.RateLimiting;
using FreeRein.Relay;
using FreeRein.Relay.Cli;
using FreeRein.Relay.Metrics;
using FreeRein.Relay.Routing;
using FreeRein.Relay.Storage;
using FreeRein.Relay.Web;
using Microsoft.AspNetCore.HttpOverrides;

WebApplicationBuilder builder = WebApplication.CreateBuilder(args);

static RelayOptions LoadOptions(IConfiguration configuration)
{
    var opts = new RelayOptions();
    configuration.GetSection(RelayOptions.SectionName).Bind(opts);
    if (string.IsNullOrWhiteSpace(opts.DataDir))
    {
        opts.DataDir = Path.Combine(AppContext.BaseDirectory, "data");
    }

    return opts;
}

// Run admin CLI subcommands directly without starting Kestrel.
if (RelayAdminCli.IsAdminCommand(args))
{
    RelayOptions cliOptions = LoadOptions(builder.Configuration);
    var cliRegistry = new RelayRegistry(cliOptions.DatabasePath);
    int exitCode = await RelayAdminCli.ExecuteAsync(
        args,
        cliRegistry,
        Console.Out,
        Console.Error,
        cliOptions.Admin.Bind,
        defaultPublicUrl: cliOptions.PublicUrl).ConfigureAwait(false);
    Environment.ExitCode = exitCode;
    return;
}

bool isTestEnvironment = builder.Environment.IsEnvironment("Testing");

if (!isTestEnvironment)
{
    builder.WebHost.ConfigureKestrel((context, kestrel) =>
    {
        RelayOptions kestrelOptions = LoadOptions(context.Configuration);
        kestrel.AddServerHeader = false;
        kestrel.Limits.MaxConcurrentConnections = kestrelOptions.Limits.MaxTotalConnections;

        if (Uri.TryCreate(kestrelOptions.Listen, UriKind.Absolute, out Uri? listenUri))
        {
            IPAddress listenIp = listenUri.Host is "0.0.0.0" or "*" or "+"
                ? IPAddress.Any
                : IPAddress.TryParse(listenUri.Host.Trim('[', ']'), out IPAddress? parsed)
                    ? parsed
                    : IPAddress.Loopback;
            kestrel.Listen(listenIp, listenUri.Port);
        }

        if (TryParseHostPort(kestrelOptions.Admin.Bind, out IPAddress? adminIp, out int parsedAdminPort))
        {
            kestrel.Listen(adminIp!, parsedAdminPort);
        }
    });
}

builder.Services.AddSingleton(sp => LoadOptions(sp.GetRequiredService<IConfiguration>()));
builder.Services.AddSingleton<RelayMetrics>();
builder.Services.AddSingleton(sp => new RelayRegistry(sp.GetRequiredService<RelayOptions>().DatabasePath));
builder.Services.AddSingleton<IRelayConnectionRouter, AuthenticatedRelayRouter>();

builder.Services.AddOptions<ForwardedHeadersOptions>().Configure<IConfiguration>((fwd, cfg) =>
{
    RelayOptions opts = LoadOptions(cfg);
    fwd.ForwardedHeaders = ForwardedHeaders.XForwardedFor | ForwardedHeaders.XForwardedProto;
    if (!string.IsNullOrWhiteSpace(opts.ForwardedHeaders.KnownProxies))
    {
        foreach (string raw in opts.ForwardedHeaders.KnownProxies.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
        {
            if (IPAddress.TryParse(raw, out IPAddress? proxyIp))
            {
                fwd.KnownProxies.Add(proxyIp);
            }
        }
    }
});

builder.Services.AddRateLimiter(limiter =>
{
    limiter.RejectionStatusCode = StatusCodes.Status429TooManyRequests;
    limiter.OnRejected = (context, _) =>
    {
        context.HttpContext.RequestServices.GetRequiredService<RelayMetrics>().RecordRateLimitHit();
        return ValueTask.CompletedTask;
    };

    limiter.AddPolicy("relay-ws", httpContext =>
    {
        RelayOptions opts = httpContext.RequestServices.GetRequiredService<RelayOptions>();
        string key = httpContext.Connection.RemoteIpAddress?.ToString() ?? "unknown";
        int permitLimit = Math.Max(1, opts.Limits.HandshakesPerIpPerMinute);
        return RateLimitPartition.GetFixedWindowLimiter(
            key,
            _ => new FixedWindowRateLimiterOptions
            {
                PermitLimit = permitLimit,
                Window = TimeSpan.FromMinutes(1),
                QueueLimit = 0,
                AutoReplenishment = true,
            });
    });
});

WebApplication app = builder.Build();
RelayOptions runtimeOptions = app.Services.GetRequiredService<RelayOptions>();
int? adminPort = TryParseBindPort(runtimeOptions.Admin.Bind);
bool runtimeIsTest = app.Environment.IsEnvironment("Testing");

// Ensure SQLite schema exists before accepting traffic.
await app.Services.GetRequiredService<RelayRegistry>().EnsureSchemaAsync().ConfigureAwait(false);

// Graceful shutdown: send WebSocket close 1001 Going Away to all connected peers (spike finding).
app.Lifetime.ApplicationStopping.Register(() =>
{
    IRelayConnectionRouter router = app.Services.GetRequiredService<IRelayConnectionRouter>();
    router.ShutdownGoingAwayAsync(CancellationToken.None).GetAwaiter().GetResult();
});

app.UseForwardedHeaders();
app.UseRateLimiter();
app.UseWebSockets(new WebSocketOptions { KeepAliveInterval = TimeSpan.FromSeconds(20) });

// Browser app (remote access plan 11): served from the same origin as /ws so its CSP can allow only this Relay.
app.MapRelayWebApp(RelayWebApp.ResolveWebRoot(runtimeOptions));

app.Map("/ws", async (HttpContext ctx, IRelayConnectionRouter router) =>
{
    if (!ctx.WebSockets.IsWebSocketRequest)
    {
        ctx.Response.StatusCode = StatusCodes.Status400BadRequest;
        return;
    }

    using WebSocket socket = await ctx.WebSockets.AcceptWebSocketAsync().ConfigureAwait(false);
    await router.HandleWebSocketAsync(ctx, socket, ctx.RequestAborted).ConfigureAwait(false);
}).RequireRateLimiting("relay-ws");

app.MapGet("/healthz", async (HttpContext ctx, RelayRegistry registry) =>
{
    if (!IsAdminRequest(ctx, adminPort, runtimeIsTest))
    {
        return Results.NotFound();
    }

    bool dbWritable = await registry.CheckWritableAsync(ctx.RequestAborted).ConfigureAwait(false);
    return dbWritable
        ? Results.Ok(new { status = "ok", dbWritable = true })
        : Results.StatusCode(StatusCodes.Status503ServiceUnavailable);
});

app.MapGet("/metrics", (HttpContext ctx, RelayMetrics metrics) =>
{
    if (!IsAdminRequest(ctx, adminPort, runtimeIsTest))
    {
        return Results.NotFound();
    }

    return Results.Text(metrics.RenderPrometheus(), "text/plain; version=0.0.4; charset=utf-8");
});

await app.RunAsync().ConfigureAwait(false);

static bool IsAdminRequest(HttpContext ctx, int? configuredAdminPort, bool testing)
{
    if (testing)
    {
        return true;
    }

    if (configuredAdminPort.HasValue && ctx.Connection.LocalPort == configuredAdminPort.Value)
    {
        return true;
    }

    return false;
}

static int? TryParseBindPort(string bind) =>
    TryParseHostPort(bind, out _, out int port) ? port : null;

static bool TryParseHostPort(string bind, out IPAddress? ip, out int port)
{
    ip = null;
    port = 0;
    if (string.IsNullOrWhiteSpace(bind))
    {
        return false;
    }

    int colon = bind.LastIndexOf(':');
    if (colon <= 0 || colon == bind.Length - 1)
    {
        return false;
    }

    string host = bind[..colon].Trim('[', ']');
    return IPAddress.TryParse(host, out ip) &&
           int.TryParse(bind[(colon + 1)..], out port) &&
           port is >= 1 and <= 65535;
}

/// <summary>Entry point marker for <c>WebApplicationFactory&lt;Program&gt;</c>.</summary>
public partial class Program;

