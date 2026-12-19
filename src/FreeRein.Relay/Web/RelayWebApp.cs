using Microsoft.AspNetCore.StaticFiles;
using Microsoft.Extensions.FileProviders;
using Microsoft.Net.Http.Headers;

namespace FreeRein.Relay.Web;

/// <summary>
/// Serves the FreeRein browser app from the Relay (remote access plan 11, decision D10-2): <c>/</c> and <c>/pair</c>
/// return <c>index.html</c>, other existing files are served as is, everything else stays 404. Every response carries a
/// strict Content-Security-Policy: only this origin's scripts, and WebSocket connections only to this Relay, so the
/// page cannot load third-party code or leak the session elsewhere. The pairing secret travels in the URL fragment of
/// <c>/pair#…</c>, which browsers never send to the server.
/// </summary>
public static class RelayWebApp
{
    /// <summary>Cache lifetime for content-hashed build output (<c>/assets/*</c>).</summary>
    public const string ImmutableCacheControl = "public, max-age=31536000, immutable";

    /// <summary>Resolves the browser app folder, or <see langword="null"/> when the browser app is not installed.</summary>
    public static string? ResolveWebRoot(RelayOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);
        string root = string.IsNullOrWhiteSpace(options.WebRoot)
            ? Path.Combine(AppContext.BaseDirectory, "web")
            : Path.GetFullPath(options.WebRoot);
        return File.Exists(Path.Combine(root, "index.html")) ? root : null;
    }

    /// <summary>The CSP for the browser app. <paramref name="host"/> is the request host (with port), used for <c>wss://</c>.</summary>
    public static string BuildContentSecurityPolicy(string host) =>
        "default-src 'none'; " +
        "script-src 'self'; " +
        // react-native-web writes its generated class rules through the CSSOM and sets element styles; no stylesheet
        // text from outside the build is ever loaded. Inline styles cannot run code.
        "style-src 'self' 'unsafe-inline'; " +
        "img-src 'self' blob:; " +
        "media-src 'self' blob:; " +
        "font-src 'self'; " +
        $"connect-src 'self' wss://{host}; " +
        "manifest-src 'self'; " +
        "worker-src 'none'; " +
        "frame-src 'none'; " +
        "frame-ancestors 'none'; " +
        "base-uri 'none'; " +
        "form-action 'none'; " +
        "object-src 'none'";

    /// <summary>Adds the browser app endpoints when <paramref name="webRoot"/> is set.</summary>
    public static void MapRelayWebApp(this WebApplication app, string? webRoot)
    {
        ArgumentNullException.ThrowIfNull(app);
        if (webRoot is null)
        {
            return;
        }

        var files = new PhysicalFileProvider(webRoot);
        var contentTypes = new FileExtensionContentTypeProvider();
        contentTypes.Mappings[".webmanifest"] = "application/manifest+json";

        app.UseStaticFiles(new StaticFileOptions
        {
            FileProvider = files,
            ContentTypeProvider = contentTypes,
            ServeUnknownFileTypes = false,
            OnPrepareResponse = ctx =>
            {
                bool hashed = ctx.Context.Request.Path.StartsWithSegments("/assets", StringComparison.Ordinal);
                ApplySecurityHeaders(ctx.Context, hashed ? ImmutableCacheControl : "no-cache");
            },
        });

        string indexPath = Path.Combine(webRoot, "index.html");
        IResult Index(HttpContext ctx)
        {
            ApplySecurityHeaders(ctx, "no-cache");
            return Results.File(indexPath, "text/html; charset=utf-8");
        }

        app.MapGet("/", Index);
        app.MapGet("/pair", Index);
    }

    // Kestrel already rejects malformed Host headers; this keeps anything unexpected out of the policy text anyway.
    private static string SafeHost(string? host) =>
        !string.IsNullOrEmpty(host) && host.Length <= 255 && host.All(c => char.IsAsciiLetterOrDigit(c) || c is '.' or '-' or ':' or '[' or ']')
            ? host
            : "localhost";

    private static void ApplySecurityHeaders(HttpContext ctx, string cacheControl)
    {
        IHeaderDictionary h = ctx.Response.Headers;
        h[HeaderNames.ContentSecurityPolicy] = BuildContentSecurityPolicy(SafeHost(ctx.Request.Host.Value));
        h[HeaderNames.XContentTypeOptions] = "nosniff";
        h[HeaderNames.XFrameOptions] = "DENY";
        h["Referrer-Policy"] = "no-referrer";
        h["Cross-Origin-Opener-Policy"] = "same-origin";
        h["Cross-Origin-Resource-Policy"] = "same-origin";
        h["Permissions-Policy"] =
            "camera=(self), microphone=(), geolocation=(), payment=(), usb=(), " +
            "publickey-credentials-get=(self), publickey-credentials-create=(self)";
        h[HeaderNames.CacheControl] = cacheControl;
    }
}
