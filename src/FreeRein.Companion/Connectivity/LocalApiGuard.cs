using System.Net;
using Microsoft.AspNetCore.Http;

namespace FreeRein.Companion.Connectivity;

/// <summary>Why <see cref="LocalApiGuard"/> refused a request to the Companion's local dashboard and API.</summary>
public enum LocalApiRefusal
{
    /// <summary>The request is allowed.</summary>
    None = 0,

    /// <summary>The TCP peer is not on this computer.</summary>
    RemotePeer,

    /// <summary>
    /// The Host header names something other than a loopback address. A browser sends the attacker's host name when a
    /// DNS-rebinding page points that name at 127.0.0.1, so this check is what keeps such pages out.
    /// </summary>
    ForeignHost,

    /// <summary>
    /// A state-changing request came from another web origin. Endpoints without a body (revoke, forget, cancel) could
    /// otherwise be triggered by a plain cross-site POST, which browsers send without asking the server first.
    /// </summary>
    ForeignOrigin,
}

/// <summary>
/// Request guard for the localhost-only dashboard and REST API (Phase 11C-0). It runs before every other piece of the
/// pipeline, static files included.
/// </summary>
public static class LocalApiGuard
{
    private static readonly string[] LoopbackHostNames = ["127.0.0.1", "localhost", "[::1]"];

    /// <summary>Decides whether a request may reach the dashboard and API.</summary>
    /// <param name="remoteAddress">The TCP peer, or <see langword="null"/> for in-process test hosts.</param>
    /// <param name="method">The HTTP method.</param>
    /// <param name="host">The Host header (name and optional port).</param>
    /// <param name="origin">The Origin header, if any.</param>
    public static LocalApiRefusal Evaluate(IPAddress? remoteAddress, string method, HostString host, string? origin)
    {
        if (remoteAddress is not null && !IPAddress.IsLoopback(remoteAddress))
        {
            return LocalApiRefusal.RemotePeer;
        }

        if (!host.HasValue || !IsLoopbackHostName(host.Host))
        {
            return LocalApiRefusal.ForeignHost;
        }

        if (IsStateChanging(method) && !string.IsNullOrEmpty(origin) && !IsSameOrigin(origin, host))
        {
            return LocalApiRefusal.ForeignOrigin;
        }

        return LocalApiRefusal.None;
    }

    /// <summary>Applies <see cref="Evaluate(IPAddress?, string, HostString, string?)"/> to an ASP.NET Core request.</summary>
    public static LocalApiRefusal Evaluate(HttpContext context)
    {
        ArgumentNullException.ThrowIfNull(context);
        HttpRequest request = context.Request;
        return Evaluate(
            context.Connection.RemoteIpAddress,
            request.Method,
            request.Host,
            request.Headers.Origin.Count > 0 ? request.Headers.Origin.ToString() : null);
    }

    private static bool IsLoopbackHostName(string hostName)
    {
        foreach (string allowed in LoopbackHostNames)
        {
            if (string.Equals(hostName, allowed, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        return false;
    }

    private static bool IsStateChanging(string method) =>
        !(HttpMethods.IsGet(method) || HttpMethods.IsHead(method) || HttpMethods.IsOptions(method));

    // The dashboard calls the API from its own page, so the Origin must be exactly http://<the validated Host>.
    // "null" (sandboxed frames, file:// pages) and every other origin are refused.
    private static bool IsSameOrigin(string origin, HostString host) =>
        string.Equals(origin, "http://" + host.Value, StringComparison.OrdinalIgnoreCase);
}
