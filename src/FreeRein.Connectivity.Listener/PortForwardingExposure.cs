using System.Net;

namespace FreeRein.Connectivity.Listener;

/// <summary>
/// User-facing warning model shown before enabling router port forwarding to the PC Companion listener
/// (overview section 5, threat model section 7, roadmap 3B).
/// </summary>
public sealed record PortForwardingWarning(
    string Title,
    string Summary,
    string RecommendedAlternatives,
    IReadOnlyList<string> ActiveMitigations);

/// <summary>
/// Port-forwarding warning UX and hardened pre-authentication listener factory (roadmap 3B).
/// </summary>
public static class PortForwardingExposure
{
    /// <summary>Strict pre-auth frame cap (2 KiB) enforced before Noise handshake and authorization succeed.</summary>
    public const int StrictPreHandshakeMaxFrameBytes = 2048;

    /// <summary>Strict per-source-IP concurrent pre-handshake cap for port-forwarded listeners.</summary>
    public const int StrictMaxPreHandshakePerIp = 4;

    /// <summary>Strict global concurrent pre-handshake cap for port-forwarded listeners.</summary>
    public const int StrictMaxPreHandshakeTotal = 64;

    /// <summary>Strict per-source-IP arrival rate (0.5 connections/s) for port-forwarded listeners.</summary>
    public const double StrictRateLimitPerSecond = 0.5;

    /// <summary>Strict burst allowance (2 tokens) for port-forwarded listeners.</summary>
    public const double StrictRateBurst = 2.0;

    /// <summary>Returns the constant user-facing port-forwarding warning UX copy (never includes internal paths or secrets).</summary>
    public static PortForwardingWarning GetWarning() =>
        new(
            Title: "Port forwarding exposes your PC listener to the internet",
            Summary: "Forwarding a router port makes the FreeRein pre-authentication listener reachable from the public internet. Internet scanners will probe this port.",
            RecommendedAlternatives: "Prefer an existing private network (Mode B, such as WireGuard) or your self-hosted Relay (Mode C) when possible.",
            ActiveMitigations:
            [
                "Only Noise KK handshakes from already-paired, non-revoked devices are accepted.",
                "New pairing (XXpsk3) is rejected unless you explicitly open a short (<= 120 s) QR pairing window.",
                $"Pre-authentication frames are capped at {StrictPreHandshakeMaxFrameBytes} bytes and non-handshake traffic is dropped immediately.",
                $"Strict per-IP (/64 on IPv6) rate limits ({StrictRateLimitPerSecond:0.#}/s, burst {StrictRateBurst:0.#}), concurrency limits ({StrictMaxPreHandshakePerIp}/IP, {StrictMaxPreHandshakeTotal} total), and short handshake timeouts (3 s first message / 5 s total) are enforced.",
            ]);

    /// <summary>
    /// Creates a hardened <see cref="WebSocketListenerOptions"/> profile for a port-forwarded listener.
    /// Requires explicit <paramref name="userAcknowledgedExposureRisk"/>; never enables wildcard binding.
    /// </summary>
    public static WebSocketListenerOptions CreateHardenedOptions(
        IReadOnlyList<IPAddress> bindAddresses,
        int port,
        bool userAcknowledgedExposureRisk,
        TimeProvider? timeProvider = null)
    {
        if (!userAcknowledgedExposureRisk)
        {
            throw new InvalidOperationException(
                "Port-forwarded listener mode requires explicit user acknowledgment of the internet-exposure warning.");
        }

        return new WebSocketListenerOptions
        {
            BindAddresses = bindAddresses,
            Port = port,
            AllowWildcardBinding = false,
            PreHandshakeMaxFrameBytes = StrictPreHandshakeMaxFrameBytes,
            NoMessageTimeout = TimeSpan.FromSeconds(3),
            HandshakeTimeout = TimeSpan.FromSeconds(5),
            HttpRequestTimeout = TimeSpan.FromSeconds(5),
            MaxPreHandshakeConnectionsPerIp = StrictMaxPreHandshakePerIp,
            MaxPreHandshakeConnectionsTotal = StrictMaxPreHandshakeTotal,
            PreHandshakeRateLimitPerSecond = StrictRateLimitPerSecond,
            PreHandshakeRateBurst = StrictRateBurst,
            MaxConcurrentConnections = 128,
            TimeProvider = timeProvider ?? TimeProvider.System,
        };
    }
}

