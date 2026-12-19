using FreeRein.Connectivity.Protocol;

namespace FreeRein.Relay;

/// <summary>Configuration bound from <c>FREEREIN_RELAY__*</c> environment variables (deployment doc section 6).</summary>
public sealed class RelayOptions
{
    /// <summary>Configuration section name.</summary>
    public const string SectionName = "FREEREIN_RELAY";

    /// <summary>Public <c>wss://</c> URL bound into device auth signatures in Phase 4B.</summary>
    public string PublicUrl { get; set; } = string.Empty;

    /// <summary>Internal HTTP listener URL (behind reverse proxy). Default <c>http://0.0.0.0:8080</c>.</summary>
    public string Listen { get; set; } = "http://0.0.0.0:8080";

    /// <summary>Directory for the SQLite registry (<c>relay.db</c>). Default <c>/data</c>.</summary>
    public string DataDir { get; set; } = "/data";

    /// <summary>Admin bind (<c>/healthz</c> and <c>/metrics</c>). Never public by default.</summary>
    public RelayAdminOptions Admin { get; set; } = new();

    /// <summary>Frame, connection, and rate limits.</summary>
    public RelayLimitsOptions Limits { get; set; } = new();

    /// <summary>Multi-tenancy settings.</summary>
    public RelayTenancyOptions Tenancy { get; set; } = new();

    /// <summary>Reverse-proxy forwarded-header settings.</summary>
    public RelayForwardedHeadersOptions ForwardedHeaders { get; set; } = new();

    /// <summary>
    /// Folder with the browser app (remote access plan 11). Empty: <c>web</c> next to the Relay binary (the image ships
    /// it there). When the folder has no <c>index.html</c>, the browser app is off and only <c>/ws</c> is served.
    /// </summary>
    public string WebRoot { get; set; } = string.Empty;

    /// <summary>Full path to the SQLite database file.</summary>
    public string DatabasePath => Path.Combine(DataDir, "relay.db");
}

/// <summary>Admin endpoint bind settings.</summary>
public sealed class RelayAdminOptions
{
    /// <summary>Loopback-only host:port for <c>/healthz</c> and <c>/metrics</c>. Default <c>127.0.0.1:9090</c>.</summary>
    public string Bind { get; set; } = "127.0.0.1:9090";
}

/// <summary>Relay connection, frame, and rate limits (protocol doc section 10, deployment doc section 6).</summary>
public sealed class RelayLimitsOptions
{
    /// <summary>Maximum frame size in bytes (hard ceiling 256 KiB).</summary>
    public int MaxFrameBytes { get; set; } = ProtocolConstants.DefaultMaxFrameBytes;

    /// <summary>Maximum concurrent connections per device.</summary>
    public int MaxConnectionsPerDevice { get; set; } = 2;

    /// <summary>Maximum total concurrent connections on this Relay instance.</summary>
    public int MaxTotalConnections { get; set; } = 2000;

    /// <summary>Maximum frames per second per device.</summary>
    public int FramesPerSecond { get; set; } = 200;

    /// <summary>Maximum bytes per second per device.</summary>
    public int BytesPerSecond { get; set; } = 4 * 1024 * 1024;

    /// <summary>Time allowed to complete Relay authentication, in seconds.</summary>
    public int AuthTimeoutSeconds { get; set; } = 10;

    /// <summary>Pre-auth connection attempts per source IP per minute.</summary>
    public int HandshakesPerIpPerMinute { get; set; } = 30;
}

/// <summary>Multi-tenancy isolation settings.</summary>
public sealed class RelayTenancyOptions
{
    /// <summary>Whether pair grants may span two different tenants. Default <see langword="false"/>.</summary>
    public bool AllowCrossTenantPairs { get; set; }
}

/// <summary>Trusted reverse-proxy configuration.</summary>
public sealed class RelayForwardedHeadersOptions
{
    /// <summary>Comma-separated proxy IP addresses trusted for <c>X-Forwarded-For</c>.</summary>
    public string KnownProxies { get; set; } = string.Empty;
}

