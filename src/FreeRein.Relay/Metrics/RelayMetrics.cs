using System.Globalization;
using System.Text;

namespace FreeRein.Relay.Metrics;

/// <summary>
/// Relay operational metrics rendered in Prometheus text format (deployment doc section 8).
/// Never records device IDs, tenant names, or application content.
/// </summary>
public sealed class RelayMetrics
{
    private long activeConnections;
    private long framesRouted;
    private long bytesRouted;
    private long authFailures;
    private long rateLimitHits;
    private long routingDenials;
    private long queueDrops;

    /// <summary>Current active WebSocket connections.</summary>
    public long ActiveConnections => Volatile.Read(ref activeConnections);

    /// <summary>Total frames forwarded.</summary>
    public long FramesRouted => Volatile.Read(ref framesRouted);

    /// <summary>Total frame bytes forwarded.</summary>
    public long BytesRouted => Volatile.Read(ref bytesRouted);

    /// <summary>Total authentication failures.</summary>
    public long AuthFailures => Volatile.Read(ref authFailures);

    /// <summary>Total rate-limit rejections.</summary>
    public long RateLimitHits => Volatile.Read(ref rateLimitHits);

    /// <summary>Total routing denials.</summary>
    public long RoutingDenials => Volatile.Read(ref routingDenials);

    /// <summary>Total bounded-queue drops.</summary>
    public long QueueDrops => Volatile.Read(ref queueDrops);

    /// <summary>Increments active connections.</summary>
    public void ConnectionOpened() => Interlocked.Increment(ref activeConnections);

    /// <summary>Decrements active connections.</summary>
    public void ConnectionClosed() => Interlocked.Decrement(ref activeConnections);

    /// <summary>Records a forwarded frame.</summary>
    public void RecordFrameRouted(int bytes)
    {
        Interlocked.Increment(ref framesRouted);
        Interlocked.Add(ref bytesRouted, bytes);
    }

    /// <summary>Records an authentication failure.</summary>
    public void RecordAuthFailure() => Interlocked.Increment(ref authFailures);

    /// <summary>Records a rate-limit rejection.</summary>
    public void RecordRateLimitHit() => Interlocked.Increment(ref rateLimitHits);

    /// <summary>Records a routing denial.</summary>
    public void RecordRoutingDenial() => Interlocked.Increment(ref routingDenials);

    /// <summary>Records a queue drop.</summary>
    public void RecordQueueDrop() => Interlocked.Increment(ref queueDrops);

    /// <summary>Renders all counters in Prometheus text exposition format (0.0.4).</summary>
    public string RenderPrometheus()
    {
        var sb = new StringBuilder(512);
        sb.AppendLine("# HELP freerein_relay_active_connections Current active WebSocket connections.");
        sb.AppendLine("# TYPE freerein_relay_active_connections gauge");
        sb.Append("freerein_relay_active_connections ").AppendLine(ActiveConnections.ToString(CultureInfo.InvariantCulture));

        sb.AppendLine("# HELP freerein_relay_frames_routed_total Total encrypted frames forwarded.");
        sb.AppendLine("# TYPE freerein_relay_frames_routed_total counter");
        sb.Append("freerein_relay_frames_routed_total ").AppendLine(FramesRouted.ToString(CultureInfo.InvariantCulture));

        sb.AppendLine("# HELP freerein_relay_bytes_routed_total Total encrypted frame bytes forwarded.");
        sb.AppendLine("# TYPE freerein_relay_bytes_routed_total counter");
        sb.Append("freerein_relay_bytes_routed_total ").AppendLine(BytesRouted.ToString(CultureInfo.InvariantCulture));

        sb.AppendLine("# HELP freerein_relay_auth_failures_total Total authentication failures.");
        sb.AppendLine("# TYPE freerein_relay_auth_failures_total counter");
        sb.Append("freerein_relay_auth_failures_total ").AppendLine(AuthFailures.ToString(CultureInfo.InvariantCulture));

        sb.AppendLine("# HELP freerein_relay_rate_limit_hits_total Total rate-limit rejections.");
        sb.AppendLine("# TYPE freerein_relay_rate_limit_hits_total counter");
        sb.Append("freerein_relay_rate_limit_hits_total ").AppendLine(RateLimitHits.ToString(CultureInfo.InvariantCulture));

        sb.AppendLine("# HELP freerein_relay_routing_denials_total Total routing denials.");
        sb.AppendLine("# TYPE freerein_relay_routing_denials_total counter");
        sb.Append("freerein_relay_routing_denials_total ").AppendLine(RoutingDenials.ToString(CultureInfo.InvariantCulture));

        sb.AppendLine("# HELP freerein_relay_queue_drops_total Total frames dropped due to full queues.");
        sb.AppendLine("# TYPE freerein_relay_queue_drops_total counter");
        sb.Append("freerein_relay_queue_drops_total ").AppendLine(QueueDrops.ToString(CultureInfo.InvariantCulture));
        return sb.ToString();
    }
}

