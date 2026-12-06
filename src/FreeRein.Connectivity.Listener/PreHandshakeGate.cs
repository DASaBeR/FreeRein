using System.Net;

namespace FreeRein.Connectivity.Listener;

/// <summary>Why a pre-handshake connection attempt was rejected.</summary>
public enum PreHandshakeRejection
{
    /// <summary>Accepted.</summary>
    None = 0,

    /// <summary>Per-source-IP connection rate exceeded.</summary>
    RateLimited,

    /// <summary>Per-source-IP concurrent pre-handshake connection limit exceeded.</summary>
    ConcurrencyLimitExceeded,

    /// <summary>Total concurrent pre-handshake connections (all sources together) exceeded.</summary>
    GlobalLimitExceeded,
}

/// <summary>
/// Tracks per-source-IP pre-handshake concurrency and arrival rate (protocol doc section 3: default limit 10, rate 1/s).
/// Bounded table size prevents memory exhaustion from IP-spoofing floods.
/// </summary>
public sealed class PreHandshakeGate
{
    private const int MaxTrackedIps = 4096;

    private readonly int maxConcurrentPerIp;
    private readonly int maxConcurrentTotal;
    private readonly double ratePerSecond;
    private readonly double burstCapacity;
    private readonly TimeProvider timeProvider;
    private readonly object gate = new();
    private readonly Dictionary<IPAddress, IpBucket> buckets = new();
    private int totalActive;

    /// <summary>Creates a pre-handshake gate.</summary>
    public PreHandshakeGate(
        int maxConcurrentPerIp = 10,
        double ratePerSecond = 1.0,
        double burstCapacity = 1.0,
        TimeProvider? timeProvider = null,
        int maxConcurrentTotal = 256)
    {
        if (maxConcurrentTotal < maxConcurrentPerIp)
        {
            throw new ArgumentOutOfRangeException(nameof(maxConcurrentTotal), "maxConcurrentTotal must be at least maxConcurrentPerIp");
        }

        if (maxConcurrentPerIp <= 0)
        {
            throw new ArgumentOutOfRangeException(nameof(maxConcurrentPerIp), "maxConcurrentPerIp must be positive");
        }

        if (ratePerSecond <= 0)
        {
            throw new ArgumentOutOfRangeException(nameof(ratePerSecond), "ratePerSecond must be positive");
        }

        if (burstCapacity < 1.0)
        {
            throw new ArgumentOutOfRangeException(nameof(burstCapacity), "burstCapacity must be at least 1");
        }

        this.maxConcurrentPerIp = maxConcurrentPerIp;
        this.maxConcurrentTotal = maxConcurrentTotal;
        this.ratePerSecond = ratePerSecond;
        this.burstCapacity = burstCapacity;
        this.timeProvider = timeProvider ?? TimeProvider.System;
    }

    /// <summary>Attempts to acquire a pre-handshake slot for <paramref name="sourceIp"/>.</summary>
    public bool TryAcquire(IPAddress sourceIp, out PreHandshakeRejection rejection)
    {
        ArgumentNullException.ThrowIfNull(sourceIp);
        IPAddress key = Normalize(sourceIp);
        long now = timeProvider.GetTimestamp();

        lock (gate)
        {
            if (totalActive >= maxConcurrentTotal)
            {
                // Checked first and without spending a token: a flood from many sources must not also use up the tokens of
                // sources that are not part of it.
                rejection = PreHandshakeRejection.GlobalLimitExceeded;
                return false;
            }

            if (!buckets.TryGetValue(key, out IpBucket? bucket))
            {
                if (buckets.Count >= MaxTrackedIps)
                {
                    EvictIdleLocked(now);
                    if (buckets.Count >= MaxTrackedIps)
                    {
                        rejection = PreHandshakeRejection.RateLimited;
                        return false;
                    }
                }

                bucket = new IpBucket
                {
                    Tokens = burstCapacity,
                    LastTimestamp = now,
                };
                buckets[key] = bucket;
            }
            else
            {
                double elapsedSeconds = Math.Max(0, timeProvider.GetElapsedTime(bucket.LastTimestamp, now).TotalSeconds);
                bucket.Tokens = Math.Min(burstCapacity, bucket.Tokens + elapsedSeconds * ratePerSecond);
                bucket.LastTimestamp = now;
            }

            if (bucket.Tokens < 1.0)
            {
                rejection = PreHandshakeRejection.RateLimited;
                return false;
            }

            if (bucket.ActivePreHandshake >= maxConcurrentPerIp)
            {
                rejection = PreHandshakeRejection.ConcurrencyLimitExceeded;
                return false;
            }

            bucket.Tokens -= 1.0;
            bucket.ActivePreHandshake++;
            totalActive++;
            rejection = PreHandshakeRejection.None;
            return true;
        }
    }

    /// <summary>Releases a pre-handshake slot when handshake completes or the connection closes.</summary>
    public void Release(IPAddress sourceIp)
    {
        ArgumentNullException.ThrowIfNull(sourceIp);
        IPAddress key = Normalize(sourceIp);

        lock (gate)
        {
            if (buckets.TryGetValue(key, out IpBucket? bucket) && bucket.ActivePreHandshake > 0)
            {
                bucket.ActivePreHandshake--;
                totalActive--;
            }
        }
    }

    /// <summary>
    /// The key a source is limited by. IPv4-mapped IPv6 becomes IPv4. A native IPv6 source is limited per /64, because a single
    /// host on a LAN normally owns a whole /64 and could otherwise rotate through addresses to dodge the per-IP limits and fill
    /// the table. The scope ID is dropped for the same reason.
    /// </summary>
    internal static IPAddress Normalize(IPAddress address)
    {
        if (address.IsIPv4MappedToIPv6)
        {
            return address.MapToIPv4();
        }

        if (address.AddressFamily == System.Net.Sockets.AddressFamily.InterNetworkV6)
        {
            byte[] bytes = address.GetAddressBytes();
            Array.Clear(bytes, 8, 8);
            return new IPAddress(bytes);
        }

        return address;
    }

    private void EvictIdleLocked(long now)
    {
        var toRemove = new List<IPAddress>();
        foreach ((IPAddress ip, IpBucket bucket) in buckets)
        {
            if (bucket.ActivePreHandshake == 0 &&
                timeProvider.GetElapsedTime(bucket.LastTimestamp, now).TotalSeconds * ratePerSecond >= burstCapacity)
            {
                toRemove.Add(ip);
            }
        }

        foreach (IPAddress ip in toRemove)
        {
            buckets.Remove(ip);
        }
    }

    private sealed class IpBucket
    {
        public int ActivePreHandshake;
        public double Tokens;
        public long LastTimestamp;
    }
}
