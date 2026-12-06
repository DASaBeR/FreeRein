using System.Globalization;
using System.Text;
using System.Text.Json;

namespace FreeRein.Connectivity.Transport;

/// <summary>Configuration for <see cref="AppendOnlyAuditLog"/> (ADR-010, decision of 2026-12-06).</summary>
public sealed class AuditLogOptions
{
    /// <summary>Default retention age (90 days, user-configurable).</summary>
    public static readonly TimeSpan DefaultRetentionAge = TimeSpan.FromDays(90);

    /// <summary>Default maximum total audit log size on disk (50 MiB, user-configurable).</summary>
    public const long DefaultMaxTotalBytes = 50L * 1024 * 1024;

    /// <summary>Default maximum size of a single append-only segment before rotating (5 MiB).</summary>
    public const long DefaultMaxSegmentBytes = 5L * 1024 * 1024;

    /// <summary>Directory where append-only JSONL audit segments are stored.</summary>
    public required string LogDirectory { get; init; }

    /// <summary>Maximum age of rotated segments before pruning. Default 90 days.</summary>
    public TimeSpan RetentionAge { get; init; } = DefaultRetentionAge;

    /// <summary>Maximum combined size of all audit segments before oldest segments are pruned. Default 50 MiB.</summary>
    public long MaxTotalBytes { get; init; } = DefaultMaxTotalBytes;

    /// <summary>Maximum size of one segment file before starting a new segment. Default 5 MiB.</summary>
    public long MaxSegmentBytes { get; init; } = DefaultMaxSegmentBytes;

    /// <summary>Time provider for rotation and retention pruning.</summary>
    public TimeProvider TimeProvider { get; init; } = TimeProvider.System;
}

/// <summary>
/// Local append-only, metadata-only JSONL audit log on the PC Companion (ADR-010, roadmap 6A).
/// Writes one JSON object per line using <see cref="FileMode.Append"/>, never mutating prior lines,
/// never storing prompt text or agent output, and enforcing user-configurable age/size retention
/// by rotating and pruning oldest completed segment files.
/// </summary>
public sealed class AppendOnlyAuditLog : IAuditLog, IDisposable
{
    private const string SegmentPrefix = "audit-";
    private const string SegmentSuffix = ".jsonl";

    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        DefaultIgnoreCondition = System.Text.Json.Serialization.JsonIgnoreCondition.WhenWritingNull,
    };

    private readonly AuditLogOptions options;
    private readonly SemaphoreSlim writeGate = new(1, 1);
    private string? activeSegmentPath;
    private int segmentCounter;

    /// <summary>Creates an append-only PC audit log backed by <paramref name="options"/>.</summary>
    public AppendOnlyAuditLog(AuditLogOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);
        ArgumentException.ThrowIfNullOrWhiteSpace(options.LogDirectory);
        if (options.RetentionAge <= TimeSpan.Zero)
        {
            throw new ArgumentOutOfRangeException(nameof(options), "RetentionAge must be positive.");
        }

        if (options.MaxTotalBytes <= 0 || options.MaxSegmentBytes <= 0)
        {
            throw new ArgumentOutOfRangeException(nameof(options), "MaxTotalBytes and MaxSegmentBytes must be positive.");
        }

        this.options = options;
        Directory.CreateDirectory(options.LogDirectory);
    }

    /// <inheritdoc />
    public async ValueTask AppendAsync(AuditEntry entry, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(entry);
        string? cappedReason = entry.Reason is { Length: > 128 } ? entry.Reason[..128] : entry.Reason;
        AuditEntry sanitized = cappedReason == entry.Reason ? entry : entry with { Reason = cappedReason };

        byte[] lineBytes = Encoding.UTF8.GetBytes(JsonSerializer.Serialize(sanitized, JsonOptions) + "\n");

        await writeGate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            string segmentPath = ResolveActiveSegmentPathLocked(lineBytes.Length);
            using (var fs = new FileStream(segmentPath, FileMode.Append, FileAccess.Write, FileShare.Read, 4096, useAsync: true))
            {
                await fs.WriteAsync(lineBytes, cancellationToken).ConfigureAwait(false);
                await fs.FlushAsync(cancellationToken).ConfigureAwait(false);
            }

            PruneOldSegmentsLocked();
        }
        finally
        {
            writeGate.Release();
        }
    }

    /// <inheritdoc />
    public async ValueTask<IReadOnlyList<AuditEntry>> ReadEntriesAsync(
        DateTimeOffset? sinceUtc = null,
        int maxEntries = 500,
        CancellationToken cancellationToken = default)
    {
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(maxEntries);
        List<AuditEntry> results = [];

        string[] files = ListSegmentsSorted();
        foreach (string file in files)
        {
            using var fs = new FileStream(file, FileMode.Open, FileAccess.Read, FileShare.ReadWrite, 4096, useAsync: true);
            using var reader = new StreamReader(fs, Encoding.UTF8);
            while (await reader.ReadLineAsync(cancellationToken).ConfigureAwait(false) is { } line)
            {
                if (string.IsNullOrWhiteSpace(line))
                {
                    continue;
                }

                AuditEntry? parsed = JsonSerializer.Deserialize<AuditEntry>(line, JsonOptions);
                if (parsed is null)
                {
                    continue;
                }

                if (sinceUtc.HasValue && parsed.TimestampUtc < sinceUtc.Value)
                {
                    continue;
                }

                results.Add(parsed);
                if (results.Count > maxEntries)
                {
                    results.RemoveAt(0);
                }
            }
        }

        return results;
    }

    /// <summary>Returns the current number of audit segment files on disk.</summary>
    public int SegmentCount => ListSegmentsSorted().Length;

    /// <inheritdoc />
    public void Dispose() => writeGate.Dispose();

    private string ResolveActiveSegmentPathLocked(int incomingBytes)
    {
        if (activeSegmentPath is not null && File.Exists(activeSegmentPath))
        {
            var info = new FileInfo(activeSegmentPath);
            if (info.Length + incomingBytes <= options.MaxSegmentBytes)
            {
                return activeSegmentPath;
            }
        }

        DateTimeOffset now = options.TimeProvider.GetUtcNow();
        int seq = Interlocked.Increment(ref segmentCounter);
        string name = string.Create(
            CultureInfo.InvariantCulture,
            $"{SegmentPrefix}{now:yyyyMMdd-HHmmss-fff}-{seq:D4}{SegmentSuffix}");
        activeSegmentPath = Path.Combine(options.LogDirectory, name);
        return activeSegmentPath;
    }

    private void PruneOldSegmentsLocked()
    {
        string[] files = ListSegmentsSorted();
        if (files.Length <= 1)
        {
            return;
        }

        DateTimeOffset cutoff = options.TimeProvider.GetUtcNow() - options.RetentionAge;
        List<FileInfo> segments = files.Select(f => new FileInfo(f)).ToList();
        long totalBytes = segments.Sum(s => s.Length);

        // Never delete the currently active (newest) segment.
        for (int i = 0; i < segments.Count - 1; i++)
        {
            FileInfo seg = segments[i];
            bool expiredByAge = TryParseSegmentTimestamp(seg.Name, out DateTimeOffset createdUtc) && createdUtc < cutoff;
            bool overSizeCap = totalBytes > options.MaxTotalBytes;

            if (expiredByAge || overSizeCap)
            {
                totalBytes -= seg.Length;
                try
                {
                    seg.Delete();
                }
                catch
                {
                    // Ignore transient file lock; next append will retry pruning.
                }
            }
        }
    }

    private string[] ListSegmentsSorted()
    {
        if (!Directory.Exists(options.LogDirectory))
        {
            return [];
        }

        return Directory.GetFiles(options.LogDirectory, $"{SegmentPrefix}*{SegmentSuffix}")
            .OrderBy(Path.GetFileName, StringComparer.Ordinal)
            .ToArray();
    }

    private static bool TryParseSegmentTimestamp(string fileName, out DateTimeOffset timestampUtc)
    {
        // Format: audit-yyyyMMdd-HHmmss-fff-0001.jsonl
        if (fileName.Length >= SegmentPrefix.Length + 19 &&
            DateTimeOffset.TryParseExact(
                fileName.AsSpan(SegmentPrefix.Length, 19),
                "yyyyMMdd-HHmmss-fff",
                CultureInfo.InvariantCulture,
                DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal,
                out timestampUtc))
        {
            return true;
        }

        timestampUtc = default;
        return false;
    }
}
