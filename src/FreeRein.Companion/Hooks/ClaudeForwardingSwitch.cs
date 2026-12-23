using System.Text.Json;
using System.Text.Json.Serialization;

namespace FreeRein.Companion.Hooks;

/// <summary>
/// The user's choices for Claude Code questions (Phase 11C, decisions D11C-3 and D11C-4): whether they are away (questions
/// go to their devices and the dashboard instead of VS Code), how long Claude Code waits for an answer, and whether the PC
/// shows a Windows notification. Kept in <c>&lt;DataDir&gt;/hooks/claude-forwarding.json</c>; in memory when no folder is given.
/// </summary>
public sealed class ClaudeForwardingSwitch
{
    /// <summary>Default wait for an answer, in minutes.</summary>
    public const int DefaultWaitMinutes = 60;

    /// <summary>Shortest allowed wait, in minutes.</summary>
    public const int MinWaitMinutes = 5;

    /// <summary>Longest allowed wait, in minutes.</summary>
    public const int MaxWaitMinutes = 180;

    /// <summary>Seconds Claude Code's hook timeout is set beyond the wait, so the "still open" reply arrives in time.</summary>
    public const int HookTimeoutMarginSeconds = 60;

    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        WriteIndented = true,
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        DefaultIgnoreCondition = JsonIgnoreCondition.Never,
    };

    private readonly string? filePath;
    private readonly object gate = new();
    private Settings current;

    /// <summary>Creates the switch, reading saved choices from <paramref name="dataDir"/> when given.</summary>
    /// <param name="dataDir">The Companion data folder, or <see langword="null"/> to keep the choices in memory only.</param>
    /// <param name="defaultWaitMinutes">The wait used until the user picks one.</param>
    public ClaudeForwardingSwitch(string? dataDir = null, int defaultWaitMinutes = DefaultWaitMinutes)
    {
        current = new Settings(false, ClampWait(defaultWaitMinutes), true);
        if (dataDir is null)
        {
            return;
        }

        filePath = Path.Combine(dataDir, "hooks", "claude-forwarding.json");
        try
        {
            if (File.Exists(filePath))
            {
                Settings? saved = JsonSerializer.Deserialize<Settings>(File.ReadAllText(filePath), JsonOptions);
                if (saved is not null)
                {
                    current = saved with { WaitMinutes = ClampWait(saved.WaitMinutes) };
                }
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or JsonException)
        {
            // A damaged file falls back to the defaults (Away off): VS Code asks as usual.
        }
    }

    /// <summary>Raised after a choice changes, with the new away state.</summary>
    public event Action<bool>? Changed;

    /// <summary>True while the user is away: questions go to their devices instead of VS Code.</summary>
    public bool IsAway
    {
        get
        {
            lock (gate)
            {
                return current.Away;
            }
        }
    }

    /// <summary>How long Claude Code waits for an answer, in minutes.</summary>
    public int WaitMinutes
    {
        get
        {
            lock (gate)
            {
                return current.WaitMinutes;
            }
        }
    }

    /// <summary>Whether a new question shows a Windows notification on the PC while away.</summary>
    public bool PcNotifications
    {
        get
        {
            lock (gate)
            {
                return current.PcNotifications;
            }
        }
    }

    /// <summary>How long the broker waits before telling Claude the question is still open.</summary>
    public TimeSpan Wait => TimeSpan.FromMinutes(WaitMinutes);

    /// <summary>The timeout written into Claude Code's hook settings.</summary>
    public int HookTimeoutSeconds => (WaitMinutes * 60) + HookTimeoutMarginSeconds;

    /// <summary>Turns forwarding on or off.</summary>
    public void Set(bool away) => Update(s => s with { Away = away });

    /// <summary>Sets the wait, clamped to <see cref="MinWaitMinutes"/>…<see cref="MaxWaitMinutes"/>.</summary>
    public void SetWaitMinutes(int minutes) => Update(s => s with { WaitMinutes = ClampWait(minutes) });

    /// <summary>Turns the Windows notification on or off.</summary>
    public void SetPcNotifications(bool enabled) => Update(s => s with { PcNotifications = enabled });

    private static int ClampWait(int minutes) => Math.Clamp(minutes, MinWaitMinutes, MaxWaitMinutes);

    private void Update(Func<Settings, Settings> change)
    {
        bool away;
        lock (gate)
        {
            Settings next = change(current);
            if (next == current)
            {
                return;
            }

            current = next;
            away = next.Away;
            Save(next);
        }

        Changed?.Invoke(away);
    }

    private void Save(Settings settings)
    {
        if (filePath is null)
        {
            return;
        }

        Directory.CreateDirectory(Path.GetDirectoryName(filePath)!);
        string tmp = filePath + ".tmp";
        File.WriteAllText(tmp, JsonSerializer.Serialize(settings, JsonOptions));
        File.Move(tmp, filePath, overwrite: true);
    }

    private sealed record Settings(bool Away, int WaitMinutes, bool PcNotifications);
}
