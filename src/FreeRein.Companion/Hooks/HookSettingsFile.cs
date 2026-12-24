using System.Globalization;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace FreeRein.Companion.Hooks;

/// <summary>
/// Reads and writes an agent's hook settings file (Claude Code <c>settings.json</c>, Codex <c>hooks.json</c>) safely:
/// strict JSON only (a file with comments is refused, never rewritten), a timestamped backup before every change, and
/// an atomic replace.
/// </summary>
internal static class HookSettingsFile
{
    private static readonly JsonSerializerOptions WriteOptions = new() { WriteIndented = true };

    /// <summary>Reads <paramref name="path"/>; a missing or empty file is an empty object.</summary>
    public static bool TryRead(string path, out JsonObject? root, out string? error)
    {
        root = null;
        error = null;
        string text;
        try
        {
            if (!File.Exists(path))
            {
                root = new JsonObject();
                return true;
            }

            text = File.ReadAllText(path);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            error = $"Could not read {path}: {ex.Message}";
            return false;
        }

        if (string.IsNullOrWhiteSpace(text))
        {
            root = new JsonObject();
            return true;
        }

        try
        {
            // Strict: no comments, no trailing commas. Rewriting a lenient parse would silently drop the user's comments.
            JsonNode? node = JsonNode.Parse(text, documentOptions: new JsonDocumentOptions
            {
                CommentHandling = JsonCommentHandling.Disallow,
                AllowTrailingCommas = false,
            });
            if (node is JsonObject obj)
            {
                root = obj;
                return true;
            }

            error = $"{path} does not hold a JSON object, so FreeRein left it unchanged.";
            return false;
        }
        catch (JsonException ex)
        {
            error = $"{path} is not plain JSON (line {ex.LineNumber + 1}), so FreeRein left it unchanged. "
                + "Remove comments or trailing commas, or add the hooks by hand.";
            return false;
        }
    }

    /// <summary>Backs up <paramref name="path"/> (if it exists) and replaces it atomically with <paramref name="root"/>.</summary>
    public static bool TryWrite(string path, JsonObject root, TimeProvider timeProvider, out string? backup, out string? error)
    {
        backup = null;
        error = null;
        try
        {
            string dir = Path.GetDirectoryName(Path.GetFullPath(path))!;
            Directory.CreateDirectory(dir);
            if (File.Exists(path))
            {
                string stamp = timeProvider.GetUtcNow().ToString("yyyyMMdd-HHmmss", CultureInfo.InvariantCulture);
                backup = $"{path}.freerein-{stamp}.bak";
                File.Copy(path, backup, overwrite: true);
            }

            string tmp = path + ".freerein.tmp";
            File.WriteAllText(tmp, root.ToJsonString(WriteOptions) + Environment.NewLine);
            File.Move(tmp, path, overwrite: true);
            return true;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            error = $"Could not write {path}: {ex.Message}";
            return false;
        }
    }

    /// <summary>Every hook object of one event's matcher groups, with its group.</summary>
    public static IEnumerable<(JsonObject Group, JsonObject Hook)> EnumerateHooks(JsonNode? groups)
    {
        if (groups is not JsonArray array)
        {
            yield break;
        }

        foreach (JsonNode? g in array)
        {
            if (g is JsonObject group && group["hooks"] is JsonArray list)
            {
                foreach (JsonNode? h in list)
                {
                    if (h is JsonObject hook)
                    {
                        yield return (group, hook);
                    }
                }
            }
        }
    }

    /// <summary>
    /// Removes every hook <paramref name="isOurs"/> recognises, then any group, event list or <c>hooks</c> object that
    /// became empty because of it. Returns true when something was removed.
    /// </summary>
    public static bool RemoveHooks(JsonObject root, Func<JsonObject, bool> isOurs)
    {
        if (root["hooks"] is not JsonObject hooks)
        {
            return false;
        }

        bool removed = false;
        foreach (string eventName in hooks.Select(kv => kv.Key).ToList())
        {
            if (hooks[eventName] is not JsonArray groups)
            {
                continue;
            }

            bool removedHere = false;
            for (int g = groups.Count - 1; g >= 0; g--)
            {
                if (groups[g] is not JsonObject group || group["hooks"] is not JsonArray list)
                {
                    continue;
                }

                int before = list.Count;
                for (int h = list.Count - 1; h >= 0; h--)
                {
                    if (list[h] is JsonObject hook && isOurs(hook))
                    {
                        list.RemoveAt(h);
                    }
                }

                if (list.Count != before)
                {
                    removedHere = true;
                    if (list.Count == 0)
                    {
                        groups.RemoveAt(g);
                    }
                }
            }

            if (removedHere)
            {
                removed = true;
                if (groups.Count == 0)
                {
                    hooks.Remove(eventName);
                }
            }
        }

        if (removed && hooks.Count == 0)
        {
            root.Remove("hooks");
        }

        return removed;
    }

    /// <summary>Adds <paramref name="group"/> to the event's list, creating the list if needed.</summary>
    public static void Append(JsonObject hooks, string eventName, JsonObject group)
    {
        if (hooks[eventName] is not JsonArray groups)
        {
            groups = new JsonArray();
            hooks[eventName] = groups;
        }

        groups.Add(group);
    }

    /// <summary>A string property, or null.</summary>
    public static string? ReadString(JsonObject obj, string name) =>
        (obj[name] as JsonValue)?.TryGetValue(out string? s) == true ? s : null;
}
