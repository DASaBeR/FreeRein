using System.Security.Cryptography;
using System.Text.Json;
using FreeRein.Companion.Models;

namespace FreeRein.Companion.Hooks;

/// <summary>One question of an <c>AskUserQuestion</c> call, with the original option labels Claude Code expects back.</summary>
/// <param name="Question">The FreeRein question card.</param>
/// <param name="QuestionText">The exact question text: the key of Claude Code's <c>answers</c> map.</param>
/// <param name="OptionLabels">Option labels by option id, exactly as Claude Code sent them.</param>
public sealed record ClaudeMappedQuestion(AgentQuestion Question, string QuestionText, IReadOnlyDictionary<string, string> OptionLabels);

/// <summary>An <c>AskUserQuestion</c> call turned into FreeRein question cards (Phase 11C-2).</summary>
/// <param name="SetId">Identifier shared by the cards of this call.</param>
/// <param name="Questions">One card per question, in Claude Code's order.</param>
public sealed record ClaudeQuestionSet(string SetId, IReadOnlyList<ClaudeMappedQuestion> Questions);

/// <summary>
/// Maps Claude Code's <c>AskUserQuestion</c> tool input to FreeRein question cards, and a user's choices back to the
/// value Claude Code expects in its <c>answers</c> map.
/// </summary>
/// <remarks>
/// Input from the hook is untrusted in shape. Anything outside the limits below makes <see cref="TryMap"/> return
/// <see langword="null"/>, and the caller then lets VS Code ask as usual.
/// </remarks>
public static class ClaudeQuestionMapper
{
    /// <summary>Prefix of every question-set id, so hook questions are recognisable after their hook call ended.</summary>
    public const string SetIdPrefix = "cq-";

    /// <summary>Most questions per call (Claude Code allows 1–4).</summary>
    public const int MaxQuestions = 4;

    /// <summary>Most options per question (Claude Code allows 2–4; a little headroom for future versions).</summary>
    public const int MaxOptions = 8;

    private const int MaxQuestionChars = 2000;
    private const int MaxHeaderChars = 60;
    private const int MaxLabelChars = 300;
    private const int MaxDescriptionChars = 1000;
    private const string RecommendedSuffix = "(Recommended)";

    /// <summary>Maps <paramref name="toolInput"/> (the <c>AskUserQuestion</c> input) for <paramref name="sessionId"/>.</summary>
    public static ClaudeQuestionSet? TryMap(JsonElement toolInput, string sessionId, DateTimeOffset now)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(sessionId);
        if (toolInput.ValueKind != JsonValueKind.Object ||
            !toolInput.TryGetProperty("questions", out JsonElement questionsEl) ||
            questionsEl.ValueKind != JsonValueKind.Array)
        {
            return null;
        }

        int count = questionsEl.GetArrayLength();
        if (count is < 1 or > MaxQuestions)
        {
            return null;
        }

        string setId = SetIdPrefix + Convert.ToHexString(RandomNumberGenerator.GetBytes(8)).ToLowerInvariant();
        var mapped = new List<ClaudeMappedQuestion>(count);
        var seenTexts = new HashSet<string>(StringComparer.Ordinal);
        int index = 0;
        foreach (JsonElement q in questionsEl.EnumerateArray())
        {
            if (q.ValueKind != JsonValueKind.Object)
            {
                return null;
            }

            string? text = ReadString(q, "question");
            if (string.IsNullOrWhiteSpace(text) || text.Length > MaxQuestionChars || !seenTexts.Add(text))
            {
                // Claude Code keys answers by question text, so the texts must be unique.
                return null;
            }

            string? header = ReadString(q, "header");
            if (header is { Length: > MaxHeaderChars })
            {
                header = header[..MaxHeaderChars];
            }

            bool multi = q.TryGetProperty("multiSelect", out JsonElement ms) && ms.ValueKind == JsonValueKind.True;
            if (!q.TryGetProperty("options", out JsonElement optionsEl) || optionsEl.ValueKind != JsonValueKind.Array)
            {
                return null;
            }

            int optionCount = optionsEl.GetArrayLength();
            if (optionCount is < 1 or > MaxOptions)
            {
                return null;
            }

            var options = new List<AgentQuestionOption>(optionCount);
            var labels = new Dictionary<string, string>(StringComparer.Ordinal);
            var seenLabels = new HashSet<string>(StringComparer.Ordinal);
            int o = 0;
            foreach (JsonElement opt in optionsEl.EnumerateArray())
            {
                string? label = opt.ValueKind == JsonValueKind.Object ? ReadString(opt, "label") : null;
                if (string.IsNullOrWhiteSpace(label) || label.Length > MaxLabelChars || !seenLabels.Add(label))
                {
                    return null;
                }

                string? description = ReadString(opt, "description");
                if (description is { Length: > MaxDescriptionChars })
                {
                    description = description[..MaxDescriptionChars];
                }

                string optionId = "o" + o.ToString(System.Globalization.CultureInfo.InvariantCulture);
                labels[optionId] = label;
                options.Add(new AgentQuestionOption(
                    Id: optionId,
                    Label: label,
                    Description: description,
                    IsRecommended: label.TrimEnd().EndsWith(RecommendedSuffix, StringComparison.OrdinalIgnoreCase)));
                o++;
            }

            var card = new AgentQuestion(
                QuestionId: $"{setId}:q{index.ToString(System.Globalization.CultureInfo.InvariantCulture)}",
                SessionId: sessionId,
                TabLabel: string.IsNullOrWhiteSpace(header) ? $"Question {index + 1}" : header,
                Prompt: text,
                InputMode: multi ? "multiple" : "single",
                Options: options,
                AllowOther: true,
                OtherLabel: "Other",
                OtherPlaceholder: "Type your own answer",
                Required: true,
                CreatedAtUtc: now);
            mapped.Add(new ClaudeMappedQuestion(card, text, labels));
            index++;
        }

        return new ClaudeQuestionSet(setId, mapped);
    }

    /// <summary>
    /// The value for Claude Code's <c>answers</c> map: the chosen label, the chosen labels joined with <c>", "</c>, or the
    /// user's own text (appended last when combined with options), as the VS Code extension does.
    /// </summary>
    public static string FormatAnswer(ClaudeMappedQuestion question, QuestionAnswerPayload payload)
    {
        ArgumentNullException.ThrowIfNull(question);
        ArgumentNullException.ThrowIfNull(payload);
        var parts = new List<string>();
        foreach (string id in payload.SelectedOptionIds ?? [])
        {
            if (question.OptionLabels.TryGetValue(id, out string? label))
            {
                parts.Add(label);
            }
        }

        string custom = (payload.CustomText ?? string.Empty).Trim();
        if (payload.OtherSelected && custom.Length > 0)
        {
            parts.Add(custom);
        }

        return string.Join(", ", parts);
    }

    private static string? ReadString(JsonElement obj, string name) =>
        obj.TryGetProperty(name, out JsonElement el) && el.ValueKind == JsonValueKind.String ? el.GetString() : null;
}
