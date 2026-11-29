using System.Text;

namespace Downpour.Core;

/// <summary>
/// Builds one readable name for a list row from the text that row displays. Every table in this app is
/// built from a template, so the item container carries no name of its own and a screen reader would
/// otherwise announce only "list item". Composing the name from the row's own visible text keeps the
/// spoken name equal to what a sighted reader sees, without a second hand-maintained description.
/// </summary>
public static class RowName
{
    public const int DefaultMaxLength = 240;
    public const int DefaultMaxParts = 8;

    // What a table cell shows when it has no value. A part made only of these says nothing.
    private static readonly char[] Placeholders = ['—', '–', '-', '·', '.', ',', '…', '?', '*', '/', '\\', '|', '(', ')', '[', ']', '\'', '"', ':'];

    /// <summary>
    /// Joins the row's text pieces in reading order, dropping blanks, duplicates and placeholders that
    /// carry no words. Returns null when the row has nothing readable to say.
    /// </summary>
    public static string? Compose(IEnumerable<string?>? parts, int maxLength = DefaultMaxLength, int maxParts = DefaultMaxParts)
    {
        if (parts is null || maxLength < 2 || maxParts < 1) return null;

        var kept = new List<string>(Math.Min(maxParts, 8));
        foreach (var candidate in parts)
        {
            if (kept.Count == maxParts) break;
            var text = Tidy(candidate);
            if (text.Length == 0 || IsPlaceholder(text)) continue;
            if (kept.Exists(existing => string.Equals(existing, text, StringComparison.OrdinalIgnoreCase))) continue;
            kept.Add(text);
        }

        if (kept.Count == 0) return null;
        var joined = string.Join(", ", kept);
        return joined.Length <= maxLength ? joined : Shorten(joined, maxLength);
    }

    private static bool IsPlaceholder(string text) => text.All(ch => Array.IndexOf(Placeholders, ch) >= 0);

    private static string Tidy(string? text)
    {
        if (string.IsNullOrWhiteSpace(text)) return string.Empty;
        var builder = new StringBuilder(text.Length);
        var pendingSpace = false;
        foreach (var ch in text.Trim())
        {
            if (char.IsControl(ch) || char.IsWhiteSpace(ch))
            {
                pendingSpace = builder.Length > 0;
                continue;
            }
            if (pendingSpace)
            {
                builder.Append(' ');
                pendingSpace = false;
            }
            builder.Append(ch);
        }
        return builder.ToString();
    }

    private static string Shorten(string text, int maxLength)
    {
        var limit = maxLength - 1;
        // Never end on half of a surrogate pair.
        if (char.IsHighSurrogate(text[limit - 1])) limit--;
        return string.Concat(text.AsSpan(0, limit).TrimEnd(" ,"), "\u2026");
    }
}
