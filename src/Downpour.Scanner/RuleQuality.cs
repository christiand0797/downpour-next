using System.Text.Json;
using Downpour.Core;

namespace Downpour.Scanner;

/// <summary>
/// Reads <c>rule_quality.json</c> through <see cref="DetectionQualityBudget"/>. A missing, unreadable or stale file is an
/// error: the previous fallback marked every rule low confidence, which silently suppressed every YARA finding instead of
/// reporting that the measurements were unusable. The helper validates the file against its pinned hash before calling
/// this, so a normal start cannot reach the failure path.
/// </summary>
public static class RuleQuality
{
    public const string AllRules = "*";
    public const int MaximumFileBytes = 1024 * 1024;

    public static IReadOnlySet<string> Load(string path, int ruleCount)
    {
        if (ruleCount < 1) throw new ArgumentOutOfRangeException(nameof(ruleCount));
        var file = new FileInfo(path);
        if (!file.Exists) throw new InvalidDataException("The rule-quality measurements are missing.");
        if (file.Length is < 1 or > MaximumFileBytes) throw new InvalidDataException("The rule-quality measurements have an unusable size.");
        using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
        var budget = DetectionQualityBudget.Load(stream);
        if (budget.RuleCount != ruleCount)
            throw new InvalidDataException($"The rule-quality measurements cover {budget.RuleCount} rules but this build loaded {ruleCount}.");
        return budget.CleanFileMatches.Keys.ToHashSet(StringComparer.Ordinal);
    }
}
