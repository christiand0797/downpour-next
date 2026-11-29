using Downpour.Contracts;

namespace Downpour.Core;

/// <summary>
/// Turns the alert catalog's per-rule coverage into ranked blind spots. A rule that cannot fire is a sensor this PC
/// does not have, and a rule whose inputs cannot be checked is a weaker form of the same gap; a rule that is merely
/// quiet has readable inputs and is not a blind spot.
/// </summary>
public static class AlertBlindSpots
{
    public const int Maximum = 24;

    public static IReadOnlyList<BlindSpotCheck> FromCoverage(AlertRuleCoverageSummary? coverage)
    {
        if (coverage?.Entries is not { } entries) return [];
        var checks = new List<BlindSpotCheck>(Math.Min(entries.Count, Maximum));
        foreach (var entry in entries)
        {
            if (checks.Count == Maximum) break;
            if (string.IsNullOrWhiteSpace(entry.RuleId) || string.IsNullOrWhiteSpace(entry.Channel)) continue;
            var readiness = entry.State switch
            {
                "CannotFire" => SensorReadiness.Blind,
                "Unknown" => SensorReadiness.Degraded,
                // Silent means the inputs were readable and nothing matched; that is quiet, not unobserved.
                _ => (SensorReadiness?)null,
            };
            if (readiness is not { } state) continue;
            checks.Add(new BlindSpotCheck(
                entry.RuleId,
                OneLine(entry.Channel, 128),
                state,
                OneLine(entry.Reason, 300),
                null));
        }
        return BlindSpotDiagnosis.Rank(checks);
    }

    private static string OneLine(string? value, int maximum)
    {
        if (string.IsNullOrWhiteSpace(value)) return "not reported";
        var text = new string(value.Trim().Where(ch => !char.IsControl(ch)).Take(maximum).ToArray());
        return text.Length == 0 ? "not reported" : text;
    }
}
