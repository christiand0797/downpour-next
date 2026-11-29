using System.Text;
using Downpour.Contracts;

namespace Downpour.Core;

/// <summary>
/// The facts a support bundle may state about this install. Everything here is a version, a state word or a count:
/// no alert titles, indicator values, file names, account names or command lines have a place in this record.
/// </summary>
public sealed record DiagnosticsInputs(
    string AppVersion,
    string RuntimeDescription,
    string Architecture,
    string ServiceHint,
    ThreatDatabaseSnapshot? Databases,
    string? DatabaseFailure,
    AlertRuleCoverageSummary? Coverage = null,
    IReadOnlyList<RouteBudget>? Refreshes = null);

/// <summary>Turns those facts into bounded sections for <see cref="DiagnosticsBundle"/>.</summary>
public static class DiagnosticsReport
{
    public const int MaximumFeedLines = 12;
    public const int MaximumBlindSpotLines = 8;
    public const int MaximumRefreshLines = 6;

    public static IReadOnlyList<DiagnosticSection> Compose(DiagnosticsInputs inputs)
    {
        ArgumentNullException.ThrowIfNull(inputs);
        return
        [
            new("Application", [
                $"Version {Clean(inputs.AppVersion, 32)}",
                $"Runtime {Clean(inputs.RuntimeDescription, 80)}",
                $"Process architecture {Clean(inputs.Architecture, 24)}",
            ]),
            // A live answer is a fact about this export; the app's own sentence is context, not a health claim.
            new("Sensor service", inputs.Databases is null
                ? [Clean(inputs.ServiceHint, 300)]
                : ["The sensor service answered a live snapshot request during this export.", Clean(inputs.ServiceHint, 300)]),
            Databases(inputs),
            BlindSpots(inputs),
            Refreshes(inputs),
            new("What this bundle leaves out", [
                "No file contents, command lines, clipboard or browser data, account names, alert titles or indicator values.",
                "Local paths become %USERPROFILE% and key headers or long tokens become [redacted] before the file is written.",
                "Nothing is uploaded; the file is written only where the person chooses.",
            ]),
        ];
    }

    private static DiagnosticSection Databases(DiagnosticsInputs inputs)
    {
        if (inputs.Databases is not { } snapshot)
            return new("Threat databases", [
                Clean(inputs.DatabaseFailure ?? "The sensor service did not answer, so database state is unknown.", 300),
            ]);

        var lines = new List<string>
        {
            $"Captured {snapshot.CapturedAtUtc:yyyy-MM-dd HH:mm} UTC · {snapshot.Feeds.Count} source(s) · " +
            $"{snapshot.TotalIndicators:N0} indicator(s) · updates {(snapshot.UpdatesEnabled ? "on" : "off")}",
        };
        foreach (var feed in snapshot.Feeds.OrderBy(feed => feed.Id, StringComparer.Ordinal).Take(MaximumFeedLines))
        {
            lines.Add($"{Clean(feed.Id, 32)} · {Clean(feed.State, 16)} · {feed.Entries:N0} entries · " +
                      $"{Clean(feed.SourceFreshness ?? "no publication state", 16)} · " +
                      $"matching {(feed.MatchingEnabled == false ? "excluded" : feed.MatchingEnabled == true ? "enabled" : "not reported")}");
        }
        if (snapshot.Feeds.Count > MaximumFeedLines)
            lines.Add($"... {snapshot.Feeds.Count - MaximumFeedLines} more source(s) not listed.");
        if (snapshot.Warnings.Count > 0)
            lines.Add($"{snapshot.Warnings.Count} service warning(s); the Threat Databases page shows them in full.");
        return new("Threat databases", lines);
    }

    private static DiagnosticSection BlindSpots(DiagnosticsInputs inputs)
    {
        if (inputs.Coverage is not { } coverage)
            return new("What Downpour cannot see", [
                "Alert-rule coverage was not reported, so this bundle makes no claim about channels this account cannot read.",
            ]);
        var checks = AlertBlindSpots.FromCoverage(coverage);
        var lines = new List<string> { BlindSpotDiagnosis.Summarize(checks) };
        foreach (var check in checks.Take(MaximumBlindSpotLines))
        {
            lines.Add($"{(check.State == SensorReadiness.Blind ? "BLIND" : "DEGRADED")} · " +
                      $"{Clean(check.Area, 64)} · {Clean(check.Id, 64)} · {Clean(check.Detail, 200)}");
        }
        if (checks.Count > MaximumBlindSpotLines)
            lines.Add($"... {checks.Count - MaximumBlindSpotLines} more blocked rule(s) not listed.");
        if (coverage.Silent > 0)
            lines.Add($"{coverage.Silent:N0} rule(s) matched nothing in the observation window while their inputs were readable.");
        return new("What Downpour cannot see", lines);
    }

    private static DiagnosticSection Refreshes(DiagnosticsInputs inputs)
    {
        if (inputs.Refreshes is not { Count: > 0 } routes)
            return new("Refresh cost", ["No page refresh has been measured yet in this session."]);
        var over = routes.Where(route => !route.WithinBudget).Take(MaximumRefreshLines).ToArray();
        var lines = new List<string>();
        if (over.Length == 0)
        {
            var worst = routes.OrderByDescending(route => route.P95).First();
            lines.Add($"Every measured page refreshed inside its {worst.Budget.TotalMilliseconds:N0} ms budget; " +
                      $"the slowest was {Clean(worst.Route, 48)} at {worst.P95.TotalMilliseconds:N0} ms over {worst.Samples} sample(s).");
        }
        else
        {
            lines.Add($"{routes.Count(route => !route.WithinBudget)} of {routes.Count} measured page(s) refreshed slower than " +
                      $"{over[0].Budget.TotalMilliseconds:N0} ms; collection is not slowed by this report.");
            foreach (var route in over)
                lines.Add($"{Clean(route.Route, 48)} · p95 {route.P95.TotalMilliseconds:N0} ms · " +
                          $"budget {route.Budget.TotalMilliseconds:N0} ms · quiet factor x{RefreshBudget.QuietModeFactor(route)} · {route.Samples} sample(s)");
            var remaining = routes.Count(route => !route.WithinBudget) - over.Length;
            if (remaining > 0) lines.Add($"... {remaining} more page(s) over budget not listed.");
        }
        return new("Refresh cost", lines);
    }

    /// <summary>One line, bounded, with no control characters: a feed name cannot reflow the bundle.</summary>
    private static string Clean(string? value, int maximum)
    {
        if (string.IsNullOrWhiteSpace(value)) return "(not reported)";
        var builder = new StringBuilder(Math.Min(value.Length, maximum));
        foreach (var ch in value.Trim())
        {
            if (builder.Length == maximum) break;
            builder.Append(char.IsControl(ch) ? ' ' : ch);
        }
        var text = builder.ToString().Trim();
        return text.Length == 0 ? "(not reported)" : text;
    }
}
