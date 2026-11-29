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
    string? DatabaseFailure);

/// <summary>Turns those facts into bounded sections for <see cref="DiagnosticsBundle"/>.</summary>
public static class DiagnosticsReport
{
    public const int MaximumFeedLines = 12;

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
