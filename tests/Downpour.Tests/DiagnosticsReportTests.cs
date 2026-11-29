using Downpour.Contracts;
using Downpour.Core;

namespace Downpour.Tests;

public sealed class DiagnosticsReportTests
{
    private static readonly DateTimeOffset Captured = new(2026, 11, 29, 4, 30, 0, TimeSpan.Zero);

    private static ThreatFeedStatus Feed(string id, int entries = 10, string? freshness = ThreatSourceFreshness.Fresh, bool? matching = true) =>
        new(id, id + " display name", "provider", ThreatFeedKinds.Domain, "purpose", "license", "https://example.invalid",
            ThreatFeedStates.Current, entries, Captured, null, 0, null, null, freshness, null, matching, "note");

    private static ThreatDatabaseSnapshot Snapshot(int feeds, IReadOnlyList<string>? warnings = null) =>
        new(1, Captured, true, 1234, Enumerable.Range(0, feeds).Select(i => Feed($"feed-{i:00}")).ToArray(),
            [], [], new ThreatDatabaseCoverage(0, 0, 0, 0, null, null), [], warnings ?? []);

    private static DiagnosticsInputs Inputs(ThreatDatabaseSnapshot? databases = null, string? failure = null, string serviceHint = "The sensor service is running.", AlertRuleCoverageSummary? coverage = null, IReadOnlyList<RouteBudget>? refreshes = null) =>
        new("0.1.44", ".NET 10.0.1", "X64", serviceHint, databases, failure, coverage, refreshes);

    private static DiagnosticSection Section(IReadOnlyList<DiagnosticSection> sections, string name) =>
        Assert.Single(sections, section => section.Name == name);

    [Fact]
    public void Compose_StatesApplicationAndServiceFactsWithoutUserData()
    {
        var sections = DiagnosticsReport.Compose(Inputs());
        var application = Section(sections, "Application");
        Assert.Contains("Version 0.1.44", application.Lines);
        Assert.Contains("Runtime .NET 10.0.1", application.Lines);
        Assert.Contains("Process architecture X64", application.Lines);
        Assert.Equal(["The sensor service is running."], Section(sections, "Sensor service").Lines);

        // With a live snapshot the bundle says so instead of repeating only the startup sentence.
        var answered = Section(DiagnosticsReport.Compose(Inputs(Snapshot(1))), "Sensor service").Lines;
        Assert.Equal("The sensor service answered a live snapshot request during this export.", answered[0]);
        Assert.Equal("The sensor service is running.", answered[1]);
        Assert.NotEmpty(Section(sections, "What this bundle leaves out").Lines);
    }

    [Fact]
    public void Compose_AnAbsentServiceIsUnknownRatherThanHealthy()
    {
        var lines = Section(DiagnosticsReport.Compose(Inputs()), "Threat databases").Lines;
        Assert.Single(lines);
        Assert.Contains("unknown", lines[0], StringComparison.OrdinalIgnoreCase);
        Assert.Contains("did not answer", lines[0]);
    }

    [Fact]
    public void Compose_ReportsTheServiceReasonWhenItIsKnown()
    {
        var lines = Section(DiagnosticsReport.Compose(Inputs(failure: "The sensor service is not running or not reachable.")), "Threat databases").Lines;
        Assert.Equal(["The sensor service is not running or not reachable."], lines);
    }

    [Fact]
    public void Compose_OrdersFeedsAndCapsTheListWithAnHonestRemainder()
    {
        var snapshot = Snapshot(20);
        var lines = Section(DiagnosticsReport.Compose(Inputs(snapshot)), "Threat databases").Lines;
        // Header + 12 feeds + remainder.
        Assert.Equal(14, lines.Count);
        Assert.Contains("feed-00", lines[1]);
        Assert.Contains("feed-11", lines[12]);
        Assert.Equal("... 8 more source(s) not listed.", lines[13]);
        Assert.Contains("20 source(s)", lines[0]);
        Assert.Contains("1,234 indicator(s)", lines[0]);
    }

    [Fact]
    public void Compose_CountsWarningsInsteadOfRepeatingThem()
    {
        var lines = Section(DiagnosticsReport.Compose(Inputs(Snapshot(2, ["a", "b", "c"]))), "Threat databases").Lines;
        Assert.Contains("3 service warning(s); the Threat Databases page shows them in full.", lines);
    }

    [Fact]
    public void Compose_CannotLetControlCharactersReflowTheBundle()
    {
        var snapshot = new ThreatDatabaseSnapshot(1, Captured, false, 0,
            [Feed("good-id", freshness: "fr\r\nsh")], [], [], new ThreatDatabaseCoverage(0, 0, 0, 0, null, null), [], []);
        var sections = DiagnosticsReport.Compose(Inputs(snapshot, serviceHint: "line one\nline two"));
        var lines = Section(sections, "Threat databases").Lines;
        Assert.DoesNotContain(lines, line => line.Contains('\n') || line.Contains('\r'));
        Assert.Contains(lines, line => line.Contains("fr  sh", StringComparison.Ordinal));
        var service = Section(sections, "Sensor service").Lines;
        Assert.Equal("line one line two", service[^1]);
        Assert.DoesNotContain(service, line => line.Contains('\n') || line.Contains('\r'));
    }

    [Fact]
    public void Compose_NamesTheRulesThatCannotBeObserved()
    {
        var coverage = new AlertRuleCoverageSummary(35, 33, 1, 1, 0, Captured, [
            new AlertRuleCoverageEntry("Sysmon:1", "Microsoft-Windows-Sysmon/Operational", 1, "CannotFire", "Channel is not collected on this PC."),
        ]);
        var lines = Section(DiagnosticsReport.Compose(Inputs(Snapshot(1), coverage: coverage)), "What Downpour cannot see").Lines;
        Assert.Equal("1 blind and 0 degraded input(s); 0 can be fixed locally. Everything else is observing normally.", lines[0]);
        Assert.Contains("BLIND · Microsoft-Windows-Sysmon/Operational · Sysmon:1 · Channel is not collected on this PC.", lines);
        Assert.Contains("1 rule(s) matched nothing in the observation window while their inputs were readable.", lines);
    }

    [Fact]
    public void Compose_MakesNoBlindSpotClaimWithoutCoverage()
    {
        var lines = Section(DiagnosticsReport.Compose(Inputs()), "What Downpour cannot see").Lines;
        Assert.Contains("makes no claim", Assert.Single(lines));
    }

    [Fact]
    public void Compose_ReportsOnlyPagesThatMissTheRefreshBudget()
    {
        var routes = RefreshBudget.Evaluate([
            new RefreshSample("NetworkPage", TimeSpan.FromMilliseconds(1200)),
            new RefreshSample("NetworkPage", TimeSpan.FromMilliseconds(800)),
            new RefreshSample("HomePage", TimeSpan.FromMilliseconds(40)),
        ]);
        var lines = Section(DiagnosticsReport.Compose(Inputs(refreshes: routes)), "Refresh cost").Lines;
        Assert.Contains("1 of 2 measured page(s) refreshed slower than 250 ms; collection is not slowed by this report.", lines);
        Assert.Contains(lines, line => line.Contains("NetworkPage") && line.Contains("quiet factor x5", StringComparison.Ordinal));
        Assert.DoesNotContain(lines, line => line.Contains("HomePage", StringComparison.Ordinal));
    }

    [Fact]
    public void Compose_SaysWhenEveryMeasuredPageFitsItsBudgetOrNothingWasMeasured()
    {
        var routes = RefreshBudget.Evaluate([new RefreshSample("HomePage", TimeSpan.FromMilliseconds(40))]);
        Assert.Contains("inside its 250 ms budget", Section(DiagnosticsReport.Compose(Inputs(refreshes: routes)), "Refresh cost").Lines[0]);
        Assert.Contains("No page refresh has been measured", Section(DiagnosticsReport.Compose(Inputs()), "Refresh cost").Lines[0]);
    }

    [Fact]
    public void Build_RedactsPathsAndTokensBeforeTheFileIsWritten()
    {
        var inputs = Inputs(serviceHint: @"Logs are in C:\Users\alice\AppData\Local\DownpourNext\logs with key Auth-Key: abcdefghijklmnop");
        var text = DiagnosticsBundle.Render(DiagnosticsBundle.Build(DiagnosticsReport.Compose(inputs)), "0.1.44");
        Assert.DoesNotContain("alice", text);
        Assert.DoesNotContain("abcdefghijklmnop", text);
        Assert.Contains("%USERPROFILE%", text);
        Assert.Contains("[redacted header]", text);
        Assert.Contains("Nothing is uploaded", text);
    }
}
