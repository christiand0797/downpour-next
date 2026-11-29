using Downpour.Contracts;
using Downpour.Core;

namespace Downpour.Tests;

public sealed class AlertBlindSpotsTests
{
    private static AlertRuleCoverageSummary Coverage(params AlertRuleCoverageEntry[] entries) =>
        new(35, entries.Count(entry => entry.State == "CanFire"),
            entries.Count(entry => entry.State == "CannotFire"),
            entries.Count(entry => entry.State == "Silent"),
            entries.Count(entry => entry.State == "Unknown"),
            new DateTimeOffset(2026, 11, 20, 0, 0, 0, TimeSpan.Zero), entries);

    private static AlertRuleCoverageEntry Entry(string id, string channel, string state, string reason = "reason") =>
        new(id, channel, 4624, state, reason);

    [Fact]
    public void FromCoverage_RanksBlindBeforeDegraded()
    {
        var checks = AlertBlindSpots.FromCoverage(Coverage(
            Entry("Security:4688", "Security", "Unknown", "Fields unknown."),
            Entry("Sysmon:1", "Microsoft-Windows-Sysmon/Operational", "CannotFire", "Channel is not collected on this PC.")));
        Assert.Equal(2, checks.Count);
        Assert.Equal(SensorReadiness.Blind, checks[0].State);
        Assert.Equal("Sysmon:1", checks[0].Id);
        Assert.Equal(SensorReadiness.Degraded, checks[1].State);
    }

    [Fact]
    public void FromCoverage_DoesNotCallAQuietRuleABlindSpot()
    {
        var checks = AlertBlindSpots.FromCoverage(Coverage(
            Entry("Security:4625", "Security", "Silent", "No match in the last 30 days."),
            Entry("Security:7045", "Security", "CanFire", "Fired 3 time(s).")));
        Assert.Empty(checks);
    }

    [Fact]
    public void FromCoverage_KeepsTheChannelAndTheReason()
    {
        var check = Assert.Single(AlertBlindSpots.FromCoverage(Coverage(
            Entry("Security:4697", "Security", "CannotFire", "Missing field(s) on Security: ServiceName."))));
        Assert.Equal("Security", check.Area);
        Assert.Equal("Missing field(s) on Security: ServiceName.", check.Detail);
        Assert.Null(check.Remedy);
    }

    [Fact]
    public void FromCoverage_MakesNoClaimWithoutCoverage()
    {
        Assert.Empty(AlertBlindSpots.FromCoverage(null));
        Assert.Empty(AlertBlindSpots.FromCoverage(Coverage()));
    }

    [Fact]
    public void FromCoverage_SkipsEntriesWithoutARuleOrChannel()
    {
        var checks = AlertBlindSpots.FromCoverage(Coverage(
            Entry("", "Security", "CannotFire"),
            Entry("Security:4688", "", "CannotFire"),
            Entry("Security:4689", "Security", "CannotFire")));
        Assert.Equal("Security:4689", Assert.Single(checks).Id);
    }

    [Fact]
    public void FromCoverage_CannotLetAControlCharacterReachTheBundle()
    {
        var check = Assert.Single(AlertBlindSpots.FromCoverage(Coverage(
            Entry("Security:4688", "Security\r\n[Application]", "CannotFire", "Channel\nis not collected."))));
        Assert.DoesNotContain('\n', check.Area);
        Assert.DoesNotContain('\r', check.Area);
        Assert.DoesNotContain('\n', check.Detail);
    }

    [Fact]
    public void FromCoverage_IsBounded()
    {
        var entries = Enumerable.Range(0, 40).Select(i => Entry($"Security:{i}", "Security", "CannotFire")).ToArray();
        Assert.Equal(AlertBlindSpots.Maximum, AlertBlindSpots.FromCoverage(Coverage(entries)).Count);
    }
}
