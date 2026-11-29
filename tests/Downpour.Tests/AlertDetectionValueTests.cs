using Downpour.Contracts;
using Downpour.Core;
using Downpour.Service;

namespace Downpour.Tests;

public sealed class AlertDetectionValueTests
{
    [Fact]
    public async Task VerifiedAlertBecomesAReviewedThreatButStaysInsufficient()
    {
        using var database = new SecurityAlertRepositoryTests.TemporaryAlertDatabase();
        var repository = new SecurityAlertRepository(database.Path);
        await repository.InitializeAsync();
        var now = DateTimeOffset.UtcNow;
        var observation = SecurityEventProvider.CreateObservation("System", "Service Control Manager", 7045, 501, now)!;
        await repository.IngestAsync(new SecurityEventSnapshot(1, now, [observation], 7, []));
        var alert = Assert.Single((await repository.ReadSnapshotAsync()).Alerts);
        Assert.Equal("verified", (await repository.ChangeStateAsync(
            new AlertStateChangeRequest(1, Guid.NewGuid(), alert.AlertId, "Open", "Verify"))).ResultCode);

        var detected = Assert.IsType<AlertDetectionValueSummary>((await repository.ReadSnapshotAsync()).DetectionValue);
        Assert.Equal(1, detected.ReviewedAlerts);
        Assert.Equal(0, detected.RulesWithEnoughReviews);
        var rule = Assert.Single(detected.Rules);
        Assert.Equal("System:7045", rule.RuleKey);
        Assert.Equal(1, rule.Reviewed);
        Assert.Equal(1, rule.Threats);
        Assert.Equal(0, rule.FalsePositives);
        Assert.Equal(100, rule.PrecisionPercent);
        Assert.Equal("insufficient-evidence", rule.Verdict);
    }

    [Fact]
    public async Task UnreviewedAlertsAreNotCounted()
    {
        using var database = new SecurityAlertRepositoryTests.TemporaryAlertDatabase();
        var repository = new SecurityAlertRepository(database.Path);
        await repository.InitializeAsync();
        var now = DateTimeOffset.UtcNow;
        var observation = SecurityEventProvider.CreateObservation("System", "Service Control Manager", 7045, 502, now)!;
        await repository.IngestAsync(new SecurityEventSnapshot(1, now, [observation], 7, []));

        var detected = Assert.IsType<AlertDetectionValueSummary>((await repository.ReadSnapshotAsync()).DetectionValue);
        Assert.Equal(0, detected.ReviewedAlerts);
        Assert.Empty(detected.Rules);
        Assert.Equal(0, detected.RulesWithEnoughReviews);
    }

    [Fact]
    public async Task ClientRejectsARuleWhoseOutcomesDoNotAddUp()
    {
        using var database = new SecurityAlertRepositoryTests.TemporaryAlertDatabase();
        var repository = new SecurityAlertRepository(database.Path);
        await repository.InitializeAsync();
        var now = DateTimeOffset.UtcNow;
        var observation = SecurityEventProvider.CreateObservation("System", "Service Control Manager", 7045, 503, now)!;
        await repository.IngestAsync(new SecurityEventSnapshot(1, now, [observation], 7, []));
        var alert = Assert.Single((await repository.ReadSnapshotAsync()).Alerts);
        await repository.ChangeStateAsync(new AlertStateChangeRequest(1, Guid.NewGuid(), alert.AlertId, "Open", "Verify"));

        var snapshot = await repository.ReadSnapshotAsync();
        Assert.True(SecurityAlertClient.IsValidSnapshot(snapshot));

        var detected = Assert.IsType<AlertDetectionValueSummary>(snapshot.DetectionValue);
        Assert.False(SecurityAlertClient.IsValidSnapshot(snapshot with
        {
            DetectionValue = detected with { Rules = [detected.Rules[0] with { Threats = 2 }] },
        }));
        Assert.False(SecurityAlertClient.IsValidSnapshot(snapshot with
        {
            DetectionValue = detected with { RulesWithEnoughReviews = 2 },
        }));
        Assert.False(SecurityAlertClient.IsValidSnapshot(snapshot with
        {
            DetectionValue = detected with { Rules = [detected.Rules[0] with { Verdict = "trusted" }] },
        }));
    }
}
