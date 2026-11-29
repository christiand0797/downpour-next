using Downpour.Contracts;
using Downpour.Core;
using Downpour.Service;
using Microsoft.Data.Sqlite;

namespace Downpour.Tests;

public sealed class AlertOperationsSummaryTests
{
    [Fact]
    public async Task SnapshotReportsOpenWorkAndAcknowledgementLatency()
    {
        using var database = new SecurityAlertRepositoryTests.TemporaryAlertDatabase();
        var repository = new SecurityAlertRepository(database.Path);
        await repository.InitializeAsync();
        var now = DateTimeOffset.UtcNow;
        var acknowledged = SecurityEventProvider.CreateObservation("System", "Service Control Manager", 7045, 301, now.AddHours(-2))!;
        var open = SecurityEventProvider.CreateObservation("Security", "Microsoft-Windows-Security-Auditing", 4697, 302, now.AddHours(-1))!;
        await repository.IngestAsync(new SecurityEventSnapshot(1, now, [acknowledged, open], 7, []));

        // First sighting is the snapshot's capture time, so an alert seen two hours ago is simulated by moving it back.
        await BackdateFirstSeenAsync(database.Path, "System:7045", now.AddHours(-2));
        await BackdateFirstSeenAsync(database.Path, "Security:4697", now.AddHours(-1));

        var ingested = await repository.ReadSnapshotAsync();
        Assert.Equal(2, ingested.Alerts.Count);
        var target = ingested.Alerts.Single(alert => alert.EventId == 7045);
        Assert.Equal("updated", (await repository.ChangeStateAsync(
            new AlertStateChangeRequest(1, Guid.NewGuid(), target.AlertId, "Open", "Acknowledged"))).ResultCode);

        var operations = Assert.IsType<AlertOperationsSummary>((await repository.ReadSnapshotAsync()).Operations);
        Assert.Equal(2, operations.Sampled);
        Assert.Equal(1, operations.Open);
        Assert.Equal(1, operations.Acknowledged);
        Assert.InRange(operations.MedianAcknowledgeSeconds!.Value, 7_100, 7_400);
        Assert.InRange(operations.P95OpenAgeSeconds!.Value, 3_500, 3_700);
        Assert.Equal(2, operations.Noisiest.Count);
        Assert.Contains(operations.Noisiest, volume => volume.RuleKey == "System:7045");
    }

    [Fact]
    public async Task EmptyStoreReportsNoLatencyInsteadOfZero()
    {
        using var database = new SecurityAlertRepositoryTests.TemporaryAlertDatabase();
        var repository = new SecurityAlertRepository(database.Path);
        await repository.InitializeAsync();
        var operations = Assert.IsType<AlertOperationsSummary>((await repository.ReadSnapshotAsync()).Operations);
        Assert.Equal(0, operations.Sampled);
        Assert.Null(operations.MedianAcknowledgeSeconds);
        Assert.Null(operations.P95OpenAgeSeconds);
        Assert.Empty(operations.Noisiest);
    }

    [Fact]
    public async Task ClientAcceptsAStoredSnapshotAndRejectsImpossibleCounts()
    {
        using var database = new SecurityAlertRepositoryTests.TemporaryAlertDatabase();
        var repository = new SecurityAlertRepository(database.Path);
        await repository.InitializeAsync();
        var now = DateTimeOffset.UtcNow;
        var observation = SecurityEventProvider.CreateObservation("System", "Service Control Manager", 7045, 401, now)!;
        await repository.IngestAsync(new SecurityEventSnapshot(1, now, [observation], 7, []));

        var snapshot = await repository.ReadSnapshotAsync();
        Assert.True(SecurityAlertClient.IsValidSnapshot(snapshot));

        var operations = Assert.IsType<AlertOperationsSummary>(snapshot.Operations);
        Assert.False(SecurityAlertClient.IsValidSnapshot(snapshot with
        {
            Operations = operations with { Open = operations.Sampled + 1 },
        }));
        Assert.False(SecurityAlertClient.IsValidSnapshot(snapshot with
        {
            Operations = operations with { MedianAcknowledgeSeconds = -1 },
        }));
        Assert.False(SecurityAlertClient.IsValidSnapshot(snapshot with
        {
            Operations = operations with { Noisiest = [new AlertRuleVolume("System:7045", 0)] },
        }));
        Assert.False(SecurityAlertClient.IsValidSnapshot(snapshot with
        {
            Operations = operations with { Sampled = 2_001 },
        }));
    }

    private static async Task BackdateFirstSeenAsync(string path, string ruleKey, DateTimeOffset seenUtc)
    {
        await using var connection = new SqliteConnection($"Data Source={path};Pooling=False");
        await connection.OpenAsync();
        await using var command = connection.CreateCommand();
        command.CommandText = "UPDATE alerts SET first_seen_utc=$seen WHERE log_name || ':' || event_id=$key;";
        command.Parameters.AddWithValue("$seen", seenUtc.ToUniversalTime().ToString("O"));
        command.Parameters.AddWithValue("$key", ruleKey);
        Assert.Equal(1, await command.ExecuteNonQueryAsync());
    }
}
