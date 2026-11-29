using Downpour.Core;

namespace Downpour.Tests;

public sealed class ChangeLedgerStoreTests : IDisposable
{
    private readonly string _directory = Path.Combine(Path.GetTempPath(), "downpour-ledger-" + Guid.NewGuid().ToString("N"));

    public void Dispose()
    {
        try { Directory.Delete(_directory, true); } catch (IOException) { } catch (UnauthorizedAccessException) { }
    }

    [Fact]
    public async Task AppendedChangesSurviveReopen()
    {
        var path = Path.Combine(_directory, "state", "change-ledger.v1.json");
        var store = ChangeLedgerStore.Open(path);
        Assert.Null(store.LoadProblem);
        var at = new DateTimeOffset(2026, 11, 29, 12, 0, 0, TimeSpan.Zero);
        var changes = new[]
        {
            new LocalChange(LocalChangeArea.Autorun, "Run|HKCU|Updater", "label", LocalChangeKind.Added),
            new LocalChange(LocalChangeArea.ScheduledTask, "Task|\\Evil", "label", LocalChangeKind.Removed),
        };

        var write = await store.AppendAsync(changes, at);

        Assert.True(write.Persisted);
        Assert.Equal(2, write.Added);
        var reopened = ChangeLedgerStore.Open(path);
        Assert.Null(reopened.LoadProblem);
        Assert.Equal(2, reopened.Count);
        Assert.Equal(2, reopened.Since(at - TimeSpan.FromHours(1)).Count);
    }

    [Fact]
    public async Task TheSameChangeRepeatingWithinAnHourIsRecordedOnce()
    {
        var store = ChangeLedgerStore.Open(Path.Combine(_directory, "change-ledger.v1.json"));
        var at = new DateTimeOffset(2026, 11, 29, 12, 0, 0, TimeSpan.Zero);
        var change = new LocalChange(LocalChangeArea.Autorun, "Run|HKCU|Updater", "", LocalChangeKind.Added);

        await store.AppendAsync([change], at);
        var second = await store.AppendAsync([change], at + TimeSpan.FromMinutes(10));

        Assert.Equal(0, second.Added);
        Assert.Equal(1, store.Count);
    }

    [Fact]
    public async Task CorruptHistoryStartsEmptyAndSaysWhy()
    {
        var path = Path.Combine(_directory, "change-ledger.v1.json");
        Directory.CreateDirectory(_directory);
        await File.WriteAllTextAsync(path, "{\"entries\": [ this is not json");

        var store = ChangeLedgerStore.Open(path);
        Assert.NotNull(store.LoadProblem);
        Assert.Equal(0, store.Count);

        var write = await store.AppendAsync(
            [new LocalChange(LocalChangeArea.Autorun, "Run|HKCU|A", "", LocalChangeKind.Added)],
            DateTimeOffset.UtcNow);
        Assert.True(write.Persisted);
        Assert.Equal(1, ChangeLedgerStore.Open(path).Count);
    }

    [Fact]
    public async Task AFailedSaveIsReportedAndLeavesTheScanUsable()
    {
        Directory.CreateDirectory(_directory);
        var blocker = Path.Combine(_directory, "blocker");
        await File.WriteAllTextAsync(blocker, "not a directory");
        var store = ChangeLedgerStore.Open(Path.Combine(blocker, "change-ledger.v1.json"));

        var write = await store.AppendAsync(
            [new LocalChange(LocalChangeArea.Autorun, "Run|HKCU|A", "", LocalChangeKind.Added)],
            DateTimeOffset.UtcNow);

        Assert.False(write.Persisted);
        Assert.Equal(0, write.Added);
    }
}
