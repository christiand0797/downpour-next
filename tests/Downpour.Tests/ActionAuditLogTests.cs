using System.Security.Cryptography;
using System.Text;
using Downpour.Service;

namespace Downpour.Tests;

public sealed class ActionAuditLogTests : IDisposable
{
    private readonly string _folder = Directory.CreateTempSubdirectory("dp-action-audit-").FullName;

    public void Dispose()
    {
        try { Directory.Delete(_folder, recursive: true); } catch (IOException) { } catch (UnauthorizedAccessException) { }
    }

    [Fact]
    public void IntentAndResultFormAnIntactChain()
    {
        var log = new ActionAuditLog(Path.Combine(_folder, "audit.jsonl"));

        Assert.True(log.TryRecordIntent("quarantine", null, "suspect.exe", out var problem), problem);
        log.Record("quarantine", "quarantined", "obj-1", "suspect.exe");

        var verification = log.Verify();
        Assert.True(verification.Intact, verification.Message);
        Assert.Equal(2, verification.Chained);
        var lines = log.ReadRecent(2);
        Assert.Contains("\"requested\"", lines[0]);
        Assert.Contains("\"quarantined\"", lines[1]);
    }

    [Fact]
    public async Task HeldMutexRefusesBothIntentAndResult()
    {
        var path = Path.Combine(_folder, "audit.jsonl");
        var log = new ActionAuditLog(path, TimeSpan.FromMilliseconds(100));
        using var held = new ManualResetEventSlim();
        using var release = new ManualResetEventSlim();
        var holder = Task.Run(() =>
        {
            using var mutex = new Mutex(false, MutexName(path));
            mutex.WaitOne();
            held.Set();
            release.Wait();
            mutex.ReleaseMutex();
        });
        Assert.True(held.Wait(TimeSpan.FromSeconds(5)), "The audit mutex holder did not start.");
        try
        {
            Assert.Throws<ActionAuditUnavailableException>(() => log.Record("quarantine", "quarantined", null, null));
            Assert.False(log.TryRecordIntent("quarantine", null, null, out var problem));
            Assert.Contains("lock", problem, StringComparison.OrdinalIgnoreCase);
        }
        finally
        {
            release.Set();
            await holder.WaitAsync(TimeSpan.FromSeconds(5));
        }
    }

    [Fact]
    public void UnwritablePathRefusesBothIntentAndResult()
    {
        var blocker = Path.Combine(_folder, "blocker");
        File.WriteAllText(blocker, "not a directory");
        var log = new ActionAuditLog(Path.Combine(blocker, "audit.jsonl"));

        Assert.Throws<ActionAuditUnavailableException>(() => log.Record("firewall", "blocked", null, null));
        Assert.False(log.TryRecordIntent("firewall", null, null, out var problem));
        Assert.False(string.IsNullOrWhiteSpace(problem));
    }

    private static string MutexName(string path) =>
        @"Local\DownpourNext.ActionAudit." +
        Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(Path.GetFullPath(path).ToUpperInvariant())))[..16];
}
