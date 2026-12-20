using System.Net;
using System.Security.Cryptography;
using System.Text;
using Downpour.Contracts;
using Downpour.Core;
using Downpour.Service;
using Microsoft.Extensions.Logging.Abstractions;

namespace Downpour.Tests;

public sealed class AutoStartFingerprintTests : IDisposable
{
    private readonly string _folder = Directory.CreateTempSubdirectory("dp-autostart-").FullName;

    public void Dispose()
    {
        try { Directory.Delete(_folder, true); } catch (IOException) { }
    }

    private ThreatDatabaseService Service(SecurityAlertRepository? alerts = null, ThreatFeedCache? cache = null, AutoStartInventory? autoStarts = null) => new(
        alerts ?? new SecurityAlertRepository(Path.Combine(_folder, "alerts.db")),
        new SensorSettingsStore(Path.Combine(_folder, "settings.json")),
        new DnsInventoryProvider(Path.Combine(_folder, "dns.json")),
        new DriverInventoryProvider(),
        NullLogger<ThreatDatabaseService>.Instance,
        cache ?? new ThreatFeedCache(Path.Combine(_folder, "cache")),
        new ThreatFeedDownloader(new HttpClient(new OfflineHandler())),
        "Downpour.Test.AutoStart." + Guid.NewGuid().ToString("N"),
        autoStarts: autoStarts);

    private sealed class FakeAutoStarts(params AutoStartEntry[] entries) : AutoStartInventory
    {
        public override IReadOnlyList<AutoStartEntry> Capture() => entries;
    }

    private sealed class OfflineHandler : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) =>
            Task.FromResult(new HttpResponseMessage(HttpStatusCode.ServiceUnavailable) { RequestMessage = request });
    }

    private static ThreatIndex IndexWithSha256(string sha256)
    {
        var feed = ThreatFeedCatalog.Find("tweetfeed-sha256")!;
        var parsed = ThreatFeedParser.Parse(feed, Encoding.UTF8.GetBytes(sha256 + "\n"));
        return ThreatIndex.Build([(feed, parsed)]);
    }

    private static string Sha256(string path) => Convert.ToHexStringLower(SHA256.HashData(File.ReadAllBytes(path)));

    [Fact]
    public void ListedAutoStartFileIsMatchedWithoutBeingARunningProcess()
    {
        var file = Path.Combine(_folder, "startup-sample.exe");
        File.WriteAllText(file, "not a real executable");
        using var service = Service();

        var (matches, hashed) = service.MatchAutoStartFiles(
            [new AutoStartEntry(@"HKCU\Software\Microsoft\Windows\CurrentVersion\Run", "Sample", file)],
            DateTimeOffset.UtcNow, IndexWithSha256(Sha256(file)), new HashSet<string>(StringComparer.OrdinalIgnoreCase), default);

        var match = Assert.Single(matches);
        Assert.Equal(1, hashed);
        Assert.Equal(ThreatMatchPlaces.AutoStart, match.Where);
        Assert.Equal("tweetfeed-sha256", match.FeedId);
        Assert.Equal(ThreatVerdicts.Confirmed, match.Verdict);
        Assert.Equal("CRITICAL", match.Severity);
        Assert.Contains(@"HKCU\Software\Microsoft\Windows\CurrentVersion\Run", match.Subject);
        Assert.Contains(match.Reasons!, r => r.Contains("auto-start entry"));
    }

    [Fact]
    public void AutoStartMatchingSkipsRunningFilesWindowsFolderAndMissingFiles()
    {
        var file = Path.Combine(_folder, "dup.exe");
        File.WriteAllText(file, "x");
        var windowsFile = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "notepad.exe");
        using var service = Service();

        var (matches, hashed) = service.MatchAutoStartFiles(
        [
            new AutoStartEntry("Run", "dup", file),
            new AutoStartEntry("Service", "notepad", windowsFile),
            new AutoStartEntry("Run", "missing", Path.Combine(_folder, "missing.exe")),
        ], DateTimeOffset.UtcNow, IndexWithSha256(Sha256(file)), new HashSet<string>([file], StringComparer.OrdinalIgnoreCase), default);

        Assert.Empty(matches);
        Assert.Equal(0, hashed);
    }

    [Fact]
    public void SignedAutoStartHashMatchIsLikelyNotConfirmed()
    {
        var hit = (ThreatFeedCatalog.Find("threatview-sha")!, "Listed malware SHA fingerprint");
        var result = ThreatVerdictEngine.Assess(new ThreatEvidence(ThreatMatchPlaces.AutoStart, "hash", [hit], "a.exe",
            @"C:\Users\me\AppData\Roaming\a.exe", Signed: true, Signer: "Example Publisher"));

        Assert.Equal(ThreatVerdicts.Likely, result.Verdict);
        Assert.Equal("HIGH", result.Severity);
        Assert.Contains(result.Reasons, r => r.Contains("auto-start entry") && r.Contains("validly signed"));
    }

    [Fact]
    public void InventoryIsBoundedAndReturnsOnlyExistingQualifiedPaths()
    {
        var entries = new AutoStartInventory().Capture();

        Assert.InRange(entries.Count, 0, AutoStartInventory.MaximumEntries);
        Assert.All(entries, e =>
        {
            Assert.True(Path.IsPathFullyQualified(e.Path));
            Assert.True(File.Exists(e.Path));
            Assert.False(string.IsNullOrWhiteSpace(e.Name));
            Assert.False(string.IsNullOrWhiteSpace(e.Location));
            Assert.DoesNotContain(e.Location, char.IsControl);
        });
        Assert.Equal(entries.Select(e => e.Path.ToLowerInvariant()).Distinct().Count(), entries.Count);
    }

    [Fact]
    public async Task SweepFingerprintsAutoStartEntriesAndStoresAnAlert()
    {
        var file = Path.Combine(_folder, "autostart-hit.exe");
        File.WriteAllText(file, "auto-start fixture");
        var hash = Sha256(file);
        var cache = new ThreatFeedCache(Path.Combine(_folder, "cache"));
        cache.Write(ThreatFeedCatalog.Find("tweetfeed-sha256")!, Encoding.UTF8.GetBytes(hash + "\n"), DateTimeOffset.UtcNow);
        var alerts = new SecurityAlertRepository(Path.Combine(_folder, "alerts.db"));
        await alerts.InitializeAsync();
        var autoStarts = new FakeAutoStarts(new AutoStartEntry(@"HKCU\Software\Microsoft\Windows\CurrentVersion\Run", "Fixture", file));
        using var service = Service(alerts, cache, autoStarts);

        service.LoadCaches();
        await service.SweepAsync(default);

        var snapshot = service.Snapshot();
        Assert.True(snapshot.Coverage.AutoStartFilesHashed >= 1);
        var match = Assert.Single(snapshot.Matches, m => m.Where == ThreatMatchPlaces.AutoStart && m.Indicator == hash);
        Assert.Equal("tweetfeed-sha256", match.FeedId);
        Assert.Contains("autostart-hit.exe", match.Subject);
        var expected = SecurityFindingMapper.Identity(SecurityFindingMapper.Create(SecurityFindingCatalog.ThreatDatabase,
            ThreatMatchPlaces.AutoStart, match.Severity, match.Technique, "", $"{match.FeedId.Split(',')[0]}:{hash}"));
        var alert = Assert.Single((await alerts.ReadSnapshotAsync()).Alerts, a => a.Provider == expected);
        Assert.Equal("Downpour/ThreatDatabase", alert.LogName);
        Assert.Contains("autostart-hit.exe", alert.Title);
        Assert.Equal("CRITICAL", alert.Severity);
    }

    [Fact]
    public void CoverageCarriesAndValidatesTheAutoStartCount()
    {
        using var service = Service();
        var snapshot = service.Snapshot();

        Assert.Equal(0, snapshot.Coverage.AutoStartFilesHashed);
        Assert.True(ThreatDatabaseClient.IsValid(snapshot));
        Assert.True(ThreatDatabaseClient.IsValid(snapshot with { Coverage = snapshot.Coverage with { AutoStartFilesHashed = 3 } }));
        Assert.False(ThreatDatabaseClient.IsValid(snapshot with { Coverage = snapshot.Coverage with { AutoStartFilesHashed = -1 } }));
    }
}
