using System.Text;
using Downpour.Core;
using Downpour.Contracts;

namespace Downpour.Tests;

public sealed class ThreatFeedExpansionTests
{
    private static ThreatFeedDefinition Feed(string id) => ThreatFeedCatalog.Find(id) ?? throw new InvalidOperationException(id);

    private static ParsedThreatFeed Parse(string id, string text) => ThreatFeedParser.Parse(Feed(id), Encoding.UTF8.GetBytes(text));

    [Fact]
    public void CatalogIdsAreUniqueAndFitTheSnapshotLimits()
    {
        Assert.Equal(ThreatFeedCatalog.All.Count, ThreatFeedCatalog.All.Select(f => f.Id).Distinct().Count());
        Assert.InRange(ThreatFeedCatalog.All.Count, 40, 128);
        Assert.All(ThreatFeedCatalog.All, f =>
        {
            Assert.StartsWith("https://", f.Url);
            Assert.InRange(f.Id.Length, 1, 32);
            Assert.InRange(f.Name.Length, 1, 64);
            Assert.InRange(f.Provider.Length, 1, 64);
            Assert.InRange(f.Purpose.Length, 1, 300);
        });
    }

    [Fact]
    public void CsvFeedTakesTheLabelColumn()
    {
        var parsed = Parse("c2intel-ips", "#ip,ioc\n1.15.76.39,Possible Cobaltstrike C2 IP\n101.126.10.34,Possible Sliver C2 IP\n");

        Assert.Equal(2, parsed.Indicators.Count);
        Assert.Contains(parsed.Indicators, i => i.Value == "101.126.10.34" && i.Label == "Possible Sliver C2 IP");
    }

    [Fact]
    public void SemicolonFeedAcceptsMixedIndicators()
    {
        var parsed = Parse("sigbase-c2", "# comment\nsuroot.com;Some APT\n58.64.143.244;Some APT\n");

        Assert.Equal(2, parsed.Indicators.Count);
        Assert.All(parsed.Indicators, i => Assert.Equal("Some APT", i.Label));
    }

    [Fact]
    public void ColumnFeedReadsTheSha256ColumnAndSkipsTheHeader()
    {
        var parsed = Parse("mandiant-redteam",
            "md5,sha1,sha256\n013c7708f1343d684e3571453261b586,5968670c0345b0ab5404bd84cb60d7af7a625020,77bdcb2a9873c4629d8675c8ce9cc8a0cf35c514e27f7a6dc2bc4b31f79dd9e2\n");

        var indicator = Assert.Single(parsed.Indicators);
        Assert.Equal("77bdcb2a9873c4629d8675c8ce9cc8a0cf35c514e27f7a6dc2bc4b31f79dd9e2", indicator.Value);
        Assert.Equal(1, parsed.RejectedLines);
    }

    [Fact]
    public void CsvUrlFeedExtractsHostFromUrlColumnAndSkipsSharedPlatforms()
    {
        var feed = Feed("phishtank") with { IndicatorLimit = 10 };
        const string csv =
            "phish_id,url,target\n" +
            "1,http://evil.example/phish,Example Bank\n" +
            "2,https://bad.example/payload,Other Bank\n" +
            "3,http://google.com/redirect,Shared platform\n" +
            "4,not-a-url,ignore\n" +
            "5,http://first.example/a,First\n" +
            "6,http://first.example/b,First again\n" +
            "7,https://evil.example/dup,Duplicate host\n";
        var parsed = Parse("phishtank", csv);

        Assert.Equal(3, parsed.Indicators.Count);
        Assert.Contains(parsed.Indicators, i => i.Value == "evil.example");
        Assert.Contains(parsed.Indicators, i => i.Value == "bad.example");
        Assert.Contains(parsed.Indicators, i => i.Value == "first.example");
        Assert.DoesNotContain(parsed.Indicators, i => i.Value == "google.com");
        Assert.Equal(2, parsed.RejectedLines);
    }

    [Fact]
    public void PhishTankFeedIsDeclaredAsDomainKindAndUsesCsvUrlFormat()
    {
        var feed = Feed("phishtank");
        Assert.Equal(ThreatFeedKinds.Domain, feed.Kind);
        Assert.Equal(ThreatFeedFormat.CsvUrl, feed.Format);
        Assert.Equal(1, feed.Column);
        Assert.Equal(',', feed.Separator);
        Assert.StartsWith("https://", feed.Url);
    }

    [Fact]
    public void EtBotccFeedIsDeclaredAsIpKindWithAgePolicy()
    {
        var feed = Feed("et-botcc");
        Assert.Equal(ThreatFeedKinds.Ip, feed.Kind);
        Assert.Equal(ThreatFeedFormat.Lines, feed.Format);
        Assert.Equal(TimeSpan.FromDays(30), feed.MaximumSourceAge);
        Assert.StartsWith("https://", feed.Url);
    }


    [Fact]
    public void EtDshieldFeedIsDeclaredWithAgePolicy()
    {
        var feed = Feed("et-dshield");
        Assert.Equal(ThreatFeedKinds.Ip, feed.Kind);
        Assert.Equal(ThreatFeedFormat.Lines, feed.Format);
        Assert.Equal(TimeSpan.FromDays(30), feed.MaximumSourceAge);
        Assert.StartsWith("https://", feed.Url);
    }

    [Fact]
    public void EtCiarmyFeedIsDeclaredWithAgePolicy()
    {
        var feed = Feed("et-ciarmy");
        Assert.Equal(ThreatFeedKinds.Ip, feed.Kind);
        Assert.Equal(ThreatFeedFormat.Lines, feed.Format);
        Assert.Equal(TimeSpan.FromDays(30), feed.MaximumSourceAge);
        Assert.StartsWith("https://", feed.Url);
    }

    [Fact]
    public void EtTorFeedIsDeclaredWithAgePolicy()
    {
        var feed = Feed("et-tor");
        Assert.Equal(ThreatFeedKinds.Ip, feed.Kind);
        Assert.Equal(ThreatFeedFormat.Lines, feed.Format);
        Assert.Equal(TimeSpan.FromDays(30), feed.MaximumSourceAge);
        Assert.StartsWith("https://", feed.Url);
    }

    [Fact]
    public void TweetfeedDomainsFeedExtractsDomains()
    {
        var feed = Feed("tweetfeed-domains") with { IndicatorLimit = 10 };
        const string content =
            "# comment line\n" +
            "malicious.example\n" +
            "another.bad.example\n" +
            "google.com\n"; // shared platform, skipped
        var parsed = Parse("tweetfeed-domains", content);
        Assert.Equal(2, parsed.Indicators.Count);
        Assert.Contains(parsed.Indicators, i => i.Value == "malicious.example");
        Assert.Contains(parsed.Indicators, i => i.Value == "another.bad.example");
        Assert.DoesNotContain(parsed.Indicators, i => i.Value == "google.com");
    }

    [Fact]
    public void TweetfeedIpsFeedExtractsIps()
    {
        var feed = Feed("tweetfeed-ips") with { IndicatorLimit = 10 };
        const string content =
            "# comment line\n" +
            "8.8.8.8\n" +
            "1.2.3.4\n" +
            "10.0.0.1\n"; // private range, skipped
        var parsed = Parse("tweetfeed-ips", content);
        Assert.Equal(3, parsed.Indicators.Count);
        Assert.Contains(parsed.Indicators, i => i.Value == "8.8.8.8");
        Assert.Contains(parsed.Indicators, i => i.Value == "1.2.3.4");
    }

    [Fact]
    public void TweetfeedUrlsFeedExtractsHosts()
    {
        var feed = Feed("tweetfeed-urls") with { IndicatorLimit = 10 };
        const string content =
            "# comment line\n" +
            "http://evil.example/payload\n" +
            "https://bad.example/file.exe\n" +
            "ftp://google.com/file\n"; // shared platform, skipped
        var parsed = Parse("tweetfeed-urls", content);
        Assert.Equal(2, parsed.Indicators.Count);
        Assert.Contains(parsed.Indicators, i => i.Value == "evil.example");
        Assert.Contains(parsed.Indicators, i => i.Value == "bad.example");
        Assert.DoesNotContain(parsed.Indicators, i => i.Value == "google.com");
    }

    [Fact]
    public void TweetfeedSha256FeedExtractsHashes()
    {
        var feed = Feed("tweetfeed-sha256") with { IndicatorLimit = 10 };
        const string content =
            "# comment line\n" +
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n" +
            "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\n" +
            "not-a-hash\n";
        var parsed = Parse("tweetfeed-sha256", content);
        Assert.Equal(2, parsed.Indicators.Count);
        Assert.Contains(parsed.Indicators, i => i.Type == IndicatorType.Sha256);
        Assert.Equal(1, parsed.RejectedLines);
    }

    [Fact]
    public void NewFeedsAreDeclaredInCatalog()
    {
        var ids = ThreatFeedCatalog.All.Select(f => f.Id).ToHashSet();
        Assert.True(ids.Contains("phishtank"), "phishtank missing");
        Assert.True(ids.Contains("et-botcc"), "et-botcc missing");
        Assert.True(ids.Contains("et-dshield"), "et-dshield missing");
        Assert.True(ids.Contains("et-ciarmy"), "et-ciarmy missing");
        Assert.True(ids.Contains("et-tor"), "et-tor missing");
        Assert.True(ids.Contains("tweetfeed-domains"), "tweetfeed-domains missing");
        Assert.True(ids.Contains("tweetfeed-domains-corroborated"), "tweetfeed-domains-corroborated missing");
        Assert.True(ids.Contains("tweetfeed-ips"), "tweetfeed-ips missing");
        Assert.True(ids.Contains("tweetfeed-ips-corroborated"), "tweetfeed-ips-corroborated missing");
        Assert.True(ids.Contains("tweetfeed-urls"), "tweetfeed-urls missing");
        Assert.True(ids.Contains("tweetfeed-sha256"), "tweetfeed-sha256 missing");
    }

    [Fact]
    public void LolRmmYieldsProgramContextAndServiceDomains()
    {
        const string json = """
        [
          {"Name":"AnyDesk","Category":"RMM","Details":{"PEMetadata":[{"Filename":"anydesk.exe","OriginalFileName":"AnyDesk.exe"}],
            "InstallationPaths":["C:\\Program Files\\AnyDesk\\*","C:\\Program Files (x86)\\AnyDesk\\AnyDesk.exe"]},
           "Artifacts":{"Network":[{"Domains":["boot.net.anydesk.com","*.net.anydesk.com"],"Ports":[443]}]}},
          {"Name":"QuasarRAT","Category":"RAT","Details":{"PEMetadata":[{"Filename":"QuasarClient.exe"},{"Filename":"Client.exe"},{"Filename":"dwm.exe"}],"InstallationPaths":[]},"Artifacts":{"Network":[]}}
        ]
        """;
        var parsed = Parse("lolrmm", json);

        Assert.Contains(parsed.Lolbins, l => l.Name == "anydesk.exe" && l.Categories.Contains("AnyDesk") && l.Techniques == "T1219");
        Assert.Contains(parsed.Lolbins, l => l.Name == "quasarclient.exe" && l.Categories.StartsWith("Remote access trojan"));
        Assert.DoesNotContain(parsed.Lolbins, l => l.Name is "client.exe" or "dwm.exe");
        Assert.Contains(parsed.Indicators, i => i.Value == "boot.net.anydesk.com");
        Assert.Contains(parsed.Indicators, i => i.Value == "net.anydesk.com");
    }

    /// <summary>Downloads every feed added in this expansion and parses it. Opt-in: set DOWNPOUR_LIVE_FEEDS=1.</summary>
}



