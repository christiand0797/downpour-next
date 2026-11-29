using System.Security.Cryptography;
using System.Text;
using Downpour.Scanner;

namespace Downpour.Tests;

public sealed class YaraRuleIntegrityTests : IDisposable
{
    private readonly string _root = Path.Combine(Path.GetTempPath(), "DownpourRuleIntegrity", Guid.NewGuid().ToString("N"));

    public YaraRuleIntegrityTests() => Directory.CreateDirectory(Path.Combine(_root, "yara_rules"));

    public void Dispose()
    {
        try { Directory.Delete(_root, true); } catch (IOException) { }
    }

    private void WriteRule(string name, string content) => File.WriteAllText(Path.Combine(_root, "yara_rules", name), content);

    private void WriteManifestRaw(string content) => File.WriteAllText(Path.Combine(_root, RuleIntegrity.ManifestFileName), content);

    private static string Hash(string content) => Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(content)));

    [Fact]
    public void BundledManifestMatchesBundledRules()
    {
        var report = RuleIntegrity.Verify(AppContext.BaseDirectory);
        Assert.True(report.IsIntact, report.Describe());
    }

    [Fact]
    public void MatchingRuleAndManifestAreIntact()
    {
        var rule = "rule a { condition: true }";
        WriteRule("a.yar", rule);
        WriteManifestRaw($"{Hash(rule)} *yara_rules/a.yar\n");
        Assert.True(RuleIntegrity.Verify(_root).IsIntact);
    }

    [Fact]
    public void ChangedRuleFileIsNamedAndRefused()
    {
        var rule = "rule a { condition: true }";
        WriteRule("a.yar", rule);
        WriteManifestRaw($"{Hash(rule)} *yara_rules/a.yar\n");
        WriteRule("a.yar", rule + "\n");
        var report = RuleIntegrity.Verify(_root);
        Assert.False(report.IsIntact);
        var violation = Assert.Single(report.Violations);
        Assert.Equal("yara_rules/a.yar", violation.RelativePath);
        Assert.Contains("does not match", violation.Problem);
        Assert.Contains("no rules were loaded", report.Describe());
        Assert.Contains("yara_rules/a.yar", report.Describe());
    }

    [Fact]
    public void AdditionalRuleFileIsRefused()
    {
        var rule = "rule a { condition: true }";
        WriteRule("a.yar", rule);
        WriteRule("b.yar", "rule b { condition: true }");
        WriteManifestRaw($"{Hash(rule)} *yara_rules/a.yar\n");
        var report = RuleIntegrity.Verify(_root);
        Assert.False(report.IsIntact);
        Assert.Contains(report.Violations, violation =>
            violation.RelativePath == "yara_rules/b.yar" && violation.Problem.Contains("unexpected"));
    }

    [Fact]
    public void CrLfAndBothSpacingStylesAreAccepted()
    {
        var a = "rule a { condition: true }";
        var b = "rule b { condition: true }";
        WriteRule("a.yar", a);
        WriteRule("b.yar", b);
        WriteManifestRaw($"{Hash(a)}  yara_rules/a.yar\r\n{Hash(b)} *yara_rules/b.yar\r\n");
        var report = RuleIntegrity.Verify(_root);
        Assert.True(report.IsIntact, report.Describe());
    }

    [Fact]
    public void MissingManifestRefusesToLoadAnyRule()
    {
        WriteRule("a.yar", "rule a { condition: true }");
        var report = RuleIntegrity.Verify(_root);
        Assert.False(report.IsIntact);
        Assert.Contains("manifest is missing", report.Problem);
        Assert.Contains("manifest is missing", report.Describe());
    }

    [Fact]
    public void MalformedManifestIsRefused()
    {
        WriteRule("a.yar", "rule a { condition: true }");
        WriteManifestRaw("not-a-hash *yara_rules/a.yar\n");
        var report = RuleIntegrity.Verify(_root);
        Assert.False(report.IsIntact);
        Assert.Contains("malformed hash", report.Describe());
    }

    [Fact]
    public void ManifestPathOutsideTheRulesFolderIsRefused()
    {
        WriteRule("a.yar", "rule a { condition: true }");
        WriteManifestRaw($"{Hash("x")} *../../a.yar\n");
        var report = RuleIntegrity.Verify(_root);
        Assert.False(report.IsIntact);
        Assert.Contains("unsafe rule path", report.Describe());
    }
}
