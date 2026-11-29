using System.Security.Cryptography;
using System.Text;
using Downpour.Scanner;

namespace Downpour.Tests;

public sealed class YaraRuleIntegrityTests : IDisposable
{
    private const string Quality = """{"schemaVersion":1,"ruleCount":1,"corpus":"test","lowConfidence":{}}""";
    private readonly string _root = Path.Combine(Path.GetTempPath(), "DownpourRuleIntegrity", Guid.NewGuid().ToString("N"));

    public YaraRuleIntegrityTests()
    {
        Directory.CreateDirectory(Path.Combine(_root, "yara_rules"));
        WriteQuality(Quality);
    }

    public void Dispose()
    {
        try { Directory.Delete(_root, true); } catch (IOException) { }
    }

    private void WriteRule(string name, string content) => File.WriteAllText(Path.Combine(_root, "yara_rules", name), content);

    private void WriteQuality(string content) => File.WriteAllText(Path.Combine(_root, RuleIntegrity.QualityFileName), content);

    private void WriteManifestRaw(string content) => File.WriteAllText(Path.Combine(_root, RuleIntegrity.ManifestFileName), content);

    private string QualityPath => Path.Combine(_root, RuleIntegrity.QualityFileName);

    private void Pin(params (string Name, string Content)[] rules)
    {
        var quality = File.ReadAllText(QualityPath);
        var lines = rules.Select(rule => $"{Hash(rule.Content)} *yara_rules/{rule.Name}")
            .Append($"{Hash(quality)} *{RuleIntegrity.QualityFileName}");
        WriteManifestRaw(string.Join("\n", lines) + "\n");
    }

    private static string Hash(string content) => Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(content)));

    [Fact]
    public void BundledManifestMatchesBundledRules()
    {
        var report = RuleIntegrity.Verify(AppContext.BaseDirectory);
        Assert.True(report.IsIntact, report.Describe());
    }

    [Fact]
    public void MatchingRuleQualityAndManifestAreIntact()
    {
        var rule = "rule a { condition: true }";
        WriteRule("a.yar", rule);
        Pin(("a.yar", rule));
        Assert.True(RuleIntegrity.Verify(_root).IsIntact);
    }

    [Fact]
    public void ChangedRuleFileIsNamedAndRefused()
    {
        var rule = "rule a { condition: true }";
        WriteRule("a.yar", rule);
        Pin(("a.yar", rule));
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
        Pin(("a.yar", rule));
        var report = RuleIntegrity.Verify(_root);
        Assert.False(report.IsIntact);
        Assert.Contains(report.Violations, violation =>
            violation.RelativePath == "yara_rules/b.yar" && violation.Problem.Contains("unexpected"));
    }

    [Fact]
    public void DeletingRuleQualityIsRefused()
    {
        var rule = "rule a { condition: true }";
        WriteRule("a.yar", rule);
        Pin(("a.yar", rule));
        File.Delete(QualityPath);
        var report = RuleIntegrity.Verify(_root);
        Assert.False(report.IsIntact);
        Assert.Contains(report.Violations, violation =>
            violation.RelativePath == RuleIntegrity.QualityFileName && violation.Problem.Contains("missing"));
    }

    [Fact]
    public void ChangingRuleQualityIsRefused()
    {
        var rule = "rule a { condition: true }";
        WriteRule("a.yar", rule);
        Pin(("a.yar", rule));
        WriteQuality(Quality.Replace("\"ruleCount\":1", "\"ruleCount\":2"));
        var report = RuleIntegrity.Verify(_root);
        Assert.False(report.IsIntact);
        Assert.Contains(report.Violations, violation =>
            violation.RelativePath == RuleIntegrity.QualityFileName && violation.Problem.Contains("does not match"));
    }

    [Fact]
    public void ManifestWithoutRuleQualityIsRefused()
    {
        var rule = "rule a { condition: true }";
        WriteRule("a.yar", rule);
        WriteManifestRaw($"{Hash(rule)} *yara_rules/a.yar\n");
        var report = RuleIntegrity.Verify(_root);
        Assert.False(report.IsIntact);
        Assert.Contains("does not pin rule_quality.json", report.Problem ?? "");
    }

    [Fact]
    public void CrLfAndBothSpacingStylesAreAccepted()
    {
        var a = "rule a { condition: true }";
        var b = "rule b { condition: true }";
        WriteRule("a.yar", a);
        WriteRule("b.yar", b);
        WriteManifestRaw($"{Hash(a)}  yara_rules/a.yar\r\n{Hash(b)} *yara_rules/b.yar\r\n{Hash(Quality)} *rule_quality.json\r\n");
        var report = RuleIntegrity.Verify(_root);
        Assert.True(report.IsIntact, report.Describe());
    }

    [Fact]
    public void MissingManifestRefusesToLoadAnyRule()
    {
        WriteRule("a.yar", "rule a { condition: true }");
        var report = RuleIntegrity.Verify(_root);
        Assert.False(report.IsIntact);
        Assert.Contains("manifest is missing", report.Problem ?? "");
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
    public void ManifestPathOutsideTheTrustInputsIsRefused()
    {
        WriteRule("a.yar", "rule a { condition: true }");
        WriteManifestRaw($"{Hash("x")} *../../a.yar\n");
        var report = RuleIntegrity.Verify(_root);
        Assert.False(report.IsIntact);
        Assert.Contains("outside the rules and quality inputs", report.Describe());
    }
}
