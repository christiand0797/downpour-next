using System.Security.Cryptography;
using System.Text;
using Downpour.Service;
using Microsoft.Extensions.Logging.Abstractions;

namespace Downpour.Tests;

public sealed class SigmaRuleIntegrityTests : IDisposable
{
    private const string Rule = "title: Test rule\ndetection:\n  selection:\n    CommandLine|contains: test\n  condition: selection\n";
    private readonly string _root = Path.Combine(Path.GetTempPath(), "DownpourSigmaIntegrity", Guid.NewGuid().ToString("N"));

    public SigmaRuleIntegrityTests() => Directory.CreateDirectory(Path.Combine(_root, SigmaRuleIntegrity.DirectoryName));

    public void Dispose()
    {
        try { Directory.Delete(_root, true); } catch (IOException) { }
    }

    private static string Hash(string content) => Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(content)));

    private void WriteRule(string name, string content) => File.WriteAllText(Path.Combine(_root, SigmaRuleIntegrity.DirectoryName, name), content);

    private void WriteManifest(string content) => File.WriteAllText(Path.Combine(_root, SigmaRuleIntegrity.ManifestFileName), content);

    private void Pin(params (string Name, string Content)[] rules) =>
        WriteManifest(string.Join("\n", rules.Select(rule => $"{Hash(rule.Content)} *{SigmaRuleIntegrity.DirectoryName}/{rule.Name}")) + "\n");

    private void CopyBundledRules()
    {
        var source = Path.Combine(AppContext.BaseDirectory, SigmaRuleIntegrity.DirectoryName);
        foreach (var file in Directory.GetFiles(source))
            File.Copy(file, Path.Combine(_root, SigmaRuleIntegrity.DirectoryName, Path.GetFileName(file)), true);
        File.Copy(Path.Combine(AppContext.BaseDirectory, SigmaRuleIntegrity.ManifestFileName),
            Path.Combine(_root, SigmaRuleIntegrity.ManifestFileName), true);
    }

    [Fact]
    public void BundledManifestMatchesBundledRules()
    {
        var report = SigmaRuleIntegrity.Verify(AppContext.BaseDirectory);
        Assert.True(report.IsIntact, report.Describe());
    }

    [Fact]
    public void MatchingRuleAndManifestAreIntact()
    {
        WriteRule("a.yml", Rule);
        Pin(("a.yml", Rule));
        Assert.True(SigmaRuleIntegrity.Verify(_root).IsIntact);
    }

    [Fact]
    public void ChangedRuleIsNamedAndRefused()
    {
        WriteRule("a.yml", Rule);
        Pin(("a.yml", Rule));
        WriteRule("a.yml", Rule + "\n# changed\n");
        var report = SigmaRuleIntegrity.Verify(_root);
        Assert.False(report.IsIntact);
        var violation = Assert.Single(report.Violations);
        Assert.Equal("sigma_rules/a.yml", violation.RelativePath);
        Assert.Contains("does not match", violation.Problem);
        Assert.Contains("Built-in Sigma rules remain active", report.Describe());
    }

    [Fact]
    public void AdditionalRuleIsRefused()
    {
        WriteRule("a.yml", Rule);
        WriteRule("b.yml", Rule);
        Pin(("a.yml", Rule));
        var report = SigmaRuleIntegrity.Verify(_root);
        Assert.False(report.IsIntact);
        Assert.Contains(report.Violations, violation =>
            violation.RelativePath == "sigma_rules/b.yml" && violation.Problem.Contains("unexpected"));
    }

    [Fact]
    public void MissingManifestIsRefused()
    {
        WriteRule("a.yml", Rule);
        var report = SigmaRuleIntegrity.Verify(_root);
        Assert.False(report.IsIntact);
        Assert.Contains("manifest is missing", report.Problem ?? "");
    }

    [Fact]
    public void ManifestPathOutsideTheRuleFolderIsRefused()
    {
        WriteRule("a.yml", Rule);
        WriteManifest($"{Hash("x")} *../../a.yml\n");
        var report = SigmaRuleIntegrity.Verify(_root);
        Assert.False(report.IsIntact);
        Assert.Contains("unsafe rule path", report.Describe());
    }

    [Fact]
    public void PinnedRulesAreLoadedByTheProcessor()
    {
        var processor = new SigmaAmsiEventProcessor(NullLogger<SigmaAmsiEventProcessor>.Instance,
            (_, _) => new(0, 0), rulesBaseDirectory: AppContext.BaseDirectory);
        Assert.Null(processor.BundledRulesProblem);
        Assert.True(processor.BundledRuleCount >= 101, processor.BundledRuleCount.ToString());
    }

    [Fact]
    public void TamperedRulesAreNotLoadedByTheProcessor()
    {
        CopyBundledRules();
        var rule = Directory.GetFiles(Path.Combine(_root, SigmaRuleIntegrity.DirectoryName), "*.yml")
            .OrderBy(file => file, StringComparer.OrdinalIgnoreCase).First();
        File.AppendAllText(rule, "\n# changed\n");

        var processor = new SigmaAmsiEventProcessor(NullLogger<SigmaAmsiEventProcessor>.Instance,
            (_, _) => new(0, 0), rulesBaseDirectory: _root);

        Assert.NotNull(processor.BundledRulesProblem);
        Assert.Contains("integrity", processor.BundledRulesProblem);
        Assert.Equal(0, processor.BundledRuleCount);
    }
}
