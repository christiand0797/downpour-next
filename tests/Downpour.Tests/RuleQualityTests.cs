using System.Text.Json;
using Downpour.Scanner;

namespace Downpour.Tests;

public sealed class RuleQualityTests : IDisposable
{
    private readonly string _path = Path.Combine(Path.GetTempPath(), "DownpourRuleQuality", Guid.NewGuid().ToString("N") + ".json");

    public RuleQualityTests() => Directory.CreateDirectory(Path.GetDirectoryName(_path)!);

    public void Dispose()
    {
        try { File.Delete(_path); } catch (IOException) { }
    }

    private void Write(string content) => File.WriteAllText(_path, content);

    [Fact]
    public void ValidFileReturnsLowConfidenceKeys()
    {
        Write("""{"schemaVersion":1,"ruleCount":2,"corpus":"test","lowConfidence":{"a:one":3,"b:two":1}}""");
        var rules = RuleQuality.Load(_path, 2);
        Assert.Equal(new[] { "a:one", "b:two" }, rules.OrderBy(value => value, StringComparer.Ordinal));
    }

    [Fact]
    public void StaleRuleCountIsRefused()
    {
        Write("""{"schemaVersion":1,"ruleCount":2,"corpus":"test","lowConfidence":{"a:one":1}}""");
        var exception = Assert.Throws<InvalidDataException>(() => RuleQuality.Load(_path, 3));
        Assert.Contains("cover 2 rules", exception.Message);
        Assert.Contains("loaded 3", exception.Message);
    }

    [Fact]
    public void MissingFileIsRefused()
    {
        Assert.Throws<InvalidDataException>(() => RuleQuality.Load(_path, 1));
    }

    [Fact]
    public void InvalidJsonIsRefused()
    {
        Write("not json");
        Assert.ThrowsAny<JsonException>(() => RuleQuality.Load(_path, 1));
    }

    [Fact]
    public void OversizedFileIsRefused()
    {
        File.WriteAllText(_path, new string('x', RuleQuality.MaximumFileBytes + 1));
        var exception = Assert.Throws<InvalidDataException>(() => RuleQuality.Load(_path, 1));
        Assert.Contains("unusable size", exception.Message);
    }

    [Fact]
    public void ZeroLoadedRulesIsRejected()
    {
        Assert.Throws<ArgumentOutOfRangeException>(() => RuleQuality.Load(_path, 0));
    }
}
