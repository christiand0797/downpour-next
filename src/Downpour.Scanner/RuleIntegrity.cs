using System.Security.Cryptography;
using Downpour.Core;

namespace Downpour.Scanner;

/// <summary>
/// Outcome of the rule integrity check. <see cref="Problem"/> covers the manifest itself; <see cref="Violations"/> covers
/// individual rule files. Nothing is loaded unless both are empty.
/// </summary>
public sealed record RuleIntegrityReport(IReadOnlyList<ContentViolation> Violations, string? Problem)
{
    public const int MaximumNamedViolations = 5;
    public const int MaximumMessageChars = 600;

    public bool IsIntact => Problem is null && Violations.Count == 0;

    /// <summary>One bounded sentence for the helper's fatal line, with control characters collapsed.</summary>
    public string Describe()
    {
        if (IsIntact) return "";
        var parts = new List<string>(MaximumNamedViolations + 3);
        if (Problem is not null) parts.Add(Problem);
        parts.AddRange(Violations.Take(MaximumNamedViolations).Select(violation => $"{violation.RelativePath}: {violation.Problem}"));
        if (Violations.Count > MaximumNamedViolations)
            parts.Add($"{Violations.Count - MaximumNamedViolations} more rule file(s).");
        var message = "The bundled YARA rules failed their integrity check, so no rules were loaded. " + string.Join(' ', parts);
        message = string.Join(' ', message.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries));
        if (message.Length <= MaximumMessageChars) return message;
        var length = char.IsHighSurrogate(message[MaximumMessageChars - 1]) ? MaximumMessageChars - 1 : MaximumMessageChars;
        return message[..length];
    }
}

/// <summary>
/// Verifies the bundled rule files against <c>yara_rules.sha256</c> before YARA-X is allowed to compile them. A missing,
/// changed or extra <c>.yar</c> file stops the load entirely: rules are a trust input, and a dropped file can add
/// detection while an edited file can make a rule never match. The manifest is local and unsigned, so this detects
/// drift and partial updates rather than proving publisher authenticity.
/// </summary>
public static class RuleIntegrity
{
    public const string ManifestFileName = "yara_rules.sha256";
    public const string RulesDirectoryName = "yara_rules";
    public const int MaximumManifestBytes = 64 * 1024;
    public const int MaximumRules = 200;

    public static RuleIntegrityReport Verify(string baseDirectory)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(baseDirectory);
        var manifestPath = Path.Combine(baseDirectory, ManifestFileName);
        string text;
        try
        {
            var manifest = new FileInfo(manifestPath);
            if (!manifest.Exists) return new([], "The bundled YARA rule manifest is missing.");
            if (manifest.Length is < 1 or > MaximumManifestBytes) return new([], "The bundled YARA rule manifest has an unusable size.");
            text = File.ReadAllText(manifestPath);
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
        {
            return new([], "The bundled YARA rule manifest could not be read.");
        }

        var (pinned, problem) = ParseManifest(text);
        if (problem is not null) return new([], problem);

        var actual = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        var rulesPath = Path.Combine(baseDirectory, RulesDirectoryName);
        try
        {
            if (Directory.Exists(rulesPath))
            {
                var files = Directory.EnumerateFiles(rulesPath, "*.yar", SearchOption.TopDirectoryOnly)
                    .OrderBy(file => file, StringComparer.OrdinalIgnoreCase)
                    .Take(MaximumRules + 1)
                    .ToArray();
                if (files.Length > MaximumRules)
                    return new([], $"The bundled rules folder holds more than {MaximumRules} rule files.");
                foreach (var file in files)
                {
                    var info = new FileInfo(file);
                    if ((info.Attributes & FileAttributes.ReparsePoint) != 0)
                        return new([], "A bundled YARA rule file is a link.");
                    if (info.Length > YaraEngine.MaximumRuleFileBytes)
                        return new([], "A bundled YARA rule file exceeds the 1 MiB rule size limit.");
                    using var stream = new FileStream(file, FileMode.Open, FileAccess.Read, FileShare.Read);
                    actual[RulesDirectoryName + "/" + Path.GetFileName(file)] = Convert.ToHexString(SHA256.HashData(stream));
                }
            }
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException or NotSupportedException)
        {
            return new([], "The bundled YARA rule files could not be read for their integrity check.");
        }

        return new(TrustedContentIntegrity.Verify(pinned, actual), null);
    }

    private static (IReadOnlyDictionary<string, string> Pinned, string? Problem) ParseManifest(string text)
    {
        var pinned = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (var raw in text.Split('\n'))
        {
            var line = raw.Trim();
            if (line.Length == 0) continue;
            var separator = line.IndexOfAny(' ', '\t');
            if (separator <= 0) return (pinned, "The bundled YARA rule manifest has a malformed line.");
            var hash = line[..separator];
            var path = line[(separator + 1)..].TrimStart();
            if (path.StartsWith('*')) path = path[1..];
            if (hash.Length != 64 || !hash.All(char.IsAsciiHexDigit))
                return (pinned, "The bundled YARA rule manifest has a malformed hash.");
            if (!path.StartsWith(RulesDirectoryName + "/", StringComparison.OrdinalIgnoreCase) ||
                path.Length <= RulesDirectoryName.Length + 5 ||
                path.IndexOf('/', RulesDirectoryName.Length + 1) >= 0 ||
                !path.EndsWith(".yar", StringComparison.OrdinalIgnoreCase) ||
                path.Any(char.IsControl) || path.Contains(':'))
                return (pinned, "The bundled YARA rule manifest has an unsafe rule path.");
            if (!pinned.TryAdd(path, hash))
                return (pinned, "The bundled YARA rule manifest names a rule file twice.");
            if (pinned.Count > MaximumRules)
                return (pinned, $"The bundled YARA rule manifest names more than {MaximumRules} rule files.");
        }
        return pinned.Count == 0
            ? (pinned, "The bundled YARA rule manifest names no rule file.")
            : (pinned, null);
    }
}
