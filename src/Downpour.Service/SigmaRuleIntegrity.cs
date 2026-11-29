using System.Security.Cryptography;
using Downpour.Core;

namespace Downpour.Service;

/// <summary>Outcome of the bundled Sigma rule check. Nothing is loaded unless both parts are empty.</summary>
public sealed record SigmaIntegrityReport(IReadOnlyList<ContentViolation> Violations, string? Problem)
{
    public const int MaximumNamedViolations = 5;
    public const int MaximumMessageChars = 600;

    public bool IsIntact => Problem is null && Violations.Count == 0;

    /// <summary>One bounded sentence for the log, source warning and integrity finding.</summary>
    public string Describe()
    {
        if (IsIntact) return "";
        var parts = new List<string>(MaximumNamedViolations + 3);
        if (Problem is not null) parts.Add(Problem);
        parts.AddRange(Violations.Take(MaximumNamedViolations).Select(violation => $"{violation.RelativePath}: {violation.Problem}"));
        if (Violations.Count > MaximumNamedViolations)
            parts.Add($"{Violations.Count - MaximumNamedViolations} more rule file(s).");
        var message = "The bundled Sigma rules failed their integrity check, so they were not loaded. Built-in Sigma rules remain active. "
            + string.Join(' ', parts);
        message = string.Join(' ', message.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries));
        if (message.Length <= MaximumMessageChars) return message;
        var length = char.IsHighSurrogate(message[MaximumMessageChars - 1]) ? MaximumMessageChars - 1 : MaximumMessageChars;
        return message[..length];
    }
}

/// <summary>
/// Compares <c>sigma_rules/</c> with <c>sigma_rules.sha256</c> before the service compiles any bundled rule. A Sigma rule
/// can add detection or narrow it to nothing, and a portable install keeps the folder beside the service binary, so a
/// dropped or edited file is a trust-input change. Everything is skipped on a violation; the built-in rules are code, not
/// content, and remain active. The manifest is local and unsigned, so this detects drift rather than proving authenticity.
/// </summary>
public static class SigmaRuleIntegrity
{
    public const string ManifestFileName = "sigma_rules.sha256";
    public const string DirectoryName = "sigma_rules";
    public const int MaximumManifestBytes = 64 * 1024;
    public const int MaximumRules = 200;

    public static SigmaIntegrityReport Verify(string baseDirectory)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(baseDirectory);
        var manifestPath = Path.Combine(baseDirectory, ManifestFileName);
        string text;
        try
        {
            var manifest = new FileInfo(manifestPath);
            if (!manifest.Exists) return new([], "The bundled Sigma rule manifest is missing.");
            if (manifest.Length is < 1 or > MaximumManifestBytes) return new([], "The bundled Sigma rule manifest has an unusable size.");
            text = File.ReadAllText(manifestPath);
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
        {
            return new([], "The bundled Sigma rule manifest could not be read.");
        }

        var (pinned, problem) = ParseManifest(text);
        if (problem is not null) return new([], problem);

        var rulesPath = Path.Combine(baseDirectory, DirectoryName);
        if (!Directory.Exists(rulesPath)) return new([], "The bundled Sigma rules directory is missing.");
        var actual = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        try
        {
            var files = SigmaEngine.EnumerateRuleFiles(rulesPath);
            if (files.Count > MaximumRules)
                return new([], $"The bundled Sigma rules folder holds more than {MaximumRules} rule files.");
            foreach (var file in files)
            {
                var info = new FileInfo(file);
                if ((info.Attributes & FileAttributes.ReparsePoint) != 0)
                    return new([], "A bundled Sigma rule file is a link.");
                if (info.Length > SigmaEngine.MaximumRuleFileBytes)
                    return new([], "A bundled Sigma rule file exceeds the 1 MiB rule size limit.");
                using var stream = new FileStream(file, FileMode.Open, FileAccess.Read, FileShare.Read);
                actual[DirectoryName + "/" + Path.GetFileName(file)] = Convert.ToHexString(SHA256.HashData(stream));
            }
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException or NotSupportedException)
        {
            return new([], "The bundled Sigma rule files could not be read for their integrity check.");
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
            if (separator <= 0) return (pinned, "The bundled Sigma rule manifest has a malformed line.");
            var hash = line[..separator];
            var path = line[(separator + 1)..].TrimStart();
            if (path.StartsWith('*')) path = path[1..];
            if (hash.Length != 64 || !hash.All(char.IsAsciiHexDigit))
                return (pinned, "The bundled Sigma rule manifest has a malformed hash.");
            if (path.Contains(':') || path.Any(char.IsControl) ||
                !path.StartsWith(DirectoryName + "/", StringComparison.OrdinalIgnoreCase) ||
                path.Length <= DirectoryName.Length + 5 ||
                path.IndexOf('/', DirectoryName.Length + 1) >= 0 ||
                !SigmaEngine.RuleFileExtensions.Any(extension => path.EndsWith(extension, StringComparison.OrdinalIgnoreCase)))
                return (pinned, "The bundled Sigma rule manifest has an unsafe rule path.");
            if (!pinned.TryAdd(path, hash))
                return (pinned, "The bundled Sigma rule manifest names a rule file twice.");
            if (pinned.Count > MaximumRules)
                return (pinned, $"The bundled Sigma rule manifest names more than {MaximumRules} rule files.");
        }
        return pinned.Count == 0
            ? (pinned, "The bundled Sigma rule manifest names no rule file.")
            : (pinned, null);
    }
}
