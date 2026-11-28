namespace Downpour.Contracts;

/// <summary>A posture or persistence finding to be tracked in the alert store alongside Windows event alerts.</summary>
public sealed record SecurityFindingObservation(
    string Source,
    string Category,
    string Severity,
    string Technique,
    string Summary,
    string Indicator,
    /// <summary>The allow-listed source that produced this finding (e.g. a threat database feed id). Null for non-feed sources.</summary>
    string? SourceId = null,
    /// <summary>Human-readable name of the source.</summary>
    string? SourceName = null,
    /// <summary>When the source snapshot was published (provider metadata, not when each indicator was last seen).</summary>
    DateTimeOffset? SourcePublishedAtUtc = null,
    /// <summary>When the source's publication-age policy expires this copy.</summary>
    DateTimeOffset? SourceExpiresAtUtc = null,
    /// <summary>Source freshness at ingest time: fresh, expired, historical, or unknown.</summary>
    string? SourceFreshnessState = null);

/// <summary>
/// Finding alerts reuse the event alert columns: LogName is a <see cref="Sources"/> value, Provider is a 32-hex
/// identity hash of the finding, and EventId is 0. Because the false-positive fingerprint is derived from those
/// three columns, "mark false positive" applies to the individual finding rather than the whole source.
/// </summary>
public static class SecurityFindingCatalog
{
    public const string Hardening = "Downpour/Hardening";
    public const string Firewall = "Downpour/Firewall";
    public const string Persistence = "Downpour/Persistence";
    public const string Usb = "Downpour/Usb";
    public const string Wireless = "Downpour/Wireless";
    public const string Sigma = "Downpour/Sigma";
    public const string Amsi = "Downpour/Amsi";
    public const string RemoteAccess = "Downpour/RemoteAccess";
    public const string Dns = "Downpour/Dns";
    public const string Intel = "Downpour/Intel";
    public const string Yara = "Downpour/Yara";
    public const string AntiStalker = "Downpour/AntiStalker";
    public const string ThreatDatabase = "Downpour/ThreatDatabase";
    public const string Audio = "Downpour/Audio";
    public const string Integrity = "Downpour/Integrity";
    public const string Rootkit = "Downpour/Rootkit";

    public static readonly IReadOnlySet<string> Sources = new HashSet<string>(StringComparer.Ordinal) { Hardening, Firewall, Persistence, Usb, Wireless, Sigma, Amsi, RemoteAccess, Dns, Intel, Yara, AntiStalker, ThreatDatabase, Audio, Integrity, Rootkit };
    public static readonly IReadOnlySet<string> Severities = new HashSet<string>(StringComparer.Ordinal) { "CRITICAL", "HIGH", "MEDIUM", "LOW" };

    public static bool IsFinding(string logName) => Sources.Contains(logName);

    public static bool IsValidIdentity(string provider) =>
        provider is { Length: 32 } && provider.All(ch => ch is >= '0' and <= '9' or >= 'a' and <= 'f');

    /// <summary>v29 routing: high-severity detections went to the Threat Log; the rest wait in Possible Threats until verified.</summary>
    public static bool IsThreat(SecurityAlert alert) => alert.IsVerified || alert.Severity is "CRITICAL" or "HIGH";
}
