using System.Globalization;

namespace Downpour.Contracts;

/// <summary>API-key services used outside threat-intelligence lookups. Keep separate from <see cref="IntelServices"/>.</summary>
public static class IdentityServices
{
    /// <summary>Have I Been Pwned subscription key, used only by the Identity Theft tab's account checks.</summary>
    public const string Hibp = "hibp";
}

public static class IdentityWatchOperations
{
    public const string Snapshot = "snapshot";
    public const string Add = "add";
    public const string Remove = "remove";
    public const string Clear = "clear";
    public const string Check = "check";

    public static readonly IReadOnlySet<string> All = new HashSet<string>(StringComparer.Ordinal) { Snapshot, Add, Remove, Clear, Check };
}

public static class IdentityWatchResultCodes
{
    public const string Ok = "ok";
    public const string Added = "added";
    public const string Removed = "removed";
    public const string Cleared = "cleared";
    public const string Checked = "checked";
    public const string Duplicate = "duplicate";
    public const string Limit = "limit";
    public const string NotFound = "not-found";
    public const string InvalidAccount = "invalid-account";
    public const string InvalidRequest = "invalid-request";
    public const string KeyMissing = "key-missing";
    public const string KeyInvalid = "key-invalid";
    public const string Forbidden = "forbidden";
    public const string RateLimited = "rate-limited";
    public const string BadRequest = "bad-request";
    public const string Unavailable = "unavailable";
    public const string HttpError = "http-error";
    public const string NetworkError = "network-error";
    public const string InvalidResponse = "invalid-response";
    public const string Timeout = "timeout";
    public const string StoreFailed = "save-failed";
    public const string StoreUnreadable = "store-unreadable";
}

/// <summary>Bounds and normalization shared by the service, clients, and pipe validation.</summary>
public static class IdentityWatchRules
{
    public const int MaximumAccounts = 10;
    public const int MinimumAccountLength = 3;
    public const int MaximumAccountLength = 254;
    public const int MaximumBreaches = 128;
    public const int MaximumPastes = 64;
    public const int MaximumDataClasses = 32;
    public const int MaximumTextLength = 256;

    /// <summary>Trims and accepts an email address, username, or phone number without whitespace or control characters.</summary>
    public static bool TryNormalizeAccount(string? input, out string account)
    {
        account = "";
        if (input is null) return false;
        var value = input.Trim();
        if (value.Length is < MinimumAccountLength or > MaximumAccountLength) return false;
        foreach (var ch in value)
        {
            if (char.IsControl(ch) || char.IsWhiteSpace(ch) || CharUnicodeInfo.GetUnicodeCategory(ch) == UnicodeCategory.Format) return false;
        }
        account = value;
        return true;
    }

    /// <summary>True for identifiers that look like an email address, the only form HIBP's paste search accepts.</summary>
    public static bool LooksLikeEmail(string account)
    {
        var at = account.IndexOf('@');
        if (at <= 0 || at != account.LastIndexOf('@') || at >= account.Length - 3) return false;
        var domain = account[(at + 1)..];
        return domain.Contains('.') && !domain.StartsWith('.') && !domain.EndsWith('.');
    }
}

/// <summary>One breach returned by Have I Been Pwned for an account. Description HTML is never kept.</summary>
public sealed record IdentityBreach(
    string Name,
    string Title,
    string Domain,
    string BreachDate,
    long PwnCount,
    IReadOnlyList<string> DataClasses,
    bool IsVerified,
    bool IsSensitive,
    bool IsRetired);

/// <summary>One paste returned by Have I Been Pwned for an email address.</summary>
public sealed record IdentityPaste(string Source, string Id, string? Title, string? Date, long EmailCount);

/// <summary>Last known state for one watched identifier. A failed check keeps the last successful results and records the error.</summary>
public sealed record WatchedAccountResult(
    string Account,
    DateTimeOffset? CheckedAtUtc,
    string? LastError,
    DateTimeOffset? LastErrorAtUtc,
    IReadOnlyList<IdentityBreach> Breaches,
    IReadOnlyList<IdentityPaste> Pastes,
    bool PastesChecked);

/// <summary>Wire snapshot. Never carries any API key, only whether one is configured.</summary>
public sealed record IdentityWatchSnapshot(
    int SchemaVersion,
    DateTimeOffset GeneratedAtUtc,
    bool KeyConfigured,
    IReadOnlyList<WatchedAccountResult> Accounts);

/// <summary>Allow-listed request. The account is present only for add, remove, and check.</summary>
public sealed record IdentityWatchRequest(int SchemaVersion, Guid RequestId, string Operation, string? Account = null);

public sealed record IdentityWatchResponse(int SchemaVersion, Guid RequestId, bool Accepted, string ResultCode, IdentityWatchSnapshot? Snapshot);
