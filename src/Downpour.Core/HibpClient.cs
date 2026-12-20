using System.Globalization;
using System.Net;
using System.Text;
using Downpour.Contracts;
using Newtonsoft.Json;
using Newtonsoft.Json.Linq;

namespace Downpour.Core;

public enum HibpFailure
{
    InvalidKey,
    Forbidden,
    RateLimited,
    BadRequest,
    Unavailable,
    HttpError,
    InvalidResponse
}

/// <summary>A Have I Been Pwned request that did not return data. Messages are fixed text and never include the key.</summary>
public sealed class HibpApiException(HibpFailure failure, string message, int? statusCode = null, TimeSpan? retryAfter = null) : Exception(message)
{
    public HibpFailure Failure { get; } = failure;
    public int? StatusCode { get; } = statusCode;
    public TimeSpan? RetryAfter { get; } = retryAfter;
}

/// <summary>
/// Read-only Have I Been Pwned API v3 client for account breach and paste checks. Sends only the supplied identifier,
/// a fixed User-Agent, and the caller's subscription key to fixed HTTPS hosts; no redirects, 15-second timeout,
/// 1 MiB payload bound, strict UTF-8/JSON parsing. Sensitive and retired breaches are excluded by the API.
/// </summary>
public sealed class HibpClient(HttpClient? httpClient = null)
{
    public const string BreachHost = "haveibeenpwned.com";
    public const string BreachedAccountUrl = "https://haveibeenpwned.com/api/v3/breachedaccount/";
    public const string PasteAccountUrl = "https://haveibeenpwned.com/api/v3/pasteaccount/";
    public const string UserAgent = "DownpourNext-IdentityWatch/1.0";
    public const string ApiKeyHeader = "hibp-api-key";
    public const int MaximumApiKeyLength = 256;
    public const int MaximumPayloadBytes = 1024 * 1024;
    public const int MaximumNameLength = 100;
    public const int MaximumTitleLength = 160;
    public const int MaximumDomainLength = 160;
    public const int MaximumDataClassLength = 64;
    public const int MaximumPasteSourceLength = 64;
    public const int MaximumPasteIdLength = 128;
    public const int MaximumPasteTitleLength = 160;

    private static readonly HttpClient SharedClient = CreateClient();
    private readonly HttpClient _httpClient = httpClient ?? SharedClient;

    public Task<IReadOnlyList<IdentityBreach>> GetBreachesAsync(string apiKey, string account, CancellationToken cancellationToken = default) =>
        FetchAsync(apiKey, account, BreachedAccountUrl, "/api/v3/breachedaccount/", "?truncateResponse=false&includeUnverified=true", ParseBreaches, cancellationToken);

    public Task<IReadOnlyList<IdentityPaste>> GetPastesAsync(string apiKey, string account, CancellationToken cancellationToken = default) =>
        FetchAsync(apiKey, account, PasteAccountUrl, "/api/v3/pasteaccount/", "", ParsePastes, cancellationToken);

    private async Task<IReadOnlyList<T>> FetchAsync<T>(
        string apiKey,
        string account,
        string baseUrl,
        string expectedPathPrefix,
        string query,
        Func<ReadOnlyMemory<byte>, IReadOnlyList<T>> parser,
        CancellationToken cancellationToken)
    {
        if (string.IsNullOrEmpty(apiKey) || apiKey.Length > MaximumApiKeyLength || apiKey.Any(ch => char.IsControl(ch) || char.IsWhiteSpace(ch)))
            throw new ArgumentException("The API key is not valid.", nameof(apiKey));
        if (!IdentityWatchRules.TryNormalizeAccount(account, out var normalized) || !string.Equals(normalized, account, StringComparison.Ordinal))
            throw new ArgumentException("The account is not a valid identifier.", nameof(account));

        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timeout.CancelAfter(TimeSpan.FromSeconds(15));
        using var request = new HttpRequestMessage(HttpMethod.Get, baseUrl + Uri.EscapeDataString(account) + query);
        request.Headers.TryAddWithoutValidation(ApiKeyHeader, apiKey);
        request.Headers.TryAddWithoutValidation("User-Agent", UserAgent);
        request.Headers.Accept.ParseAdd("application/json");
        using var response = await _httpClient.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, timeout.Token).ConfigureAwait(false);
        var finalUri = response.RequestMessage?.RequestUri;
        if (finalUri is null || finalUri.Scheme != Uri.UriSchemeHttps
            || !finalUri.Host.Equals(BreachHost, StringComparison.OrdinalIgnoreCase)
            || !finalUri.AbsolutePath.StartsWith(expectedPathPrefix, StringComparison.Ordinal))
            throw new HibpApiException(HibpFailure.InvalidResponse, "Have I Been Pwned answered from an unexpected address.");

        var status = (int)response.StatusCode;
        switch (response.StatusCode)
        {
            case HttpStatusCode.OK:
                break;
            case HttpStatusCode.NotFound:
                return [];
            case HttpStatusCode.Unauthorized:
                throw new HibpApiException(HibpFailure.InvalidKey, "Have I Been Pwned rejected the API key (HTTP 401). Replace the key in Settings.", status);
            case HttpStatusCode.Forbidden:
                throw new HibpApiException(HibpFailure.Forbidden, "Have I Been Pwned refused the request for this key (HTTP 403). Check the key and its subscription.", status);
            case HttpStatusCode.BadRequest:
                throw new HibpApiException(HibpFailure.BadRequest, "Have I Been Pwned did not accept that identifier (HTTP 400).", status);
            case HttpStatusCode.TooManyRequests:
                var retryAfter = RetryAfter(response);
                throw new HibpApiException(HibpFailure.RateLimited,
                    retryAfter is { } wait
                        ? $"Have I Been Pwned rate limit reached. Wait {Math.Max(1, (int)Math.Ceiling(wait.TotalSeconds))} seconds and try again."
                        : "Have I Been Pwned rate limit reached. Wait a minute and try again.",
                    status, retryAfter);
            case HttpStatusCode.ServiceUnavailable:
                throw new HibpApiException(HibpFailure.Unavailable, $"Have I Been Pwned is temporarily unavailable (HTTP {status}). Try again later.", status);
            default:
                if (status >= 500)
                    throw new HibpApiException(HibpFailure.Unavailable, $"Have I Been Pwned is temporarily unavailable (HTTP {status}). Try again later.", status);
                throw new HibpApiException(HibpFailure.HttpError, $"Have I Been Pwned returned HTTP {status}.", status);
        }

        return parser(await BoundedHttpContent.ReadAsync(response, "application/json", MaximumPayloadBytes, timeout.Token).ConfigureAwait(false));
    }

    /// <summary>Parses a breached-account response array. Any malformed input surfaces as <see cref="InvalidDataException"/> only.</summary>
    public static IReadOnlyList<IdentityBreach> ParseBreaches(ReadOnlyMemory<byte> payload)
    {
        var root = ParseArray(payload, IdentityWatchRules.MaximumBreaches);
        var rows = new List<IdentityBreach>(root.Count);
        var names = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var item in root)
        {
            if (item is not JObject record) throw new InvalidDataException("The breach response contains a malformed record.");
            var name = RequiredString(record, "Name", MaximumNameLength);
            if (!names.Add(name)) throw new InvalidDataException("The breach response contains a duplicate breach.");
            var title = RequiredString(record, "Title", MaximumTitleLength);
            var domain = OptionalString(record, "Domain", MaximumDomainLength) ?? "";
            var breachDate = RequiredString(record, "BreachDate", 10);
            if (!DateOnly.TryParseExact(breachDate, "yyyy-MM-dd", CultureInfo.InvariantCulture, DateTimeStyles.None, out _))
                throw new InvalidDataException("The breach response contains an invalid breach date.");
            var pwnCount = RequiredLong(record, "PwnCount");
            if (record.GetValue("DataClasses", StringComparison.OrdinalIgnoreCase) is not JArray classArray || classArray.Count > IdentityWatchRules.MaximumDataClasses)
                throw new InvalidDataException("The breach response contains an invalid data class list.");
            var dataClasses = new List<string>(classArray.Count);
            foreach (var entry in classArray)
            {
                if (entry.Type != JTokenType.String) throw new InvalidDataException("The breach response contains an invalid data class.");
                var value = (entry.Value<string>() ?? "").Trim();
                if (value.Length is 0 or > MaximumDataClassLength || value.Any(char.IsControl))
                    throw new InvalidDataException("The breach response contains an invalid data class.");
                dataClasses.Add(value);
            }
            rows.Add(new IdentityBreach(name, title, domain, breachDate, pwnCount, dataClasses,
                OptionalBool(record, "IsVerified"), OptionalBool(record, "IsSensitive"), OptionalBool(record, "IsRetired")));
        }
        return rows
            .OrderByDescending(breach => breach.BreachDate, StringComparer.Ordinal)
            .ThenBy(breach => breach.Name, StringComparer.OrdinalIgnoreCase)
            .ToArray();
    }

    /// <summary>Parses a paste-account response array. Any malformed input surfaces as <see cref="InvalidDataException"/> only.</summary>
    public static IReadOnlyList<IdentityPaste> ParsePastes(ReadOnlyMemory<byte> payload)
    {
        var root = ParseArray(payload, IdentityWatchRules.MaximumPastes);
        var rows = new List<IdentityPaste>(root.Count);
        foreach (var item in root)
        {
            if (item is not JObject record) throw new InvalidDataException("The paste response contains a malformed record.");
            var source = RequiredString(record, "Source", MaximumPasteSourceLength);
            var id = RequiredString(record, "Id", MaximumPasteIdLength);
            var title = OptionalString(record, "Title", MaximumPasteTitleLength);
            var date = NullableDate(record, "Date");
            var emailCount = RequiredLong(record, "EmailCount");
            rows.Add(new IdentityPaste(source, id, title, date, emailCount));
        }
        return rows
            .OrderByDescending(paste => paste.Date ?? "", StringComparer.Ordinal)
            .ThenBy(paste => paste.Source, StringComparer.OrdinalIgnoreCase)
            .ThenBy(paste => paste.Id, StringComparer.OrdinalIgnoreCase)
            .ToArray();
    }

    private static JArray ParseArray(ReadOnlyMemory<byte> payload, int maximumItems)
    {
        if (payload.Length is 0 or > MaximumPayloadBytes)
            throw new InvalidDataException("The Have I Been Pwned payload is empty or exceeds the configured size limit.");
        try
        {
            using var stream = new MemoryStream(payload.ToArray(), writable: false);
            using var text = new StreamReader(stream, new UTF8Encoding(false, true), detectEncodingFromByteOrderMarks: false);
            using var reader = new JsonTextReader(text) { MaxDepth = 12, DateParseHandling = DateParseHandling.None, SupportMultipleContent = false };
            var token = BoundedJson.ParseStrict(reader);
            if (reader.Read()) throw new JsonReaderException("Unexpected trailing JSON content.");
            if (token is not JArray array) throw new InvalidDataException("The Have I Been Pwned response is not a JSON array.");
            if (array.Count > maximumItems) throw new InvalidDataException("The Have I Been Pwned response contains too many records.");
            return array;
        }
        catch (Exception exception) when (exception is JsonException or DecoderFallbackException or FormatException or OverflowException or InvalidCastException or ArgumentException)
        {
            throw new InvalidDataException("The Have I Been Pwned response is not valid JSON in the expected shape.", exception);
        }
    }

    private static string RequiredString(JObject record, string property, int maxLength)
    {
        var value = record.GetValue(property, StringComparison.OrdinalIgnoreCase);
        if (value?.Type != JTokenType.String) throw new InvalidDataException($"The Have I Been Pwned record is missing {property}.");
        var text = (value.Value<string>() ?? "").Trim();
        if (text.Length is 0 || text.Length > maxLength || text.Any(char.IsControl))
            throw new InvalidDataException($"The Have I Been Pwned field {property} is invalid.");
        return text;
    }

    private static string? OptionalString(JObject record, string property, int maxLength)
    {
        var value = record.GetValue(property, StringComparison.OrdinalIgnoreCase);
        if (value is null || value.Type == JTokenType.Null) return null;
        if (value.Type != JTokenType.String) throw new InvalidDataException($"The Have I Been Pwned field {property} is invalid.");
        var text = (value.Value<string>() ?? "").Trim();
        if (text.Length > maxLength || text.Any(char.IsControl))
            throw new InvalidDataException($"The Have I Been Pwned field {property} is invalid.");
        return text.Length == 0 ? null : text;
    }

    private static long RequiredLong(JObject record, string property)
    {
        var value = record.GetValue(property, StringComparison.OrdinalIgnoreCase);
        if (value?.Type != JTokenType.Integer) throw new InvalidDataException($"The Have I Been Pwned field {property} is invalid.");
        long number;
        try { number = value.Value<long>(); }
        catch (Exception exception) when (exception is FormatException or OverflowException or InvalidCastException)
        {
            throw new InvalidDataException($"The Have I Been Pwned field {property} is invalid.", exception);
        }
        if (number < 0) throw new InvalidDataException($"The Have I Been Pwned field {property} is invalid.");
        return number;
    }

    private static bool OptionalBool(JObject record, string property)
    {
        var value = record.GetValue(property, StringComparison.OrdinalIgnoreCase);
        if (value is null || value.Type == JTokenType.Null) return false;
        if (value.Type != JTokenType.Boolean) throw new InvalidDataException($"The Have I Been Pwned field {property} is invalid.");
        return value.Value<bool>();
    }

    private static string? NullableDate(JObject record, string property)
    {
        var value = record.GetValue(property, StringComparison.OrdinalIgnoreCase);
        if (value is null || value.Type == JTokenType.Null) return null;
        if (value.Type != JTokenType.String) throw new InvalidDataException($"The Have I Been Pwned field {property} is invalid.");
        var text = value.Value<string>() ?? "";
        if (text.Length is 0 or > 40 || text.Any(char.IsControl)) throw new InvalidDataException($"The Have I Been Pwned field {property} is invalid.");
        if (!DateTimeOffset.TryParse(text, CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal, out var stamp))
            throw new InvalidDataException($"The Have I Been Pwned field {property} is invalid.");
        return stamp.UtcDateTime.ToString("yyyy-MM-ddTHH:mm:ssZ", CultureInfo.InvariantCulture);
    }

    private static TimeSpan? RetryAfter(HttpResponseMessage response)
    {
        var seconds = response.Headers.RetryAfter?.Delta?.TotalSeconds
            ?? (response.Headers.RetryAfter?.Date is { } date ? (date - DateTimeOffset.UtcNow).TotalSeconds : null);
        if (seconds is null && response.Headers.TryGetValues("Retry-After", out var values)
            && double.TryParse(values.FirstOrDefault(), NumberStyles.Float, CultureInfo.InvariantCulture, out var parsed))
            seconds = parsed;
        if (seconds is null || !double.IsFinite(seconds.Value) || seconds.Value <= 0) return null;
        return TimeSpan.FromSeconds(Math.Min(seconds.Value, 86400));
    }

    private static HttpClient CreateClient()
    {
        var handler = new HttpClientHandler { AllowAutoRedirect = false };
        return new HttpClient(handler, disposeHandler: true) { Timeout = Timeout.InfiniteTimeSpan };
    }
}
