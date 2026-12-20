using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;

namespace Downpour.Core;

/// <summary>Result of a k-anonymity password check. Neither the password nor its full hash is kept.</summary>
public sealed record PwnedPasswordCheck(string Sha1Prefix, long Count)
{
    public bool IsExposed => Count > 0;
}

/// <summary>
/// Free Have I Been Pwned Pwned Passwords range client. The password is hashed with SHA-1 on this PC and only the
/// first five uppercase hex characters are sent to <c>https://api.pwnedpasswords.com/range/{prefix}</c> (k-anonymity);
/// the password, its full hash, and its suffix never leave this process. Responses are padded so the server does not
/// learn which suffix was requested. Fixed HTTPS host, no redirects, 10-second timeout, 4 MiB bound, strict parser.
/// </summary>
public sealed class PwnedPasswordsClient(HttpClient? httpClient = null)
{
    public const string RangeHost = "api.pwnedpasswords.com";
    public const string RangeUrl = "https://api.pwnedpasswords.com/range/";
    public const string UserAgent = "DownpourNext-IdentityWatch/1.0";
    public const int MaximumPayloadBytes = 4 * 1024 * 1024;
    public const int MaximumRangeEntries = 100_000;
    public const int MaximumPasswordLength = 1024;

    private static readonly Regex PrefixPattern = new("^[0-9A-Fa-f]{5}$", RegexOptions.Compiled | RegexOptions.CultureInvariant);
    private static readonly Regex EntryPattern = new("^([0-9A-Fa-f]{35}):([0-9]{1,10})$", RegexOptions.Compiled | RegexOptions.CultureInvariant);
    private static readonly HttpClient SharedClient = CreateClient();
    private readonly HttpClient _httpClient = httpClient ?? SharedClient;

    /// <summary>SHA-1 is required only because the Pwned Passwords range API is indexed by SHA-1. Computed locally.</summary>
    public static string HashHex(string password)
    {
        ArgumentNullException.ThrowIfNull(password);
        return Convert.ToHexString(SHA1.HashData(Encoding.UTF8.GetBytes(password)));
    }

    /// <summary>Checks one password without transmitting it or its full hash.</summary>
    public async Task<PwnedPasswordCheck> CheckAsync(string password, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(password);
        if (password.Length is 0 or > MaximumPasswordLength)
            throw new ArgumentException("The password must contain between 1 and 1024 characters.", nameof(password));
        var hash = HashHex(password);
        var prefix = hash[..5];
        var suffix = hash[5..];
        var entries = await FetchRangeAsync(prefix, cancellationToken).ConfigureAwait(false);
        return new PwnedPasswordCheck(prefix, entries.TryGetValue(suffix, out var count) ? count : 0);
    }

    /// <summary>Fetches and parses one SHA-1 hash prefix range with padding.</summary>
    public async Task<IReadOnlyDictionary<string, long>> FetchRangeAsync(string prefix, CancellationToken cancellationToken = default)
    {
        if (prefix is null || !PrefixPattern.IsMatch(prefix))
            throw new ArgumentException("The SHA-1 prefix must be five hexadecimal characters.", nameof(prefix));
        var normalized = prefix.ToUpperInvariant();
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timeout.CancelAfter(TimeSpan.FromSeconds(10));
        using var request = new HttpRequestMessage(HttpMethod.Get, RangeUrl + normalized);
        request.Headers.TryAddWithoutValidation("User-Agent", UserAgent);
        request.Headers.TryAddWithoutValidation("Add-Padding", "true");
        request.Headers.Accept.ParseAdd("text/plain");
        using var response = await _httpClient.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, timeout.Token).ConfigureAwait(false);
        var finalUri = response.RequestMessage?.RequestUri;
        if (finalUri is null || finalUri.Scheme != Uri.UriSchemeHttps
            || !finalUri.Host.Equals(RangeHost, StringComparison.OrdinalIgnoreCase)
            || !finalUri.AbsolutePath.Equals("/range/" + normalized, StringComparison.Ordinal))
            throw new InvalidDataException("The Pwned Passwords response came from an unexpected address.");
        if (response.StatusCode != HttpStatusCode.OK)
            throw new HttpRequestException($"Pwned Passwords returned HTTP {(int)response.StatusCode}.");
        return ParseRange(await BoundedHttpContent.ReadAsync(response, "text/plain", MaximumPayloadBytes, timeout.Token).ConfigureAwait(false));
    }

    /// <summary>
    /// Strict parser for range lines (<c>SUFFIX:COUNT</c>, CRLF or LF). Padded count-0 entries are dropped so they can
    /// never be reported as a match. Malformed input surfaces as <see cref="InvalidDataException"/> only.
    /// </summary>
    public static IReadOnlyDictionary<string, long> ParseRange(ReadOnlyMemory<byte> payload)
    {
        if (payload.Length is 0 or > MaximumPayloadBytes)
            throw new InvalidDataException("The Pwned Passwords payload is empty or exceeds the configured size limit.");
        string text;
        try
        {
            text = new UTF8Encoding(false, true).GetString(payload.Span);
        }
        catch (DecoderFallbackException exception)
        {
            throw new InvalidDataException("The Pwned Passwords payload is not valid UTF-8.", exception);
        }
        var entries = new Dictionary<string, long>(StringComparer.Ordinal);
        var lines = text.Split('\n');
        var lineCount = 0;
        for (var index = 0; index < lines.Length; index++)
        {
            var line = lines[index];
            if (line.EndsWith('\r')) line = line[..^1];
            if (line.Length == 0)
            {
                if (index == lines.Length - 1) continue;
                throw new InvalidDataException("The Pwned Passwords payload contains an empty line.");
            }
            if (++lineCount > MaximumRangeEntries)
                throw new InvalidDataException("The Pwned Passwords payload contains too many entries.");
            var match = EntryPattern.Match(line);
            if (!match.Success) throw new InvalidDataException("The Pwned Passwords payload contains a malformed entry.");
            if (!long.TryParse(match.Groups[2].Value, out var count) || count < 0)
                throw new InvalidDataException("The Pwned Passwords payload contains an invalid count.");
            var suffix = match.Groups[1].Value.ToUpperInvariant();
            if (!entries.TryAdd(suffix, count))
                throw new InvalidDataException("The Pwned Passwords payload contains a duplicate entry.");
        }
        foreach (var suffix in entries.Where(pair => pair.Value == 0).Select(pair => pair.Key).ToArray()) entries.Remove(suffix);
        return entries;
    }

    private static HttpClient CreateClient()
    {
        var handler = new HttpClientHandler { AllowAutoRedirect = false };
        return new HttpClient(handler, disposeHandler: true) { Timeout = Timeout.InfiniteTimeSpan };
    }
}
