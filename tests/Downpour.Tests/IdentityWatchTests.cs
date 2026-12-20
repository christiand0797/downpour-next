using System.Net;
using System.Text;
using Downpour.Contracts;
using Downpour.Core;
using Downpour.Service;

namespace Downpour.Tests;

public sealed class IdentityWatchRulesTests : IDisposable
{
    private readonly string _folder = Directory.CreateTempSubdirectory("dp-identity-rules-").FullName;

    public void Dispose()
    {
        try { Directory.Delete(_folder, recursive: true); } catch (IOException) { }
    }

    [Fact]
    public void AccountsAreNormalizedAndEmailsDetected()
    {
        Assert.True(IdentityWatchRules.TryNormalizeAccount("  alice@example.com  ", out var email));
        Assert.Equal("alice@example.com", email);
        Assert.True(IdentityWatchRules.TryNormalizeAccount("alice_user", out var user));
        Assert.Equal("alice_user", user);
        Assert.True(IdentityWatchRules.TryNormalizeAccount("+1-555-0100", out var phone));
        Assert.Equal("+1-555-0100", phone);

        Assert.False(IdentityWatchRules.TryNormalizeAccount("", out _));
        Assert.False(IdentityWatchRules.TryNormalizeAccount("ab", out _));
        Assert.False(IdentityWatchRules.TryNormalizeAccount("has space@example.com", out _));
        Assert.False(IdentityWatchRules.TryNormalizeAccount("bad\nname@example.com", out _));
        Assert.False(IdentityWatchRules.TryNormalizeAccount("a\u202Eb@example.com", out _));
        Assert.False(IdentityWatchRules.TryNormalizeAccount(new string('a', 255), out _));
        Assert.False(IdentityWatchRules.TryNormalizeAccount(null, out _));

        Assert.True(IdentityWatchRules.LooksLikeEmail("alice@example.com"));
        Assert.False(IdentityWatchRules.LooksLikeEmail("alice"));
        Assert.False(IdentityWatchRules.LooksLikeEmail("alice_user"));
        Assert.False(IdentityWatchRules.LooksLikeEmail("@example.com"));
        Assert.False(IdentityWatchRules.LooksLikeEmail("alice@example"));
        Assert.False(IdentityWatchRules.LooksLikeEmail("alice@exa@mple.com"));
        Assert.False(IdentityWatchRules.LooksLikeEmail("alice@.com"));
    }

    [Fact]
    public void HibpKeyIsAllowedAndSeparateFromLookupProviders()
    {
        var requestId = Guid.NewGuid().ToString("D");
        Assert.NotNull(SensorSettingsPipeWorker.ParseStrictRequest(Encoding.UTF8.GetBytes($$"""{"schemaVersion":1,"requestId":"{{requestId}}","key":"apiKey.hibp","value":true,"secret":"abc"}""")));
        Assert.True(SensorSettingKeys.IsApiKey("apiKey.hibp", out var service));
        Assert.Equal(IdentityServices.Hibp, service);
        Assert.Contains(IdentityServices.Hibp, SensorSettingKeys.ApiKeyServices);
        Assert.DoesNotContain(IdentityServices.Hibp, IntelServices.All);

        var path = Path.Combine(_folder, "keys.json");
        var keys = new IntelKeyStore(path);
        const string secret = "0123456789abcdef0123456789abcdef";
        Assert.True(keys.Set(IdentityServices.Hibp, secret));
        Assert.Contains(IdentityServices.Hibp, keys.ConfiguredServices);
        Assert.Equal(secret, new IntelKeyStore(path).Get(IdentityServices.Hibp));
        Assert.DoesNotContain(secret, File.ReadAllText(path));
        Assert.True(keys.Set(IdentityServices.Hibp, null));
        Assert.DoesNotContain(IdentityServices.Hibp, keys.ConfiguredServices);
    }
}

public sealed class PwnedPasswordsClientTests
{
    private const string PasswordHash = "5BAA61E4C9B93F3F0682250B6CF8331B7EE68FD8";
    private const string PasswordSuffix = "1E4C9B93F3F0682250B6CF8331B7EE68FD8";

    [Fact]
    public void KnownVectorMatchesPasswordHash()
    {
        Assert.Equal(PasswordHash, PwnedPasswordsClient.HashHex("password"));
        Assert.Equal("5BAA6", PasswordHash[..5]);
        Assert.Equal(PasswordSuffix, PasswordHash[5..]);
    }

    [Fact]
    public async Task CheckSendsOnlyTheHashPrefixAndParsesTheCount()
    {
        var handler = new CaptureHandler(_ => TextResponse(
            $"{PasswordSuffix}:52373976\r\n" +
            "00000000000000000000000000000000001:0\r\n" +
            "00000000000000000000000000000000002:7\r\n"));
        var client = new PwnedPasswordsClient(new HttpClient(handler));

        var result = await client.CheckAsync("password");

        Assert.True(result.IsExposed);
        Assert.Equal(52373976, result.Count);
        Assert.Equal("5BAA6", result.Sha1Prefix);
        var request = Assert.Single(handler.Requests);
        Assert.Equal("https://api.pwnedpasswords.com/range/5BAA6", request.Url);
        Assert.Equal("true", request.AddPadding);
        Assert.Contains("DownpourNext", request.UserAgent);
        Assert.Equal("/range/5BAA6", new Uri(request.Url).AbsolutePath);
        Assert.DoesNotContain("password", new Uri(request.Url).AbsolutePath, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain(PasswordSuffix, request.Url, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task PaddedZeroEntriesAndMissingSuffixAreNotExposed()
    {
        var handler = new CaptureHandler(_ => TextResponse("00000000000000000000000000000000001:0\r\n00000000000000000000000000000000002:4\r\n"));
        var client = new PwnedPasswordsClient(new HttpClient(handler));

        var result = await client.CheckAsync("password");

        Assert.False(result.IsExposed);
        Assert.Equal(0, result.Count);
        var entries = PwnedPasswordsClient.ParseRange(Encoding.UTF8.GetBytes($"{PasswordSuffix.ToLowerInvariant()}:9\n"));
        Assert.Equal(9, entries[PasswordSuffix]);
    }

    [Fact]
    public async Task LowercasePrefixIsNormalizedInTheRequest()
    {
        var handler = new CaptureHandler(_ => TextResponse($"{PasswordSuffix}:1\r\n"));
        var client = new PwnedPasswordsClient(new HttpClient(handler));

        var entries = await client.FetchRangeAsync("5baa6");

        Assert.Equal("https://api.pwnedpasswords.com/range/5BAA6", Assert.Single(handler.Requests).Url);
        Assert.Equal(1, entries[PasswordSuffix]);
    }

    [Theory]
    [InlineData("")]
    [InlineData("not-a-hash")]
    [InlineData("5BAA6\r\n1E4C9B93F3F0682250B6CF8331B7EE68FD8:5")]
    [InlineData("5BAA6:1:2")]
    [InlineData("00000000000000000000000000000000001:0\n\n00000000000000000000000000000000002:1")]
    [InlineData("00000000000000000000000000000000001:1\n00000000000000000000000000000000001:2")]
    [InlineData("00000000000000000000000000000000001:12345678901")]
    public void MalformedRangePayloadsAreRejected(string body)
    {
        Assert.Throws<InvalidDataException>(() => PwnedPasswordsClient.ParseRange(Encoding.UTF8.GetBytes(body)));
    }

    [Fact]
    public async Task InvalidInputsAndUnexpectedResponsesAreRejected()
    {
        var handler = new CaptureHandler(_ => TextResponse($"{PasswordSuffix}:1\r\n"));
        var client = new PwnedPasswordsClient(new HttpClient(handler));

        await Assert.ThrowsAsync<ArgumentException>(() => client.CheckAsync(""));
        await Assert.ThrowsAsync<ArgumentException>(() => client.CheckAsync(new string('a', PwnedPasswordsClient.MaximumPasswordLength + 1)));
        await Assert.ThrowsAsync<ArgumentException>(() => client.FetchRangeAsync("XYZ"));
        Assert.Empty(handler.Requests);

        var wrongType = new PwnedPasswordsClient(new HttpClient(new CaptureHandler(_ => new HttpResponseMessage(HttpStatusCode.OK)
        {
            Content = new StringContent("[]", Encoding.UTF8, "application/json"),
        })));
        await Assert.ThrowsAsync<InvalidDataException>(() => wrongType.CheckAsync("password"));

        var wrongHost = new PwnedPasswordsClient(new HttpClient(new CaptureHandler(_ =>
        {
            var response = TextResponse($"{PasswordSuffix}:1\r\n");
            response.RequestMessage = new HttpRequestMessage(HttpMethod.Get, "https://evil.example/range/5BAA6");
            return response;
        })));
        await Assert.ThrowsAsync<InvalidDataException>(() => wrongHost.CheckAsync("password"));

        var serverError = new PwnedPasswordsClient(new HttpClient(new CaptureHandler(_ => new HttpResponseMessage(HttpStatusCode.InternalServerError))));
        await Assert.ThrowsAsync<HttpRequestException>(() => serverError.CheckAsync("password"));

        var oversized = new PwnedPasswordsClient(new HttpClient(new CaptureHandler(_ =>
        {
            var response = TextResponse($"{PasswordSuffix}:1\r\n");
            response.Content.Headers.ContentLength = PwnedPasswordsClient.MaximumPayloadBytes + 1;
            return response;
        })));
        await Assert.ThrowsAsync<InvalidDataException>(() => oversized.CheckAsync("password"));
    }

    private static HttpResponseMessage TextResponse(string body)
    {
        var response = new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent(body, Encoding.UTF8, "text/plain") };
        response.Content.Headers.ContentType = new System.Net.Http.Headers.MediaTypeHeaderValue("text/plain") { CharSet = "utf-8" };
        return response;
    }
}

public sealed class HibpClientTests
{
    private const string Key = "0123456789abcdef0123456789abcdef";
    private const string BreachAdobe = """{"Name":"Adobe","Title":"Adobe","Domain":"adobe.com","BreachDate":"2013-10-04","AddedDate":"2013-12-04T00:00:00Z","PwnCount":152445165,"Description":"<a href=\"https://example.test\">html</a>","DataClasses":["Email addresses","Passwords"],"IsVerified":true,"IsSensitive":false,"IsRetired":false,"IsFabricated":false}""";
    private const string BreachStratfor = """{"Name":"Stratfor","Title":"Stratfor","Domain":"stratfor.com","BreachDate":"2011-12-24","PwnCount":10,"DataClasses":[],"IsVerified":true}""";

    [Fact]
    public async Task BreachLookupSendsKeyAndParsesAndSortsRecords()
    {
        var handler = new CaptureHandler(_ => JsonResponse($"[{BreachStratfor},{BreachAdobe}]"));
        var client = new HibpClient(new HttpClient(handler));

        var breaches = await client.GetBreachesAsync(Key, "alice@example.com");

        Assert.Equal(2, breaches.Count);
        Assert.Equal("Adobe", breaches[0].Name);
        Assert.Equal("2013-10-04", breaches[0].BreachDate);
        Assert.Equal(152445165, breaches[0].PwnCount);
        Assert.Equal(new[] { "Email addresses", "Passwords" }, breaches[0].DataClasses);
        Assert.True(breaches[0].IsVerified);
        Assert.Equal("Stratfor", breaches[1].Name);
        Assert.False(breaches[1].IsSensitive);
        Assert.Equal("stratfor.com", breaches[1].Domain);
        var request = Assert.Single(handler.Requests);
        Assert.Equal("https://haveibeenpwned.com/api/v3/breachedaccount/alice%40example.com?truncateResponse=false&includeUnverified=true", request.Url);
        Assert.Equal(Key, request.ApiKey);
        Assert.Contains("DownpourNext", request.UserAgent);
        Assert.DoesNotContain("<a", breaches[0].ToString());

        var unverified = Assert.Single(HibpClient.ParseBreaches(Encoding.UTF8.GetBytes("""[{"Name":"UnverifiedOne","Title":"UnverifiedOne","Domain":"","BreachDate":"2020-01-01","PwnCount":1,"DataClasses":[]}]""")));
        Assert.False(unverified.IsVerified);
    }

    [Fact]
    public async Task PasteLookupSendsKeyAndParsesNullableFields()
    {
        const string body = """[{"Source":"Pastebin","Id":"OLD1","Title":null,"Date":null,"EmailCount":3},{"Source":"Pastebin","Id":"NEW1","Title":"Dump","Date":"2016-01-01T00:00:00Z","EmailCount":42}]""";
        var handler = new CaptureHandler(_ => JsonResponse(body));
        var client = new HibpClient(new HttpClient(handler));

        var pastes = await client.GetPastesAsync(Key, "alice@example.com");

        Assert.Equal(2, pastes.Count);
        Assert.Equal("NEW1", pastes[0].Id);
        Assert.Equal("2016-01-01T00:00:00Z", pastes[0].Date);
        Assert.Equal("Dump", pastes[0].Title);
        Assert.Equal(42, pastes[0].EmailCount);
        Assert.Null(pastes[1].Title);
        Assert.Null(pastes[1].Date);
        var request = Assert.Single(handler.Requests);
        Assert.Equal("https://haveibeenpwned.com/api/v3/pasteaccount/alice%40example.com", request.Url);
        Assert.Equal(Key, request.ApiKey);
    }

    [Fact]
    public async Task NotFoundMeansNoRecords()
    {
        var handler = new CaptureHandler(_ => new HttpResponseMessage(HttpStatusCode.NotFound));
        var client = new HibpClient(new HttpClient(handler));

        Assert.Empty(await client.GetBreachesAsync(Key, "alice@example.com"));
        Assert.Empty(await client.GetPastesAsync(Key, "alice@example.com"));
    }

    [Theory]
    [InlineData(HttpStatusCode.Unauthorized, HibpFailure.InvalidKey)]
    [InlineData(HttpStatusCode.Forbidden, HibpFailure.Forbidden)]
    [InlineData(HttpStatusCode.BadRequest, HibpFailure.BadRequest)]
    [InlineData(HttpStatusCode.ServiceUnavailable, HibpFailure.Unavailable)]
    [InlineData(HttpStatusCode.InternalServerError, HibpFailure.Unavailable)]
    [InlineData((HttpStatusCode)418, HibpFailure.HttpError)]
    public async Task ErrorStatusesMapToTypedFailuresWithoutLeakingTheKey(HttpStatusCode status, HibpFailure expected)
    {
        var client = new HibpClient(new HttpClient(new CaptureHandler(_ => new HttpResponseMessage(status))));

        var exception = await Assert.ThrowsAsync<HibpApiException>(() => client.GetBreachesAsync(Key, "alice@example.com"));

        Assert.Equal(expected, exception.Failure);
        Assert.Equal((int)status, exception.StatusCode);
        Assert.DoesNotContain(Key, exception.Message);
    }

    [Fact]
    public async Task RateLimitReportsRetryAfterAndStopsTheCheck()
    {
        var handler = new CaptureHandler(_ =>
        {
            var response = new HttpResponseMessage(HttpStatusCode.TooManyRequests);
            response.Headers.TryAddWithoutValidation("Retry-After", "30");
            return response;
        });
        var client = new HibpClient(new HttpClient(handler));

        var exception = await Assert.ThrowsAsync<HibpApiException>(() => client.GetBreachesAsync(Key, "alice@example.com"));

        Assert.Equal(HibpFailure.RateLimited, exception.Failure);
        Assert.Equal(TimeSpan.FromSeconds(30), exception.RetryAfter);
        Assert.Contains("Wait 30 seconds", exception.Message);
    }

    [Fact]
    public async Task MalformedOversizedOrUnexpectedResponsesAreRejected()
    {
        var html = new HibpClient(new HttpClient(new CaptureHandler(_ =>
        {
            var response = new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent("<html>no</html>", Encoding.UTF8, "text/html") };
            return response;
        })));
        await Assert.ThrowsAsync<InvalidDataException>(() => html.GetBreachesAsync(Key, "alice@example.com"));

        var badJson = new HibpClient(new HttpClient(new CaptureHandler(_ => JsonResponse("{not json"))));
        await Assert.ThrowsAsync<InvalidDataException>(() => badJson.GetBreachesAsync(Key, "alice@example.com"));

        var emptyRecord = new HibpClient(new HttpClient(new CaptureHandler(_ => JsonResponse("[{}]"))));
        await Assert.ThrowsAsync<InvalidDataException>(() => emptyRecord.GetBreachesAsync(Key, "alice@example.com"));

        var badDateJson = BreachAdobe.Replace("2013-10-04", "04/10/2013");
        var badDate = new HibpClient(new HttpClient(new CaptureHandler(_ => JsonResponse(badDateJson))));
        await Assert.ThrowsAsync<InvalidDataException>(() => badDate.GetBreachesAsync(Key, "alice@example.com"));

        var badPaste = new HibpClient(new HttpClient(new CaptureHandler(_ => JsonResponse("""[{"Source":"Pastebin","Id":"X","Title":null,"Date":"yesterday","EmailCount":1}]"""))));
        await Assert.ThrowsAsync<InvalidDataException>(() => badPaste.GetPastesAsync(Key, "alice@example.com"));

        var wrongHost = new HibpClient(new HttpClient(new CaptureHandler(_ =>
        {
            var response = JsonResponse($"[{BreachAdobe}]");
            response.RequestMessage = new HttpRequestMessage(HttpMethod.Get, "https://evil.example/api/v3/breachedaccount/alice%40example.com");
            return response;
        })));
        var wrongHostError = await Assert.ThrowsAsync<HibpApiException>(() => wrongHost.GetBreachesAsync(Key, "alice@example.com"));
        Assert.Equal(HibpFailure.InvalidResponse, wrongHostError.Failure);

        var tooMany = "[" + string.Join(",", Enumerable.Repeat(BreachAdobe, IdentityWatchRules.MaximumBreaches + 1)) + "]";
        Assert.Throws<InvalidDataException>(() => HibpClient.ParseBreaches(Encoding.UTF8.GetBytes(tooMany)));
        Assert.Throws<InvalidDataException>(() => HibpClient.ParseBreaches(Encoding.UTF8.GetBytes("")));
        Assert.Throws<InvalidDataException>(() => HibpClient.ParseBreaches(Encoding.UTF8.GetBytes($"[{BreachAdobe},{BreachAdobe}]")));
    }

    [Fact]
    public async Task InvalidKeysAndAccountsAreRejectedLocally()
    {
        var handler = new CaptureHandler(_ => JsonResponse("[]"));
        var client = new HibpClient(new HttpClient(handler));

        await Assert.ThrowsAsync<ArgumentException>(() => client.GetBreachesAsync("", "alice@example.com"));
        await Assert.ThrowsAsync<ArgumentException>(() => client.GetBreachesAsync("has space", "alice@example.com"));
        await Assert.ThrowsAsync<ArgumentException>(() => client.GetBreachesAsync(new string('a', 257), "alice@example.com"));
        await Assert.ThrowsAsync<ArgumentException>(() => client.GetBreachesAsync(Key, "has space@example.com"));
        await Assert.ThrowsAsync<ArgumentException>(() => client.GetBreachesAsync(Key, " alice@example.com"));
        Assert.Empty(handler.Requests);
    }

    private static HttpResponseMessage JsonResponse(string body) =>
        new(HttpStatusCode.OK) { Content = new StringContent(body, Encoding.UTF8, "application/json") };
}

public sealed class IdentityWatchManagerTests
{
    [Fact]
    public async Task WatchListAddsRemovesClearsAndPersistsEncrypted()
    {
        using var harness = new Harness(_ => JsonResponse("[]"));

        var added = await harness.Send(IdentityWatchOperations.Add, "  alice@example.com ");
        Assert.True(added.Accepted);
        Assert.Equal(IdentityWatchResultCodes.Added, added.ResultCode);
        Assert.Equal("alice@example.com", Assert.Single(added.Snapshot!.Accounts).Account);
        Assert.False(added.Snapshot.KeyConfigured);

        var duplicate = await harness.Send(IdentityWatchOperations.Add, "ALICE@example.com");
        Assert.False(duplicate.Accepted);
        Assert.Equal(IdentityWatchResultCodes.Duplicate, duplicate.ResultCode);
        Assert.Single(duplicate.Snapshot!.Accounts);

        var invalid = await harness.Send(IdentityWatchOperations.Add, "ab");
        Assert.False(invalid.Accepted);
        Assert.Equal(IdentityWatchResultCodes.InvalidAccount, invalid.ResultCode);

        var text = File.ReadAllText(harness.StorePath);
        Assert.DoesNotContain("alice@example.com", text);

        var reloaded = harness.NewManager();
        var snapshot = await reloaded.HandleAsync(new IdentityWatchRequest(1, Guid.NewGuid(), IdentityWatchOperations.Snapshot));
        Assert.True(snapshot.Accepted);
        Assert.Equal("alice@example.com", Assert.Single(snapshot.Snapshot!.Accounts).Account);

        var removed = await harness.Send(IdentityWatchOperations.Remove, "alice@example.com");
        Assert.True(removed.Accepted);
        Assert.Equal(IdentityWatchResultCodes.Removed, removed.ResultCode);
        Assert.Empty(removed.Snapshot!.Accounts);

        var missing = await harness.Send(IdentityWatchOperations.Remove, "alice@example.com");
        Assert.False(missing.Accepted);
        Assert.Equal(IdentityWatchResultCodes.NotFound, missing.ResultCode);

        await harness.Send(IdentityWatchOperations.Add, "alice@example.com");
        var cleared = await harness.Send(IdentityWatchOperations.Clear);
        Assert.True(cleared.Accepted);
        Assert.Equal(IdentityWatchResultCodes.Cleared, cleared.ResultCode);
        Assert.Empty(cleared.Snapshot!.Accounts);
        Assert.Empty((await harness.Send(IdentityWatchOperations.Snapshot)).Snapshot!.Accounts);
    }

    [Fact]
    public async Task WatchListIsLimitedToTenAccounts()
    {
        using var harness = new Harness(_ => JsonResponse("[]"));
        for (var index = 0; index < IdentityWatchRules.MaximumAccounts; index++)
        {
            var response = await harness.Send(IdentityWatchOperations.Add, $"user{index}@example.com");
            Assert.True(response.Accepted, response.ResultCode);
        }
        var eleventh = await harness.Send(IdentityWatchOperations.Add, "eleventh@example.com");
        Assert.False(eleventh.Accepted);
        Assert.Equal(IdentityWatchResultCodes.Limit, eleventh.ResultCode);
        Assert.Equal(IdentityWatchRules.MaximumAccounts, eleventh.Snapshot!.Accounts.Count);
    }

    [Fact]
    public async Task CheckWithoutKeyMakesNoRequest()
    {
        using var harness = new Harness(_ => JsonResponse("[]"));
        await harness.Send(IdentityWatchOperations.Add, "alice@example.com");

        var response = await harness.Send(IdentityWatchOperations.Check, "alice@example.com");

        Assert.False(response.Accepted);
        Assert.Equal(IdentityWatchResultCodes.KeyMissing, response.ResultCode);
        Assert.Empty(harness.Handler.Requests);
        var account = Assert.Single(response.Snapshot!.Accounts);
        Assert.Null(account.CheckedAtUtc);
        Assert.Null(account.LastError);
    }

    [Fact]
    public async Task EmailCheckFetchesBreachesAndPastesWithSpacingAndPersists()
    {
        using var harness = new Harness(request => request.RequestUri!.AbsolutePath.Contains("breachedaccount")
            ? JsonResponse($"[{HibpClientTests_Data.BreachAdobe}]")
            : JsonResponse(HibpClientTests_Data.PasteJson));
        harness.Keys.Set(IdentityServices.Hibp, "0123456789abcdef0123456789abcdef");
        await harness.Send(IdentityWatchOperations.Add, "alice@example.com");

        var response = await harness.Send(IdentityWatchOperations.Check, "alice@example.com");

        Assert.True(response.Accepted);
        Assert.Equal(IdentityWatchResultCodes.Checked, response.ResultCode);
        Assert.True(response.Snapshot!.KeyConfigured);
        var account = Assert.Single(response.Snapshot.Accounts);
        Assert.Equal("Adobe", Assert.Single(account.Breaches).Name);
        Assert.Equal("ABC123", Assert.Single(account.Pastes).Id);
        Assert.True(account.PastesChecked);
        Assert.Null(account.LastError);
        Assert.Equal(harness.Now, account.CheckedAtUtc);
        Assert.Equal(2, harness.Handler.Requests.Count);
        Assert.Contains("breachedaccount", harness.Handler.Requests[0].Url);
        Assert.Contains("pasteaccount", harness.Handler.Requests[1].Url);
        Assert.All(harness.Handler.Requests, request =>
        {
            Assert.Equal("0123456789abcdef0123456789abcdef", request.ApiKey);
            Assert.Contains("DownpourNext", request.UserAgent);
        });
        Assert.Equal(new[] { TimeSpan.FromMilliseconds(7000) }, harness.Delays);
        var fileText = File.ReadAllText(harness.StorePath);
        Assert.DoesNotContain("alice@example.com", fileText);
        Assert.DoesNotContain("0123456789abcdef0123456789abcdef", fileText);

        var reloaded = await harness.NewManager().HandleAsync(new IdentityWatchRequest(1, Guid.NewGuid(), IdentityWatchOperations.Snapshot));
        var restored = Assert.Single(reloaded.Snapshot!.Accounts);
        Assert.Equal("Adobe", Assert.Single(restored.Breaches).Name);
        Assert.Equal("ABC123", Assert.Single(restored.Pastes).Id);
    }

    [Fact]
    public async Task UsernameCheckSkipsThePasteLookup()
    {
        using var harness = new Harness(request =>
        {
            Assert.Contains("breachedaccount", request.RequestUri!.AbsolutePath);
            return new HttpResponseMessage(HttpStatusCode.NotFound);
        });
        harness.Keys.Set(IdentityServices.Hibp, "0123456789abcdef0123456789abcdef");
        await harness.Send(IdentityWatchOperations.Add, "alice_user");

        var response = await harness.Send(IdentityWatchOperations.Check, "alice_user");

        Assert.True(response.Accepted);
        Assert.Equal(IdentityWatchResultCodes.Checked, response.ResultCode);
        var account = Assert.Single(response.Snapshot!.Accounts);
        Assert.False(account.PastesChecked);
        Assert.Empty(account.Breaches);
        Assert.Empty(account.Pastes);
        Assert.NotNull(account.CheckedAtUtc);
        Assert.Single(harness.Handler.Requests);
    }

    [Fact]
    public async Task FailedCheckKeepsPreviousResultsAndShowsTheError()
    {
        static HttpResponseMessage Respond(HttpRequestMessage request) =>
            request.RequestUri!.AbsolutePath.Contains("breachedaccount")
                ? JsonResponse($"[{HibpClientTests_Data.BreachAdobe}]")
                : new HttpResponseMessage(HttpStatusCode.NotFound);
        using var harness = new Harness(Respond);
        harness.Keys.Set(IdentityServices.Hibp, "0123456789abcdef0123456789abcdef");
        await harness.Send(IdentityWatchOperations.Add, "alice@example.com");
        var first = await harness.Send(IdentityWatchOperations.Check, "alice@example.com");
        var firstCheckedAt = Assert.Single(first.Snapshot!.Accounts).CheckedAtUtc;
        harness.Advance(TimeSpan.FromSeconds(5));

        harness.Handler.Respond = _ => new HttpResponseMessage(HttpStatusCode.Unauthorized);
        var failed = await harness.Send(IdentityWatchOperations.Check, "alice@example.com");

        Assert.False(failed.Accepted);
        Assert.Equal(IdentityWatchResultCodes.KeyInvalid, failed.ResultCode);
        var account = Assert.Single(failed.Snapshot!.Accounts);
        Assert.NotNull(account.LastError);
        Assert.Contains("401", account.LastError);
        Assert.Equal(harness.Now, account.LastErrorAtUtc);
        Assert.Equal(firstCheckedAt, account.CheckedAtUtc);
        Assert.Equal("Adobe", Assert.Single(account.Breaches).Name);
        Assert.Equal(3, harness.Handler.Requests.Count);

        var reloaded = Assert.Single((await harness.NewManager().HandleAsync(new IdentityWatchRequest(1, Guid.NewGuid(), IdentityWatchOperations.Snapshot))).Snapshot!.Accounts);
        Assert.NotNull(reloaded.LastError);

        harness.Handler.Respond = Respond;
        harness.Advance(TimeSpan.FromSeconds(5));
        var recovered = await harness.Send(IdentityWatchOperations.Check, "alice@example.com");
        Assert.True(recovered.Accepted);
        Assert.Equal(IdentityWatchResultCodes.Checked, recovered.ResultCode);
        var recoveredAccount = Assert.Single(recovered.Snapshot!.Accounts);
        Assert.Null(recoveredAccount.LastError);
        Assert.Equal(harness.Now, recoveredAccount.CheckedAtUtc);
        Assert.Equal("Adobe", Assert.Single(recoveredAccount.Breaches).Name);
    }

    [Fact]
    public async Task RateLimitBlocksFurtherChecksUntilRetryAfterPasses()
    {
        using var harness = new Harness(_ =>
        {
            var response = new HttpResponseMessage(HttpStatusCode.TooManyRequests);
            response.Headers.TryAddWithoutValidation("Retry-After", "30");
            return response;
        });
        harness.Keys.Set(IdentityServices.Hibp, "0123456789abcdef0123456789abcdef");
        await harness.Send(IdentityWatchOperations.Add, "alice@example.com");

        var limited = await harness.Send(IdentityWatchOperations.Check, "alice@example.com");
        Assert.False(limited.Accepted);
        Assert.Equal(IdentityWatchResultCodes.RateLimited, limited.ResultCode);
        Assert.Contains("Wait 30 seconds", Assert.Single(limited.Snapshot!.Accounts).LastError);
        var requestCount = harness.Handler.Requests.Count;

        var blocked = await harness.Send(IdentityWatchOperations.Check, "alice@example.com");
        Assert.False(blocked.Accepted);
        Assert.Equal(IdentityWatchResultCodes.RateLimited, blocked.ResultCode);
        Assert.Equal(requestCount, harness.Handler.Requests.Count);

        harness.Advance(TimeSpan.FromSeconds(31));
        harness.Handler.Respond = _ => JsonResponse("[]");
        var resumed = await harness.Send(IdentityWatchOperations.Check, "alice@example.com");
        Assert.True(resumed.Accepted);
        Assert.Equal(IdentityWatchResultCodes.Checked, resumed.ResultCode);
        Assert.True(harness.Handler.Requests.Count > requestCount);
    }

    [Fact]
    public async Task TimeoutAndNetworkErrorsAreRecordedAsFailures()
    {
        using var harness = new Harness(_ => JsonResponse("[]"));
        harness.Keys.Set(IdentityServices.Hibp, "0123456789abcdef0123456789abcdef");
        await harness.Send(IdentityWatchOperations.Add, "alice@example.com");

        harness.Handler.Respond = _ => throw new TaskCanceledException("simulated timeout");
        var timeout = await harness.Send(IdentityWatchOperations.Check, "alice@example.com");
        Assert.False(timeout.Accepted);
        Assert.Equal(IdentityWatchResultCodes.Timeout, timeout.ResultCode);
        Assert.Contains("timed out", Assert.Single(timeout.Snapshot!.Accounts).LastError);

        harness.Handler.Respond = _ => throw new HttpRequestException("simulated offline");
        var offline = await harness.Send(IdentityWatchOperations.Check, "alice@example.com");
        Assert.False(offline.Accepted);
        Assert.Equal(IdentityWatchResultCodes.NetworkError, offline.ResultCode);
        Assert.Contains("Could not reach", Assert.Single(offline.Snapshot!.Accounts).LastError);
    }

    [Fact]
    public async Task UnreadableAndUnwritableStoresAreReported()
    {
        using (var harness = new Harness(_ => JsonResponse("[]")))
        {
            File.WriteAllBytes(harness.StorePath, [1, 2, 3, 4]);
            var response = await harness.Send(IdentityWatchOperations.Snapshot);
            Assert.False(response.Accepted);
            Assert.Equal(IdentityWatchResultCodes.StoreUnreadable, response.ResultCode);
            Assert.Null(response.Snapshot);
        }

        using (var harness = new Harness(_ => JsonResponse("[]"), missingStoreFolder: true))
        {
            var added = await harness.Send(IdentityWatchOperations.Add, "alice@example.com");
            Assert.False(added.Accepted);
            Assert.Equal(IdentityWatchResultCodes.StoreFailed, added.ResultCode);
            Assert.Empty(added.Snapshot!.Accounts);
        }
    }

    [Fact]
    public async Task CorrectedClockStillLoadsAndClearResetsUnreadableState()
    {
        using var harness = new Harness(request => request.RequestUri!.AbsolutePath.Contains("breachedaccount")
            ? JsonResponse($"[{HibpClientTests_Data.BreachAdobe}]")
            : new HttpResponseMessage(HttpStatusCode.NotFound));
        harness.Keys.Set(IdentityServices.Hibp, "0123456789abcdef0123456789abcdef");
        await harness.Send(IdentityWatchOperations.Add, "alice@example.com");
        var checkedResponse = await harness.Send(IdentityWatchOperations.Check, "alice@example.com");
        Assert.True(checkedResponse.Accepted);

        harness.SetNow(harness.Now.AddDays(-3));
        var reloaded = await harness.NewManager().HandleAsync(new IdentityWatchRequest(1, Guid.NewGuid(), IdentityWatchOperations.Snapshot));
        Assert.True(reloaded.Accepted);
        Assert.Equal(IdentityWatchResultCodes.Ok, reloaded.ResultCode);
        Assert.Equal("Adobe", Assert.Single(Assert.Single(reloaded.Snapshot!.Accounts).Breaches).Name);

        File.WriteAllBytes(harness.StorePath, [9, 9, 9]);
        var fresh = harness.NewManager();
        var unreadable = await fresh.HandleAsync(new IdentityWatchRequest(1, Guid.NewGuid(), IdentityWatchOperations.Snapshot));
        Assert.False(unreadable.Accepted);
        Assert.Equal(IdentityWatchResultCodes.StoreUnreadable, unreadable.ResultCode);
        var reset = await fresh.HandleAsync(new IdentityWatchRequest(1, Guid.NewGuid(), IdentityWatchOperations.Clear));
        Assert.True(reset.Accepted);
        Assert.Equal(IdentityWatchResultCodes.Cleared, reset.ResultCode);
        Assert.Empty(reset.Snapshot!.Accounts);
        var afterReset = await fresh.HandleAsync(new IdentityWatchRequest(1, Guid.NewGuid(), IdentityWatchOperations.Snapshot));
        Assert.True(afterReset.Accepted);
        Assert.Equal(IdentityWatchResultCodes.Ok, afterReset.ResultCode);
        Assert.Empty(afterReset.Snapshot!.Accounts);
    }

    [Fact]
    public async Task SnapshotValidationRejectsUnexpectedShapes()
    {
        var validBreach = new IdentityBreach("Adobe", "Adobe", "adobe.com", "2013-10-04", 10, ["Passwords"], true, false, false);
        var validAccount = new WatchedAccountResult("alice@example.com", DateTimeOffset.UtcNow, null, null, [validBreach], [], false);
        var valid = new IdentityWatchSnapshot(1, DateTimeOffset.UtcNow, true, [validAccount]);
        Assert.True(IdentityWatchClient.IsValid(valid));
        Assert.True(IdentityWatchClient.IsValid(new IdentityWatchResponse(1, Guid.NewGuid(), true, IdentityWatchResultCodes.Ok, valid)));

        Assert.False(IdentityWatchClient.IsValid(valid with { SchemaVersion = 2 }));
        Assert.False(IdentityWatchClient.IsValid(valid with { Accounts = Enumerable.Repeat(validAccount, IdentityWatchRules.MaximumAccounts + 1).ToArray() }));
        Assert.False(IdentityWatchClient.IsValid(valid with { Accounts = [validAccount, validAccount] }));
        Assert.False(IdentityWatchClient.IsValid(valid with { Accounts = [validAccount with { Account = " alice@example.com" }] }));
        Assert.False(IdentityWatchClient.IsValid(valid with { Accounts = [validAccount with { Breaches = [validBreach with { BreachDate = "2013-13-40" }] }] }));
        Assert.False(IdentityWatchClient.IsValid(valid with { Accounts = [validAccount with { Breaches = [validBreach with { Title = "" }] }] }));
        Assert.False(IdentityWatchClient.IsValid(valid with { Accounts = [validAccount with { Pastes = [new IdentityPaste("Pastebin", "X", null, null, 1)], PastesChecked = false }] }));
        Assert.False(IdentityWatchClient.IsValid(valid with { Accounts = [validAccount with { LastError = new string('x', 300) }] }));
        var future = new DateTimeOffset(2099, 1, 1, 0, 0, 0, TimeSpan.Zero);
        Assert.True(IdentityWatchClient.IsValid(valid with { GeneratedAtUtc = future, Accounts = [validAccount with { CheckedAtUtc = future }] }));
        Assert.False(IdentityWatchClient.IsValid(valid with { GeneratedAtUtc = new DateTimeOffset(2200, 1, 1, 0, 0, 0, TimeSpan.Zero) }));
        Assert.False(IdentityWatchClient.IsValid(new IdentityWatchResponse(1, Guid.NewGuid(), true, "", valid)));
        Assert.False(IdentityWatchClient.IsValid(new IdentityWatchResponse(1, Guid.NewGuid(), true, new string('x', 40), valid)));
        Assert.True(IdentityWatchClient.IsValid(new IdentityWatchResponse(1, Guid.NewGuid(), false, IdentityWatchResultCodes.StoreUnreadable, null)));
    }

    [Fact]
    public async Task RequestShapeIsCheckedDefensively()
    {
        using var harness = new Harness(_ => JsonResponse("[]"));
        var bad = await harness.Manager.HandleAsync(new IdentityWatchRequest(1, Guid.NewGuid(), IdentityWatchOperations.Add, "has space"));
        Assert.False(bad.Accepted);
        Assert.Equal(IdentityWatchResultCodes.InvalidAccount, bad.ResultCode);

        var wrongShape = await harness.Manager.HandleAsync(new IdentityWatchRequest(1, Guid.NewGuid(), IdentityWatchOperations.Snapshot, "alice@example.com"));
        Assert.False(wrongShape.Accepted);
        Assert.Equal(IdentityWatchResultCodes.InvalidRequest, wrongShape.ResultCode);

        var emptyId = await harness.Manager.HandleAsync(new IdentityWatchRequest(1, Guid.Empty, IdentityWatchOperations.Snapshot));
        Assert.False(emptyId.Accepted);
        Assert.Equal(IdentityWatchResultCodes.InvalidRequest, emptyId.ResultCode);

        var unknown = await harness.Manager.HandleAsync(new IdentityWatchRequest(1, Guid.NewGuid(), "delete"));
        Assert.False(unknown.Accepted);
        Assert.Equal(IdentityWatchResultCodes.InvalidRequest, unknown.ResultCode);
    }

    private sealed class Harness : IDisposable
    {
        private readonly string _folder = Directory.CreateTempSubdirectory("dp-identity-").FullName;

        public DateTimeOffset Now { get; private set; } = DateTimeOffset.UtcNow;
        public MutableHandler Handler { get; }
        public IntelKeyStore Keys { get; }
        public IdentityWatchStore Store { get; }
        public IdentityWatchManager Manager { get; }
        public List<TimeSpan> Delays { get; } = [];
        public string StorePath { get; }

        public Harness(Func<HttpRequestMessage, HttpResponseMessage> respond, TimeSpan? spacing = null, bool missingStoreFolder = false)
        {
            Handler = new MutableHandler(respond);
            Keys = new IntelKeyStore(Path.Combine(_folder, "keys.json"));
            StorePath = missingStoreFolder ? Path.Combine(_folder, "missing", "watch.dat") : Path.Combine(_folder, "watch.dat");
            Store = new IdentityWatchStore(StorePath);
            Manager = BuildManager(spacing);
        }

        public IdentityWatchManager NewManager(TimeSpan? spacing = null) => BuildManager(spacing);

        private IdentityWatchManager BuildManager(TimeSpan? spacing) => new(
            Store,
            Keys,
            new HibpClient(new HttpClient(Handler)),
            () => Now,
            spacing ?? TimeSpan.FromMilliseconds(7000),
            (delay, _) =>
            {
                Delays.Add(delay);
                Now += delay;
                return Task.CompletedTask;
            });

        public Task<IdentityWatchResponse> Send(string operation, string? account = null) =>
            Manager.HandleAsync(new IdentityWatchRequest(1, Guid.NewGuid(), operation, account));

        public void Advance(TimeSpan span) => Now += span;

        public void SetNow(DateTimeOffset value) => Now = value;

        public void Dispose()
        {
            try { Directory.Delete(_folder, recursive: true); } catch (IOException) { }
        }
    }

    private static HttpResponseMessage JsonResponse(string body) =>
        new(HttpStatusCode.OK) { Content = new StringContent(body, Encoding.UTF8, "application/json") };
}

internal static class HibpClientTests_Data
{
    public const string BreachAdobe = """{"Name":"Adobe","Title":"Adobe","Domain":"adobe.com","BreachDate":"2013-10-04","AddedDate":"2013-12-04T00:00:00Z","PwnCount":152445165,"Description":"<a href=\"https://example.test\">html</a>","DataClasses":["Email addresses","Passwords"],"IsVerified":true,"IsSensitive":false,"IsRetired":false,"IsFabricated":false}""";
    public const string PasteJson = """[{"Source":"Pastebin","Id":"ABC123","Title":"Dump","Date":"2016-01-01T00:00:00Z","EmailCount":42}]""";
}

public sealed class IdentityWatchPipeTests
{
    private static readonly Guid Id = Guid.Parse("12345678-1234-1234-1234-123456789abc");

    private static byte[] Json(string json) => Encoding.UTF8.GetBytes(json);

    [Fact]
    public void ClientRequestsRoundTripThroughStrictParsing()
    {
        IdentityWatchRequest[] requests =
        [
            new(1, Id, IdentityWatchOperations.Snapshot),
            new(1, Id, IdentityWatchOperations.Clear),
            new(1, Id, IdentityWatchOperations.Add, "alice@example.com"),
            new(1, Id, IdentityWatchOperations.Remove, "alice_user"),
            new(1, Id, IdentityWatchOperations.Check, "+1-555-0100"),
        ];
        foreach (var request in requests)
        {
            var parsed = IdentityWatchPipeWorker.ParseStrictRequest(IdentityWatchClient.SerializeRequest(request));
            Assert.NotNull(parsed);
            Assert.Equal(request.SchemaVersion, parsed.SchemaVersion);
            Assert.Equal(request.RequestId, parsed.RequestId);
            Assert.Equal(request.Operation, parsed.Operation);
            Assert.Equal(request.Account, parsed.Account);
        }
    }

    [Fact]
    public void StrictParsingRejectsMalformedAndExtraneousRequests()
    {
        var valid = $$"""{"schemaVersion":1,"requestId":"{{Id:D}}","operation":"add","account":"alice@example.com"}""";
        Assert.NotNull(IdentityWatchPipeWorker.ParseStrictRequest(Json(valid)));
        Assert.NotNull(IdentityWatchPipeWorker.ParseStrictRequest(Json($$"""{"schemaVersion":1,"requestId":"{{Id:D}}","operation":"snapshot"}""")));

        Assert.Null(IdentityWatchPipeWorker.ParseStrictRequest(Json(valid[..^1] + ",\"extra\":true}")));
        Assert.Null(IdentityWatchPipeWorker.ParseStrictRequest(Json(valid.Replace("\"schemaVersion\":1", "\"schemaVersion\":1,\"schemaVersion\":1"))));
        Assert.Null(IdentityWatchPipeWorker.ParseStrictRequest(Json($$"""{"schemaVersion":1,"requestId":"{{Id:D}}","operation":"add"}""")));
        Assert.Null(IdentityWatchPipeWorker.ParseStrictRequest(Json($$"""{"schemaVersion":1,"requestId":"{{Id:D}}","operation":"snapshot","account":"alice@example.com"}""")));
        Assert.Null(IdentityWatchPipeWorker.ParseStrictRequest(Json($$"""{"schemaVersion":1,"requestId":"{{Id:D}}","operation":"add","account":42}""")));
        Assert.Null(IdentityWatchPipeWorker.ParseStrictRequest(Json($$"""{"schemaVersion":1,"requestId":"{{Id:D}}","operation":"delete","account":"alice@example.com"}""")));
        Assert.Null(IdentityWatchPipeWorker.ParseStrictRequest(Json($$"""{"schemaVersion":2,"requestId":"{{Id:D}}","operation":"snapshot"}""")));
        Assert.Null(IdentityWatchPipeWorker.ParseStrictRequest(Json("""{"schemaVersion":1,"requestId":"00000000-0000-0000-0000-000000000000","operation":"snapshot"}""")));
        Assert.Null(IdentityWatchPipeWorker.ParseStrictRequest(Json($$"""{"schemaVersion":1,"requestId":"{{Id:D}}","operation":"add","account":"{{new string('a', 255)}}"}""")));
        Assert.Null(IdentityWatchPipeWorker.ParseStrictRequest(Json("not json")));
        Assert.Null(IdentityWatchPipeWorker.ParseStrictRequest(new byte[IdentityWatchClient.MaximumRequestBytes + 1]));
        Assert.Null(IdentityWatchPipeWorker.ParseStrictRequest([]));
    }
}

internal sealed record CapturedRequest(string Url, string? ApiKey, string? UserAgent, string? AddPadding);

internal sealed class CaptureHandler(Func<HttpRequestMessage, HttpResponseMessage> respond) : HttpMessageHandler
{
    public List<CapturedRequest> Requests { get; } = [];

    protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
    {
        lock (Requests)
        {
            Requests.Add(new CapturedRequest(
                request.RequestUri!.ToString(),
                request.Headers.TryGetValues("hibp-api-key", out var apiKey) ? apiKey.FirstOrDefault() : null,
                request.Headers.TryGetValues("User-Agent", out var agent) ? agent.FirstOrDefault() : null,
                request.Headers.TryGetValues("Add-Padding", out var padding) ? padding.FirstOrDefault() : null));
        }
        var response = respond(request);
        response.RequestMessage ??= request;
        return Task.FromResult(response);
    }
}

internal sealed class MutableHandler(Func<HttpRequestMessage, HttpResponseMessage> respond) : HttpMessageHandler
{
    public Func<HttpRequestMessage, HttpResponseMessage> Respond { get; set; } = respond;
    public List<CapturedRequest> Requests { get; } = [];

    protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
    {
        lock (Requests)
        {
            Requests.Add(new CapturedRequest(
                request.RequestUri!.ToString(),
                request.Headers.TryGetValues("hibp-api-key", out var apiKey) ? apiKey.FirstOrDefault() : null,
                request.Headers.TryGetValues("User-Agent", out var agent) ? agent.FirstOrDefault() : null,
                request.Headers.TryGetValues("Add-Padding", out var padding) ? padding.FirstOrDefault() : null));
        }
        await Task.Yield();
        var response = Respond(request);
        response.RequestMessage ??= request;
        return response;
    }
}
