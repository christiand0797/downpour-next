using System.Buffers.Binary;
using System.Globalization;
using System.IO.Pipes;
using System.Text.Json;
using System.Text.Json.Serialization;
using Downpour.Contracts;

namespace Downpour.Core;

/// <summary>
/// Desktop side of the identity watch pipe. Framed JSON requests (1 KiB cap) and bounded responses (4 MiB cap);
/// strict validation rejects anything that is not the expected shape. Returns null when the service is unreachable.
/// </summary>
public sealed class IdentityWatchClient(string pipeName = IdentityWatchClient.PipeName)
{
    public const string PipeName = "Downpour.IdentityWatch.v1";
    public const int MaximumRequestBytes = 1024;
    public const int MaximumResponseBytes = 4 * 1024 * 1024;
    private static readonly JsonSerializerOptions RequestJson = new(JsonSerializerDefaults.Web)
    {
        MaxDepth = 4,
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
    };

    internal static byte[] SerializeRequest(IdentityWatchRequest request) => JsonSerializer.SerializeToUtf8Bytes(request, RequestJson);
    private static readonly DateTimeOffset MinimumTimestamp = new(2000, 1, 1, 0, 0, 0, TimeSpan.Zero);
    private static readonly DateTimeOffset MaximumTimestamp = new(2100, 1, 1, 0, 0, 0, TimeSpan.Zero);

    /// <summary>Why the last request returned null, in words a person can act on; null after a success.</summary>
    public string? LastFailure { get; private set; }

    public string FailureMessage => LastFailure ?? "The local sensor service did not answer.";

    public Task<IdentityWatchResponse?> GetSnapshotAsync(CancellationToken token = default) =>
        SendAsync(new IdentityWatchRequest(1, Guid.NewGuid(), IdentityWatchOperations.Snapshot), TimeSpan.FromSeconds(5), token);

    public Task<IdentityWatchResponse?> AddAsync(string account, CancellationToken token = default) =>
        SendAccountAsync(account, IdentityWatchOperations.Add, TimeSpan.FromSeconds(8), token);

    public Task<IdentityWatchResponse?> RemoveAsync(string account, CancellationToken token = default) =>
        SendAccountAsync(account, IdentityWatchOperations.Remove, TimeSpan.FromSeconds(8), token);

    public Task<IdentityWatchResponse?> ClearAsync(CancellationToken token = default) =>
        SendAsync(new IdentityWatchRequest(1, Guid.NewGuid(), IdentityWatchOperations.Clear), TimeSpan.FromSeconds(8), token);

    public Task<IdentityWatchResponse?> CheckAsync(string account, CancellationToken token = default) =>
        SendAccountAsync(account, IdentityWatchOperations.Check, TimeSpan.FromSeconds(45), token);

    private Task<IdentityWatchResponse?> SendAccountAsync(string account, string operation, TimeSpan timeout, CancellationToken token)
    {
        if (!IdentityWatchRules.TryNormalizeAccount(account, out var normalized)) return Task.FromResult<IdentityWatchResponse?>(null);
        return SendAsync(new IdentityWatchRequest(1, Guid.NewGuid(), operation, normalized), timeout, token);
    }

    private async Task<IdentityWatchResponse?> SendAsync(IdentityWatchRequest request, TimeSpan timeout, CancellationToken cancellationToken)
    {
        var connected = false;
        try
        {
            using var cts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            cts.CancelAfter(timeout);
            await using var pipe = new NamedPipeClientStream(".", pipeName, PipeDirection.InOut, PipeOptions.Asynchronous);
            await pipe.ConnectAsync(cts.Token);
            connected = true;
            var body = SerializeRequest(request);
            if (body.Length is <= 0 or > MaximumRequestBytes)
            {
                LastFailure = "The identity watch request was too large.";
                return null;
            }
            var header = new byte[4];
            BinaryPrimitives.WriteInt32LittleEndian(header, body.Length);
            await pipe.WriteAsync(header, cts.Token);
            await pipe.WriteAsync(body, cts.Token);
            await pipe.FlushAsync(cts.Token);

            var response = await BoundedJson.DeserializeFramedAsync<IdentityWatchResponse>(pipe, cts.Token, MaximumResponseBytes);
            if (response is null || response.RequestId != request.RequestId || !IsValid(response))
            {
                LastFailure = "The sensor service answered, but its reply did not pass validation and was discarded. Restart Downpour; if it continues, report it.";
                return null;
            }
            LastFailure = null;
            return response;
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            LastFailure = connected
                ? "The sensor service did not answer in time. It may be busy; try again."
                : "The sensor service is not running or not reachable. Downpour starts it automatically; if this stays, check the service log in %LOCALAPPDATA%\\DownpourNext\\logs.";
            return null;
        }
        catch (InvalidDataException)
        {
            LastFailure = "The sensor service answered with an invalid message, which was discarded.";
            return null;
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException or Newtonsoft.Json.JsonException)
        {
            LastFailure = exception is UnauthorizedAccessException
                ? "Windows denied access to the sensor service. Run Downpour and its service as the same Windows user."
                : $"The connection to the sensor service failed ({exception.GetType().Name}). It will be retried automatically.";
            return null;
        }
    }

    public static bool IsValid(IdentityWatchResponse? response) =>
        response is { SchemaVersion: 1 }
        && response.ResultCode is { Length: > 0 and <= 32 } && !response.ResultCode.Any(char.IsControl)
        && (response.Snapshot is null || IsValid(response.Snapshot));

    public static bool IsValid(IdentityWatchSnapshot? snapshot) =>
        snapshot is { SchemaVersion: 1 }
        && snapshot.GeneratedAtUtc >= MinimumTimestamp && snapshot.GeneratedAtUtc <= MaximumTimestamp
        && snapshot.Accounts is { Count: <= IdentityWatchRules.MaximumAccounts }
        && snapshot.Accounts.All(account => account is not null && IsValid(account))
        && snapshot.Accounts.Select(account => account.Account).Distinct(StringComparer.OrdinalIgnoreCase).Count() == snapshot.Accounts.Count;

    private static bool IsValid(WatchedAccountResult account) =>
        IdentityWatchRules.TryNormalizeAccount(account.Account, out var normalized)
        && string.Equals(normalized, account.Account, StringComparison.Ordinal)
        && ValidTimestamp(account.CheckedAtUtc)
        && ValidTimestamp(account.LastErrorAtUtc)
        && (account.LastError is null || Text(account.LastError, IdentityWatchRules.MaximumTextLength))
        && account.Breaches is { Count: <= IdentityWatchRules.MaximumBreaches } && account.Breaches.All(IsValid)
        && account.Pastes is { Count: <= IdentityWatchRules.MaximumPastes } && account.Pastes.All(IsValid)
        && (account.Pastes.Count == 0 || account.PastesChecked);

    private static bool IsValid(IdentityBreach breach) =>
        breach.Name is { Length: > 0 and <= HibpClient.MaximumNameLength } && !breach.Name.Any(char.IsControl)
        && breach.Title is { Length: > 0 and <= HibpClient.MaximumTitleLength } && !breach.Title.Any(char.IsControl)
        && breach.Domain is { Length: <= HibpClient.MaximumDomainLength } && !breach.Domain.Any(char.IsControl)
        && DateOnly.TryParseExact(breach.BreachDate, "yyyy-MM-dd", CultureInfo.InvariantCulture, DateTimeStyles.None, out _)
        && breach.PwnCount >= 0
        && breach.DataClasses is { Count: <= IdentityWatchRules.MaximumDataClasses }
        && breach.DataClasses.All(dataClass => dataClass is { Length: > 0 and <= HibpClient.MaximumDataClassLength } && !dataClass.Any(char.IsControl));

    private static bool IsValid(IdentityPaste paste) =>
        paste.Source is { Length: > 0 and <= HibpClient.MaximumPasteSourceLength } && !paste.Source.Any(char.IsControl)
        && paste.Id is { Length: > 0 and <= HibpClient.MaximumPasteIdLength } && !paste.Id.Any(char.IsControl)
        && (paste.Title is null || paste.Title is { Length: > 0 and <= HibpClient.MaximumPasteTitleLength } && !paste.Title.Any(char.IsControl))
        && (paste.Date is null || DateTimeOffset.TryParseExact(paste.Date, "yyyy-MM-ddTHH:mm:ssZ", CultureInfo.InvariantCulture,
            DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal, out _))
        && paste.EmailCount >= 0;

    /// <summary>Clock-independent bounds, so a corrected system clock never makes saved results unreadable.</summary>
    private static bool ValidTimestamp(DateTimeOffset? value) =>
        value is null || (value.Value >= MinimumTimestamp && value.Value <= MaximumTimestamp);

    private static bool Text(string? value, int max) => value is not null && value.Length <= max && !value.Any(char.IsControl);
}
