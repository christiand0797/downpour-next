using Downpour.Contracts;
using Downpour.Core;

namespace Downpour.Service;

/// <summary>
/// Owns the local identity watch list and calls Have I Been Pwned with the stored subscription key. The key never
/// leaves the service; snapshots carry only whether one is configured. Requests are serialized and spaced 7 seconds
/// apart, so no 60-second window holds more than 9 requests — under the 10 requests-per-minute entry HIBP tier. An
/// email check uses two requests (breaches and pastes). Failure states keep the last successful results and record a
/// short fixed error, so a failed check is never shown as clean.
/// </summary>
public sealed class IdentityWatchManager
{
    public static readonly TimeSpan DefaultRequestSpacing = TimeSpan.FromMilliseconds(7000);

    private readonly IdentityWatchStore _store;
    private readonly IntelKeyStore _keys;
    private readonly HibpClient _hibp;
    private readonly Func<DateTimeOffset> _clock;
    private readonly TimeSpan _spacing;
    private readonly Func<TimeSpan, CancellationToken, Task> _delay;
    private readonly SemaphoreSlim _gate = new(1, 1);
    private IReadOnlyList<WatchedAccountResult>? _accounts;
    private DateTimeOffset _lastRequestUtc = DateTimeOffset.MinValue;
    private DateTimeOffset _rateLimitedUntilUtc = DateTimeOffset.MinValue;

    public IdentityWatchManager(IdentityWatchStore store, IntelKeyStore keys, HibpClient hibp)
        : this(store, keys, hibp, () => DateTimeOffset.UtcNow, DefaultRequestSpacing, null) { }

    internal IdentityWatchManager(
        IdentityWatchStore store,
        IntelKeyStore keys,
        HibpClient hibp,
        Func<DateTimeOffset> clock,
        TimeSpan spacing,
        Func<TimeSpan, CancellationToken, Task>? delay = null)
    {
        _store = store;
        _keys = keys;
        _hibp = hibp;
        _clock = clock;
        _spacing = spacing < TimeSpan.Zero ? TimeSpan.Zero : spacing;
        _delay = delay ?? Task.Delay;
    }

    public async Task<IdentityWatchResponse> HandleAsync(IdentityWatchRequest request, CancellationToken cancellationToken = default)
    {
        if (request is not { SchemaVersion: 1 } || request.RequestId == Guid.Empty
            || !IdentityWatchOperations.All.Contains(request.Operation) || !ValidRequestShape(request))
            return Respond(request, false, IdentityWatchResultCodes.InvalidRequest, null);

        await _gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            IReadOnlyList<WatchedAccountResult> accounts;
            try
            {
                accounts = _accounts ??= _store.Load();
            }
            catch (Exception exception) when (exception is InvalidDataException or IOException or UnauthorizedAccessException or IntelKeyStore.CryptographicFailure)
            {
                // Clear is the explicit reset path for an unreadable state file: replace it with an empty list.
                if (request.Operation == IdentityWatchOperations.Clear)
                    return Commit(request, [], IdentityWatchResultCodes.Cleared, []);
                return Respond(request, false, IdentityWatchResultCodes.StoreUnreadable, null);
            }

            return request.Operation switch
            {
                IdentityWatchOperations.Snapshot => Respond(request, true, IdentityWatchResultCodes.Ok, Snapshot(accounts)),
                IdentityWatchOperations.Add => Add(request, accounts),
                IdentityWatchOperations.Remove => Remove(request, accounts),
                IdentityWatchOperations.Clear => Commit(request, [], IdentityWatchResultCodes.Cleared, accounts),
                IdentityWatchOperations.Check => await CheckAsync(request, accounts, cancellationToken).ConfigureAwait(false),
                _ => Respond(request, false, IdentityWatchResultCodes.InvalidRequest, null),
            };
        }
        finally
        {
            _gate.Release();
        }
    }

    private static bool ValidRequestShape(IdentityWatchRequest request) =>
        request.Operation is IdentityWatchOperations.Snapshot or IdentityWatchOperations.Clear
            ? request.Account is null
            : request.Account is { Length: >= 1 and <= IdentityWatchRules.MaximumAccountLength };

    private IdentityWatchResponse Add(IdentityWatchRequest request, IReadOnlyList<WatchedAccountResult> accounts)
    {
        if (!IdentityWatchRules.TryNormalizeAccount(request.Account, out var account))
            return Respond(request, false, IdentityWatchResultCodes.InvalidAccount, Snapshot(accounts));
        if (accounts.Any(existing => string.Equals(existing.Account, account, StringComparison.OrdinalIgnoreCase)))
            return Respond(request, false, IdentityWatchResultCodes.Duplicate, Snapshot(accounts));
        if (accounts.Count >= IdentityWatchRules.MaximumAccounts)
            return Respond(request, false, IdentityWatchResultCodes.Limit, Snapshot(accounts));
        var next = accounts.Append(new WatchedAccountResult(account, null, null, null, [], [], false)).ToArray();
        return Commit(request, next, IdentityWatchResultCodes.Added, accounts);
    }

    private IdentityWatchResponse Remove(IdentityWatchRequest request, IReadOnlyList<WatchedAccountResult> accounts)
    {
        if (!IdentityWatchRules.TryNormalizeAccount(request.Account, out var account))
            return Respond(request, false, IdentityWatchResultCodes.InvalidAccount, Snapshot(accounts));
        var index = IndexOf(accounts, account);
        if (index < 0) return Respond(request, false, IdentityWatchResultCodes.NotFound, Snapshot(accounts));
        var next = accounts.Where((_, position) => position != index).ToArray();
        return Commit(request, next, IdentityWatchResultCodes.Removed, accounts);
    }

    private async Task<IdentityWatchResponse> CheckAsync(IdentityWatchRequest request, IReadOnlyList<WatchedAccountResult> accounts, CancellationToken cancellationToken)
    {
        if (!IdentityWatchRules.TryNormalizeAccount(request.Account, out var account))
            return Respond(request, false, IdentityWatchResultCodes.InvalidAccount, Snapshot(accounts));
        var index = IndexOf(accounts, account);
        if (index < 0) return Respond(request, false, IdentityWatchResultCodes.NotFound, Snapshot(accounts));

        var key = _keys.Get(IdentityServices.Hibp);
        if (string.IsNullOrEmpty(key))
            return Respond(request, false, IdentityWatchResultCodes.KeyMissing, Snapshot(accounts));
        if (_clock() < _rateLimitedUntilUtc)
            return Respond(request, false, IdentityWatchResultCodes.RateLimited, Snapshot(accounts));

        var existing = accounts[index];
        try
        {
            var breaches = await SpacedAsync(token => _hibp.GetBreachesAsync(key, existing.Account, token), cancellationToken).ConfigureAwait(false);
            IReadOnlyList<IdentityPaste> pastes = [];
            var pastesChecked = false;
            if (IdentityWatchRules.LooksLikeEmail(existing.Account))
            {
                pastes = await SpacedAsync(token => _hibp.GetPastesAsync(key, existing.Account, token), cancellationToken).ConfigureAwait(false);
                pastesChecked = true;
            }
            var updated = existing with
            {
                CheckedAtUtc = _clock(),
                LastError = null,
                LastErrorAtUtc = null,
                Breaches = breaches,
                Pastes = pastes,
                PastesChecked = pastesChecked,
            };
            var next = accounts.ToArray();
            next[index] = updated;
            return Commit(request, next, IdentityWatchResultCodes.Checked, accounts);
        }
        catch (HibpApiException exception)
        {
            if (exception.Failure == HibpFailure.RateLimited)
                _rateLimitedUntilUtc = _clock() + (exception.RetryAfter ?? TimeSpan.FromSeconds(60));
            return RecordFailure(request, accounts, index, existing, exception.Message, FailureCode(exception.Failure));
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            return RecordFailure(request, accounts, index, existing, "The check timed out. Try again later.", IdentityWatchResultCodes.Timeout);
        }
        catch (InvalidDataException)
        {
            return RecordFailure(request, accounts, index, existing, "Have I Been Pwned returned a response in an unexpected shape.", IdentityWatchResultCodes.InvalidResponse);
        }
        catch (Exception exception) when (exception is HttpRequestException or IOException)
        {
            return RecordFailure(request, accounts, index, existing, "Could not reach Have I Been Pwned. Check the internet connection and try again.", IdentityWatchResultCodes.NetworkError);
        }
    }

    private async Task<T> SpacedAsync<T>(Func<CancellationToken, Task<T>> call, CancellationToken cancellationToken)
    {
        if (_lastRequestUtc != DateTimeOffset.MinValue)
        {
            var wait = _spacing - (_clock() - _lastRequestUtc);
            if (wait > TimeSpan.Zero) await _delay(wait, cancellationToken).ConfigureAwait(false);
        }
        _lastRequestUtc = _clock();
        return await call(cancellationToken).ConfigureAwait(false);
    }

    private IdentityWatchResponse RecordFailure(IdentityWatchRequest request, IReadOnlyList<WatchedAccountResult> accounts, int index, WatchedAccountResult existing, string message, string resultCode)
    {
        var text = message.Length <= IdentityWatchRules.MaximumTextLength ? message : message[..IdentityWatchRules.MaximumTextLength];
        var updated = existing with { LastError = text, LastErrorAtUtc = _clock() };
        var next = accounts.ToArray();
        next[index] = updated;
        try
        {
            _store.Save(next);
        }
        catch (Exception exception) when (exception is InvalidDataException or IOException or UnauthorizedAccessException or IntelKeyStore.CryptographicFailure)
        {
            return Respond(request, false, IdentityWatchResultCodes.StoreFailed, Snapshot(accounts));
        }
        _accounts = next;
        return Respond(request, false, resultCode, Snapshot(next));
    }

    private IdentityWatchResponse Commit(IdentityWatchRequest request, IReadOnlyList<WatchedAccountResult> next, string resultCode, IReadOnlyList<WatchedAccountResult> previous)
    {
        try
        {
            _store.Save(next);
        }
        catch (Exception exception) when (exception is InvalidDataException or IOException or UnauthorizedAccessException or IntelKeyStore.CryptographicFailure)
        {
            return Respond(request, false, IdentityWatchResultCodes.StoreFailed, Snapshot(previous));
        }
        _accounts = next;
        return Respond(request, true, resultCode, Snapshot(next));
    }

    private IdentityWatchSnapshot Snapshot(IReadOnlyList<WatchedAccountResult> accounts) =>
        new(1, _clock(), !string.IsNullOrEmpty(_keys.Get(IdentityServices.Hibp)), accounts);

    private static IdentityWatchResponse Respond(IdentityWatchRequest request, bool accepted, string resultCode, IdentityWatchSnapshot? snapshot) =>
        new(1, request.RequestId, accepted, resultCode, snapshot);

    private static int IndexOf(IReadOnlyList<WatchedAccountResult> accounts, string account)
    {
        for (var index = 0; index < accounts.Count; index++)
            if (string.Equals(accounts[index].Account, account, StringComparison.OrdinalIgnoreCase)) return index;
        return -1;
    }

    private static string FailureCode(HibpFailure failure) => failure switch
    {
        HibpFailure.InvalidKey => IdentityWatchResultCodes.KeyInvalid,
        HibpFailure.Forbidden => IdentityWatchResultCodes.Forbidden,
        HibpFailure.RateLimited => IdentityWatchResultCodes.RateLimited,
        HibpFailure.BadRequest => IdentityWatchResultCodes.BadRequest,
        HibpFailure.Unavailable => IdentityWatchResultCodes.Unavailable,
        HibpFailure.InvalidResponse => IdentityWatchResultCodes.InvalidResponse,
        _ => IdentityWatchResultCodes.HttpError,
    };
}
