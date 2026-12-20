using System.Text;
using Downpour.Contracts;
using Downpour.Core;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Input;
using Microsoft.UI.Xaml.Media;
using Windows.System;

namespace Downpour_Desktop.Pages;

public sealed class WatchedAccountRow
{
    public required string Account { get; init; }
    public required string State { get; init; }
    public required string Summary { get; init; }
    public required string Checked { get; init; }
    public required Brush StateBrush { get; init; }
    public required Brush StateTint { get; init; }
    public bool CanCheck { get; init; }
    public bool CanRemove { get; init; }
}

public sealed class ExposureBreachRow
{
    public required string Title { get; init; }
    public required string Meta { get; init; }
    public required string Classes { get; init; }
}

public sealed class ExposurePasteRow
{
    public required string Title { get; init; }
    public required string Meta { get; init; }
    public required string Detail { get; init; }
}

public sealed partial class IdentityTheftPage : Page
{
    private readonly IdentityWatchClient _client = new();
    private readonly PwnedPasswordsClient _passwordClient = new();
    private CancellationTokenSource _lifetime = new();
    private IdentityWatchSnapshot? _snapshot;
    private string? _selectedAccount;
    private bool _busy;
    private bool _passwordBusy;
    private bool _loading;
    private bool _storeUnreadable;

    public IdentityTheftPage()
    {
        InitializeComponent();
        Loaded += OnLoaded;
        Unloaded += OnUnloaded;
    }

    private async void OnLoaded(object sender, RoutedEventArgs e)
    {
        if (_lifetime.IsCancellationRequested)
        {
            _lifetime.Dispose();
            _lifetime = new CancellationTokenSource();
        }
        PasswordCheckBox.Password = "";
        CheckPasswordButton.IsEnabled = true;
        await RefreshAsync();
    }

    private void OnUnloaded(object sender, RoutedEventArgs e)
    {
        PasswordCheckBox.Password = "";
        _lifetime.Cancel();
    }

    private async Task RefreshAsync()
    {
        if (_loading || _lifetime.IsCancellationRequested) return;
        _loading = true;
        var token = _lifetime.Token;
        try
        {
            await App.EnsureSensorServiceAsync();
            var response = await _client.GetSnapshotAsync(token);
            if (token.IsCancellationRequested) return;
            if (response?.Snapshot is not { } snapshot)
            {
                _storeUnreadable = response?.ResultCode == IdentityWatchResultCodes.StoreUnreadable;
                _snapshot = null;
                if (_storeUnreadable)
                    Show(InfoBarSeverity.Warning, "Saved list unreadable", "The saved identity watch state could not be read or decrypted for this Windows account. Use Reset saved list to replace it with an empty list.");
                else
                    Show(InfoBarSeverity.Warning, "Identity watch unavailable", _client.FailureMessage + " Saved identifiers cannot be shown or checked until the sensor service answers.");
                Render();
                return;
            }
            _storeUnreadable = false;
            _snapshot = snapshot;
            Render();
        }
        catch (OperationCanceledException) { }
        finally
        {
            _loading = false;
        }
    }

    private void Render()
    {
        var snapshot = _snapshot;
        KeyStateText.Text = snapshot is null
            ? _storeUnreadable
                ? "Saved list unreadable. Reset saved list replaces it with an empty list; the password check below still works."
                : "The local sensor service is not reachable, so the watch list cannot be shown. The password check below still works."
            : snapshot.KeyConfigured
                ? "Have I Been Pwned key: configured. A check sends only the selected identifier to haveibeenpwned.com with your key."
                : "Have I Been Pwned key: not configured. Account breach and paste checks need a paid HIBP subscription key (plans and prices at haveibeenpwned.com/API/Key); add or remove it in Settings. You can also search an address for free on haveibeenpwned.com. The password check below is free and needs no key.";
        AddAccountButton.IsEnabled = snapshot is not null && !_busy;
        AddAccountBox.IsEnabled = snapshot is not null && !_busy;
        CheckAllButton.IsEnabled = snapshot is { KeyConfigured: true, Accounts.Count: > 0 } && !_busy;
        ClearListButton.Content = _storeUnreadable ? "Reset saved list" : "Clear list";
        ClearListButton.IsEnabled = (snapshot is { Accounts.Count: > 0 } || _storeUnreadable) && !_busy;

        var rows = snapshot?.Accounts.Select(account => BuildAccountRow(account, snapshot.KeyConfigured)).ToArray() ?? [];
        LiveList.Set(AccountList, rows);
        AccountsEmpty.Visibility = rows.Length == 0 ? Visibility.Visible : Visibility.Collapsed;
        AccountsEmpty.Text = _storeUnreadable
            ? "The saved list could not be read. Use Reset saved list to start over."
            : snapshot is null
                ? "Waiting for the local sensor service."
                : "No identifiers saved yet. Add an email address, username or phone number above.";
        if (snapshot is not null)
        {
            if (_selectedAccount is null || rows.All(row => !string.Equals(row.Account, _selectedAccount, StringComparison.OrdinalIgnoreCase)))
                _selectedAccount = rows.FirstOrDefault()?.Account;
            AccountList.SelectedItem = rows.FirstOrDefault(row => string.Equals(row.Account, _selectedAccount, StringComparison.OrdinalIgnoreCase));
        }
        RenderDetails();
    }

    private WatchedAccountRow BuildAccountRow(WatchedAccountResult account, bool keyConfigured)
    {
        string state, summary, tone;
        if (account.LastError is not null)
        {
            state = "FAILED";
            tone = "Amber";
            summary = "Last check failed: " + account.LastError;
        }
        else if (account.CheckedAtUtc is null)
        {
            state = "NOT CHECKED";
            tone = "Dim";
            summary = "Not checked yet.";
        }
        else if (account.Breaches.Count + account.Pastes.Count > 0)
        {
            state = "EXPOSED";
            tone = "Red";
            summary = $"{account.Breaches.Count} breach{(account.Breaches.Count == 1 ? "" : "es")}"
                + (account.PastesChecked ? $" · {account.Pastes.Count} paste{(account.Pastes.Count == 1 ? "" : "s")}" : "")
                + (account.PastesChecked ? "" : " (pastes are checked for email addresses only)");
        }
        else
        {
            state = "CLEAR";
            tone = "Green";
            summary = account.PastesChecked ? "No breaches or pastes found." : "No breaches found (pastes are checked for email addresses only).";
        }

        var checkedText = account.CheckedAtUtc is { } checkedAt
            ? $"Last successful check {checkedAt.ToLocalTime():MMM d, HH:mm}"
            : account.LastError is not null ? "Never checked successfully" : "Never checked";
        return new WatchedAccountRow
        {
            Account = account.Account,
            State = state,
            Summary = summary,
            Checked = checkedText,
            StateBrush = Brush(tone switch { "Red" => "HudRedBrush", "Amber" => "HudAmberBrush", "Green" => "HudGreenBrush", _ => "HudTextFaintBrush" }),
            StateTint = Brush(tone switch { "Red" => "HudRedTintBrush", "Amber" => "HudAmberTintBrush", "Green" => "HudGreenTintBrush", _ => "HudCyanTintBrush" }),
            CanCheck = keyConfigured && !_busy,
            CanRemove = !_busy,
        };
    }

    private void RenderDetails()
    {
        var result = _snapshot?.Accounts.FirstOrDefault(account => string.Equals(account.Account, _selectedAccount, StringComparison.OrdinalIgnoreCase));
        if (result is null)
        {
            DetailsTitle.Text = _snapshot is null ? "Waiting for the local sensor service." : "Select an account to see its details.";
            DetailsState.Text = "";
            BreachesHeading.Visibility = Visibility.Collapsed;
            BreachList.Visibility = Visibility.Collapsed;
            BreachesEmpty.Visibility = Visibility.Collapsed;
            PastesHeading.Visibility = Visibility.Collapsed;
            PasteList.Visibility = Visibility.Collapsed;
            PastesEmpty.Visibility = Visibility.Collapsed;
            return;
        }

        DetailsTitle.Text = result.Account;
        var state = new StringBuilder();
        if (result.LastError is not null)
            state.Append($"Last check failed{(result.LastErrorAtUtc is { } failedAt ? $" at {failedAt.ToLocalTime():MMM d, HH:mm}" : "")}: {result.LastError}");
        if (result.CheckedAtUtc is { } checkedAt)
            state.Append((state.Length > 0 ? Environment.NewLine : "") +
                         $"Last successful check: {checkedAt.ToLocalTime():yyyy-MM-dd HH:mm}. Earlier findings stay visible when a later check fails.");
        else if (result.LastError is null)
            state.Append("Not checked yet. Add a Have I Been Pwned key in Settings, then press Check.");
        DetailsState.Text = state.ToString();
        DetailsState.Foreground = result.LastError is not null ? Brush("HudAmberBrush") : Brush("HudTextDimBrush");

        var breaches = result.Breaches;
        BreachesHeading.Visibility = Visibility.Visible;
        BreachList.Visibility = breaches.Count > 0 ? Visibility.Visible : Visibility.Collapsed;
        BreachesEmpty.Visibility = breaches.Count > 0 ? Visibility.Collapsed : Visibility.Visible;
        BreachesEmpty.Text = result.CheckedAtUtc is null
            ? "No successful breach check yet."
            : "No breaches found for this identifier in the last successful check.";
        BreachesEmpty.Foreground = result.CheckedAtUtc is not null && result.LastError is null ? Brush("HudGreenBrush") : Brush("HudTextFaintBrush");
        LiveList.Set(BreachList, breaches.Select(breach => new ExposureBreachRow
        {
            Title = breach.Title,
            Meta = $"Breach date {breach.BreachDate} · {breach.PwnCount:N0} accounts"
                + (breach.Domain.Length > 0 ? $" · {breach.Domain}" : "")
                + (breach.IsVerified ? " · verified" : " · unverified")
                + (breach.IsSensitive ? " · sensitive" : "")
                + (breach.IsRetired ? " · retired" : ""),
            Classes = breach.DataClasses.Count > 0
                ? "Exposed data: " + string.Join(", ", breach.DataClasses)
                : "No exposed-data list was published for this breach.",
        }).ToArray());

        var pastes = result.Pastes;
        var showPastes = result.PastesChecked || pastes.Count > 0;
        PastesHeading.Visibility = showPastes ? Visibility.Visible : Visibility.Collapsed;
        PasteList.Visibility = pastes.Count > 0 ? Visibility.Visible : Visibility.Collapsed;
        PastesEmpty.Visibility = showPastes && pastes.Count == 0 ? Visibility.Visible : Visibility.Collapsed;
        PastesEmpty.Text = result.CheckedAtUtc is null
            ? "No successful paste check yet."
            : "No pastes found for this email address in the last successful check.";
        PastesEmpty.Foreground = result.CheckedAtUtc is not null && result.LastError is null ? Brush("HudGreenBrush") : Brush("HudTextFaintBrush");
        LiveList.Set(PasteList, pastes.Select(paste => new ExposurePasteRow
        {
            Title = paste.Title ?? "(untitled paste)",
            Meta = $"{paste.Source} · {(paste.Date is { } date ? FormatPasteDate(date) : "date unknown")} · {paste.EmailCount:N0} email addresses in the paste",
            Detail = $"Paste ID {paste.Id}",
        }).ToArray());
    }

    private static string FormatPasteDate(string date) =>
        DateTimeOffset.TryParseExact(date, "yyyy-MM-ddTHH:mm:ssZ", System.Globalization.CultureInfo.InvariantCulture,
            System.Globalization.DateTimeStyles.AssumeUniversal | System.Globalization.DateTimeStyles.AdjustToUniversal, out var stamp)
            ? stamp.ToLocalTime().ToString("yyyy-MM-dd HH:mm")
            : date;

    private void AddAccountBox_KeyDown(object sender, KeyRoutedEventArgs e)
    {
        if (e.Key == VirtualKey.Enter) AddAccount_Click(sender, e);
    }

    private void PasswordCheckBox_KeyDown(object sender, KeyRoutedEventArgs e)
    {
        if (e.Key == VirtualKey.Enter) CheckPassword_Click(sender, e);
    }

    private async void AddAccount_Click(object sender, RoutedEventArgs e)
    {
        if (_busy || _snapshot is null) return;
        var input = AddAccountBox.Text;
        if (!IdentityWatchRules.TryNormalizeAccount(input, out _))
        {
            Show(InfoBarSeverity.Warning, "Not added", "Enter an email address, username or phone number of 3 to 254 characters without spaces.");
            return;
        }
        await RunAccountOperationAsync(() => _client.AddAsync(input, _lifetime.Token), IdentityWatchResultCodes.Added,
            "Added", "Added to the watch list. Press Check to look it up with Have I Been Pwned.", clearAddBox: true);
    }

    private async void RemoveAccount_Click(object sender, RoutedEventArgs e)
    {
        if (_busy || sender is not Button { Tag: string account }) return;
        await RunAccountOperationAsync(() => _client.RemoveAsync(account, _lifetime.Token), IdentityWatchResultCodes.Removed,
            "Removed", "The identifier and its stored results were removed from this PC.");
    }

    private async void ClearList_Click(object sender, RoutedEventArgs e)
    {
        if (_busy || (_snapshot is not { Accounts.Count: > 0 } && !_storeUnreadable)) return;
        var wasUnreadable = _storeUnreadable;
        _selectedAccount = null;
        await RunAccountOperationAsync(() => _client.ClearAsync(_lifetime.Token), IdentityWatchResultCodes.Cleared,
            wasUnreadable ? "Saved list reset" : "Watch list cleared",
            wasUnreadable ? "The unreadable identity watch state was replaced with an empty list." : "Every saved identifier and its stored results were removed from this PC.");
    }

    private async Task RunAccountOperationAsync(Func<Task<IdentityWatchResponse?>> operation, string successCode, string successTitle, string successMessage, bool clearAddBox = false)
    {
        if (_busy) return;
        _busy = true;
        Render();
        AccountStateText.Text = "Working…";
        try
        {
            var response = await operation();
            if (_lifetime.IsCancellationRequested) return;
            if (response is null)
            {
                Show(InfoBarSeverity.Warning, "Sensor service unavailable", _client.FailureMessage);
                AccountStateText.Text = "";
                return;
            }
            if (response.Snapshot is { } snapshot) _snapshot = snapshot;
            if (response.Accepted && response.ResultCode == successCode)
            {
                if (clearAddBox) AddAccountBox.Text = "";
                if (successCode == IdentityWatchResultCodes.Cleared) _storeUnreadable = false;
                Show(InfoBarSeverity.Success, successTitle, successMessage);
                AccountStateText.Text = "";
            }
            else
            {
                var (title, message) = DescribeFailure(response);
                Show(InfoBarSeverity.Warning, title, message);
                AccountStateText.Text = message;
            }
        }
        catch (OperationCanceledException) { }
        finally
        {
            _busy = false;
            if (!_lifetime.IsCancellationRequested) Render();
        }
    }

    private async void CheckAccount_Click(object sender, RoutedEventArgs e)
    {
        if (_busy || sender is not Button { Tag: string account } || _snapshot is null) return;
        if (!_snapshot.KeyConfigured)
        {
            Show(InfoBarSeverity.Warning, "HIBP key needed", "Account checks need a Have I Been Pwned subscription key. Add one in Settings; the password check below works without a key.");
            return;
        }
        _busy = true;
        _selectedAccount = account;
        Render();
        try
        {
            await CheckOneAsync(account);
        }
        catch (OperationCanceledException) { }
        finally
        {
            _busy = false;
            if (!_lifetime.IsCancellationRequested) Render();
        }
    }

    private async Task CheckOneAsync(string account)
    {
        AccountStateText.Text = $"Checking {account}…";
        var response = await _client.CheckAsync(account, _lifetime.Token);
        if (_lifetime.IsCancellationRequested) return;
        if (response is null)
        {
            Show(InfoBarSeverity.Warning, "Sensor service unavailable", _client.FailureMessage);
            AccountStateText.Text = "";
            return;
        }
        if (response.Snapshot is { } snapshot) _snapshot = snapshot;
        _selectedAccount = account;
        if (response.Accepted && response.ResultCode == IdentityWatchResultCodes.Checked)
        {
            var result = response.Snapshot?.Accounts.FirstOrDefault(item => string.Equals(item.Account, account, StringComparison.OrdinalIgnoreCase));
            var count = (result?.Breaches.Count ?? 0) + (result?.Pastes.Count ?? 0);
            AccountStateText.Text = count == 0
                ? $"{account}: no exposures found."
                : $"{account}: {count} exposure{(count == 1 ? "" : "s")} found.";
            return;
        }
        var (title, message) = DescribeFailure(response, account);
        Show(InfoBarSeverity.Warning, title, message);
        AccountStateText.Text = message;
    }

    private async void CheckAll_Click(object sender, RoutedEventArgs e)
    {
        if (_busy || _snapshot is not { } snapshot) return;
        if (!snapshot.KeyConfigured)
        {
            Show(InfoBarSeverity.Warning, "HIBP key needed", "Account checks need a Have I Been Pwned subscription key. Add one in Settings; the password check below works without a key.");
            return;
        }
        var accounts = snapshot.Accounts.Select(account => account.Account).ToArray();
        if (accounts.Length == 0) return;
        _busy = true;
        Render();
        var checkedCount = 0;
        var stopped = false;
        try
        {
            for (var index = 0; index < accounts.Length; index++)
            {
                AccountStateText.Text = $"Checking {index + 1} of {accounts.Length}: {accounts[index]}…";
                var response = await _client.CheckAsync(accounts[index], _lifetime.Token);
                if (_lifetime.IsCancellationRequested) return;
                if (response is null)
                {
                    Show(InfoBarSeverity.Warning, "Sensor service unavailable", _client.FailureMessage);
                    stopped = true;
                    break;
                }
                if (response.Snapshot is { } updated)
                {
                    _snapshot = updated;
                    _selectedAccount = accounts[index];
                }
                if (response.Accepted && response.ResultCode == IdentityWatchResultCodes.Checked)
                {
                    checkedCount++;
                    continue;
                }
                var (title, message) = DescribeFailure(response, accounts[index]);
                Show(InfoBarSeverity.Warning, title, message);
                if (response.ResultCode != IdentityWatchResultCodes.BadRequest)
                {
                    stopped = true;
                    break;
                }
            }
            if (!stopped)
            {
                var total = _snapshot?.Accounts.Sum(account => account.Breaches.Count + account.Pastes.Count) ?? 0;
                Show(total == 0 ? InfoBarSeverity.Success : InfoBarSeverity.Warning, "Check complete",
                    $"{checkedCount} identifier{(checkedCount == 1 ? "" : "s")} checked. " +
                    (total == 0 ? "No breaches or pastes were found." : $"{total} exposure{(total == 1 ? "" : "s")} found; review the details below."));
                AccountStateText.Text = $"Checked {checkedCount} of {accounts.Length}.";
            }
        }
        catch (OperationCanceledException) { }
        finally
        {
            _busy = false;
            if (!_lifetime.IsCancellationRequested) Render();
        }
    }

    private void AccountList_SelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        if (AccountList.SelectedItem is WatchedAccountRow row && !string.Equals(row.Account, _selectedAccount, StringComparison.OrdinalIgnoreCase))
        {
            _selectedAccount = row.Account;
            RenderDetails();
        }
    }

    private void OpenSettings_Click(object sender, RoutedEventArgs e) => App.NavigateToRoute("settings");

    private async void CheckPassword_Click(object sender, RoutedEventArgs e)
    {
        if (_passwordBusy) return;
        var password = PasswordCheckBox.Password;
        PasswordCheckBox.Password = "";
        if (password.Length == 0)
        {
            PasswordResult.Text = "Type a password first. It is never saved or sent.";
            PasswordResult.Foreground = Brush("HudTextDimBrush");
            return;
        }
        _passwordBusy = true;
        CheckPasswordButton.IsEnabled = false;
        PasswordResult.Text = "Hashing on this PC and checking the five-character prefix…";
        PasswordResult.Foreground = Brush("HudTextDimBrush");
        try
        {
            var result = await _passwordClient.CheckAsync(password, _lifetime.Token);
            if (_lifetime.IsCancellationRequested) return;
            if (result.IsExposed)
            {
                PasswordResult.Text = $"Found {result.Count:N0} time{(result.Count == 1 ? "" : "s")} in known data leaks. Change this password on every account that uses it and choose a unique password.";
                PasswordResult.Foreground = Brush("HudRedBrush");
            }
            else
            {
                PasswordResult.Text = "Not found in the Pwned Passwords list (checked by hash prefix only). That does not prove it is safe; use a unique password and a password manager.";
                PasswordResult.Foreground = Brush("HudGreenBrush");
            }
        }
        catch (OperationCanceledException)
        {
            if (!_lifetime.IsCancellationRequested)
            {
                PasswordResult.Text = "The check timed out. Try again.";
                PasswordResult.Foreground = Brush("HudAmberBrush");
            }
        }
        catch (Exception exception) when (exception is HttpRequestException or IOException)
        {
            PasswordResult.Text = "Could not reach Pwned Passwords. Check the internet connection and try again.";
            PasswordResult.Foreground = Brush("HudAmberBrush");
        }
        catch (InvalidDataException)
        {
            PasswordResult.Text = "Pwned Passwords returned a response that could not be read. Try again later.";
            PasswordResult.Foreground = Brush("HudAmberBrush");
        }
        catch (ArgumentException)
        {
            PasswordResult.Text = "That password is too long to check. The limit is 1024 characters.";
            PasswordResult.Foreground = Brush("HudAmberBrush");
        }
        finally
        {
            _passwordBusy = false;
            if (!_lifetime.IsCancellationRequested) CheckPasswordButton.IsEnabled = true;
        }
    }

    private void Show(InfoBarSeverity severity, string title, string message)
    {
        StatusBar.Severity = severity;
        StatusBar.Title = title;
        StatusBar.Message = message;
        StatusBar.IsOpen = true;
    }

    private static (string Title, string Message) DescribeFailure(IdentityWatchResponse response, string? account = null)
    {
        var code = response.ResultCode;
        if (account is not null
            && response.Snapshot?.Accounts.FirstOrDefault(item => string.Equals(item.Account, account, StringComparison.OrdinalIgnoreCase)) is { LastError: { } error })
            return (CheckFailureTitle(code), error);
        return code switch
        {
            IdentityWatchResultCodes.Duplicate => ("Already in the list", "That identifier is already in your watch list."),
            IdentityWatchResultCodes.Limit => ("Watch list full", "The watch list holds at most 10 identifiers. Remove one before adding another."),
            IdentityWatchResultCodes.InvalidAccount => ("Not added", "That doesn't look like a valid email address, username or phone number."),
            IdentityWatchResultCodes.NotFound => ("Not in the list", "That identifier is no longer in the watch list."),
            IdentityWatchResultCodes.KeyMissing => ("HIBP key needed", "Account checks need a Have I Been Pwned API key. Add one in Settings; the password check below works without a key."),
            IdentityWatchResultCodes.StoreUnreadable => ("Saved list unreadable", "The saved identity watch state could not be read or decrypted for this Windows account. It was left unchanged; use Reset saved list to start over."),
            IdentityWatchResultCodes.StoreFailed => ("Not saved", "The watch list could not be saved to disk. Nothing was changed."),
            IdentityWatchResultCodes.InvalidRequest or IdentityWatchResultCodes.InvalidResponse => ("Unexpected reply", "The sensor service answered with an unexpected message."),
            IdentityWatchResultCodes.Timeout => ("Check timed out", "Have I Been Pwned did not answer in time. Try again later."),
            _ => ("Request failed", $"The service returned \"{code}\". Try again."),
        };
    }

    private static string CheckFailureTitle(string code) => code switch
    {
        IdentityWatchResultCodes.KeyMissing or IdentityWatchResultCodes.KeyInvalid => "HIBP key problem",
        IdentityWatchResultCodes.Forbidden => "HIBP key not allowed",
        IdentityWatchResultCodes.RateLimited => "Rate limit reached",
        IdentityWatchResultCodes.BadRequest => "Identifier not accepted",
        IdentityWatchResultCodes.NetworkError => "Could not reach Have I Been Pwned",
        IdentityWatchResultCodes.Timeout => "Check timed out",
        _ => "Check failed",
    };

    private static Brush Brush(string key) => (Brush)Application.Current.Resources[key];
}
