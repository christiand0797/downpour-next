using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Controls.Primitives;
using Microsoft.UI.Xaml.Navigation;

namespace Downpour_Desktop.Pages;

public sealed partial class SettingsPage : Page
{
    private readonly Downpour.Core.SensorSettingsClient _sensorSettings = new();
    private readonly Downpour.Core.IntelClient _intel = new();

    public System.Collections.ObjectModel.ObservableCollection<string> IntelResults { get; } = [];
    public System.Collections.ObjectModel.ObservableCollection<string> IntelLog { get; } = [];
    private bool _loading;
    private bool _syncingStormIntensity;

    public SettingsPage()
    {
        InitializeComponent();

        // Attach handlers only after every named control has been materialized.
        // ToggleSwitch can raise Toggled while its initial state is applied; wiring
        // handlers in XAML can run them before the page's generated fields are ready.
        RainEffectsToggle.Toggled += RainEffects_Toggled;
        ReduceMotionToggle.Toggled += ReduceMotion_Toggled;
        AutoStormToggle.Toggled += AutoStorm_Toggled;
        StormIntensitySlider.ValueChanged += StormIntensity_ValueChanged;
        Loaded += SettingsPage_Loaded;
        Unloaded += SettingsPage_Unloaded;
        AppMonitorPicker.SelectionChanged += AppMonitor_SelectionChanged;
        VisualsMonitorPicker.SelectionChanged += VisualsMonitor_SelectionChanged;
        NotificationsToggle.Toggled += (_, _) => Save(() => AppPreferences.NotificationsEnabled = NotificationsToggle.IsOn);
        MinimizeToTrayToggle.Toggled += (_, _) => Save(() => AppPreferences.MinimizeToTray = MinimizeToTrayToggle.IsOn);
        SoundAlarmToggle.Toggled += (_, _) => Save(() => AppPreferences.SoundAlarmEnabled = SoundAlarmToggle.IsOn);
        SoundHighToggle.Toggled += (_, _) => Save(() => AppPreferences.SoundAlarmIncludesHigh = SoundHighToggle.IsOn);
        RansomwareSamplingToggle.Toggled += (_, _) => Save(() => AppPreferences.RansomwareContentSampling = RansomwareSamplingToggle.IsOn);
        ScriptBlockToggle.Toggled += async (_, _) => await SetSensorSettingAsync(Downpour.Contracts.SensorSettingKeys.ScriptBlockAnalysis, ScriptBlockToggle.IsOn);
        IntelLookupsToggle.Toggled += async (_, _) => await SetSensorSettingAsync(Downpour.Contracts.SensorSettingKeys.IntelLookups, IntelLookupsToggle.IsOn);
        QuarantineActionsToggle.Toggled += async (_, _) => await SetSensorSettingAsync(Downpour.Contracts.SensorSettingKeys.QuarantineActions, QuarantineActionsToggle.IsOn);
        ProcessActionsToggle.Toggled += async (_, _) => await SetSensorSettingAsync(Downpour.Contracts.SensorSettingKeys.ProcessTerminationActions, ProcessActionsToggle.IsOn);
        FirewallActionsToggle.Toggled += async (_, _) => await SetSensorSettingAsync(Downpour.Contracts.SensorSettingKeys.FirewallActions, FirewallActionsToggle.IsOn);
        UsbActionsToggle.Toggled += async (_, _) => await SetSensorSettingAsync(Downpour.Contracts.SensorSettingKeys.UsbActions, UsbActionsToggle.IsOn);
        HostIsolationToggle.Toggled += async (_, _) => await SetSensorSettingAsync(Downpour.Contracts.SensorSettingKeys.HostIsolationActions, HostIsolationToggle.IsOn);
        ScheduledTaskActionsToggle.Toggled += async (_, _) => await SetSensorSettingAsync(Downpour.Contracts.SensorSettingKeys.ScheduledTaskActions, ScheduledTaskActionsToggle.IsOn);
        ThreatDatabasesToggle.Toggled += async (_, _) => await SetSensorSettingAsync(Downpour.Contracts.SensorSettingKeys.ThreatDatabases, ThreatDatabasesToggle.IsOn);
        LocalLearningToggle.Toggled += async (_, _) => await SetSensorSettingAsync(Downpour.Contracts.SensorSettingKeys.LocalLearning, LocalLearningToggle.IsOn);
    }

    private async Task LoadSensorSettingsAsync()
    {
        var response = await _sensorSettings.GetAsync();
        if (response?.Settings is null)
        {
            await App.EnsureSensorServiceAsync();
            response = await _sensorSettings.GetAsync();
        }
        _loading = true;
        try
        {
            if (response?.Settings is { } settings)
            {
                ScriptBlockToggle.IsOn = settings.ScriptBlockAnalysis;
                ScriptBlockToggle.IsEnabled = true;
                IntelLookupsToggle.IsOn = settings.IntelLookups;
                IntelLookupsToggle.IsEnabled = true;
                QuarantineActionsToggle.IsOn = settings.QuarantineActions;
                QuarantineActionsToggle.IsEnabled = true;
                ProcessActionsToggle.IsOn = settings.ProcessTerminationActions;
                ProcessActionsToggle.IsEnabled = true;
                FirewallActionsToggle.IsOn = settings.FirewallActions;
                FirewallActionsToggle.IsEnabled = true;
                UsbActionsToggle.IsOn = settings.UsbActions;
                UsbActionsToggle.IsEnabled = true;
                HostIsolationToggle.IsOn = settings.HostIsolationActions;
                HostIsolationToggle.IsEnabled = true;
                ScheduledTaskActionsToggle.IsOn = settings.ScheduledTaskActions;
                ScheduledTaskActionsToggle.IsEnabled = true;
                ThreatDatabasesToggle.IsOn = settings.ThreatDatabases;
                ThreatDatabasesToggle.IsEnabled = true;
                LocalLearningToggle.IsOn = settings.LocalLearning;
                LocalLearningToggle.IsEnabled = true;
                ShowConfiguredKeys(settings.IntelServicesConfigured ?? []);
                SensorSettingsState.Text = "";
            }
            else
            {
                ScriptBlockToggle.IsEnabled = false;
                IntelLookupsToggle.IsEnabled = false;
                QuarantineActionsToggle.IsEnabled = false;
                ProcessActionsToggle.IsEnabled = false;
                FirewallActionsToggle.IsEnabled = false;
                UsbActionsToggle.IsEnabled = false;
                HostIsolationToggle.IsEnabled = false;
                ScheduledTaskActionsToggle.IsEnabled = false;
                ThreatDatabasesToggle.IsEnabled = false;
                LocalLearningToggle.IsEnabled = false;
                SensorSettingsState.Text = "The sensor service is not reachable, so its settings cannot be shown or changed.";
            }
        }
        finally
        {
            _loading = false;
        }
    }

    private (PasswordBox Box, TextBlock State)? KeyControls(string service) => service switch
    {
        Downpour.Contracts.IntelServices.VirusTotal => (VirusTotalKeyBox, VirusTotalKeyState),
        Downpour.Contracts.IntelServices.AbuseIpDb => (AbuseIpDbKeyBox, AbuseIpDbKeyState),
        Downpour.Contracts.IntelServices.GreyNoise => (GreyNoiseKeyBox, GreyNoiseKeyState),
        // Feed key, not a lookup provider: it activates ThreatFox, URLhaus and MalwareBazaar.
        "abuse.ch" => (AbuseChKeyBox, AbuseChKeyState),
        // Identity Theft only; never used by automatic threat-intelligence lookups.
        Downpour.Contracts.IdentityServices.Hibp => (HibpKeyBox, HibpKeyState),
        _ => null
    };

    private void ShowConfiguredKeys(IReadOnlyList<string> configured)
    {
        foreach (var service in Downpour.Contracts.SensorSettingKeys.ApiKeyServices.Append("abuse.ch"))
            if (KeyControls(service) is { } controls)
                controls.State.Text = configured.Contains(service) ? "Configured" : "Not configured";
    }

    private async void SaveIntelKey_Click(object sender, Microsoft.UI.Xaml.RoutedEventArgs e)
    {
        if (sender is not Button { Tag: string service } || KeyControls(service) is not { } controls) return;
        var key = controls.Box.Password.Trim();
        controls.Box.Password = "";
        if (key.Length == 0) { controls.State.Text = "Paste a key first"; return; }
        var response = await _sensorSettings.SetApiKeyAsync(service, key);
        controls.State.Text = response is { Accepted: true } ? "Configured" : "Not saved";
        if (response?.Settings is { } settings) ShowConfiguredKeys(settings.IntelServicesConfigured ?? []);
    }

    private async void RemoveIntelKey_Click(object sender, Microsoft.UI.Xaml.RoutedEventArgs e)
    {
        if (sender is not Button { Tag: string service } || KeyControls(service) is not { } controls) return;
        var response = await _sensorSettings.ClearApiKeyAsync(service);
        if (response?.Settings is { } settings) ShowConfiguredKeys(settings.IntelServicesConfigured ?? []);
        else controls.State.Text = "Not removed";
    }

    private async Task LoadIntelStatusAsync()
    {
        var snapshot = await _intel.TryGetSnapshotAsync();
        IntelResults.Clear();
        IntelLog.Clear();
        if (snapshot is null)
        {
            IntelRunState.Text = "Intel lookup status is unavailable while the sensor service is offline.";
            return;
        }
        IntelRunState.Text = snapshot.LastRunUtc is { } last
            ? $"Last run {last.ToLocalTime():MM-dd HH:mm}: {snapshot.LastRunStatus}"
            : snapshot.LastRunStatus;
        foreach (var result in snapshot.Results.Where(r => r.Verdict != Downpour.Contracts.IntelVerdicts.Clean).Take(20))
            IntelResults.Add($"{result.Verdict} · {result.Indicator} · {result.Service}: {result.Summary}");
        if (IntelResults.Count == 0) IntelResults.Add(snapshot.Results.Count == 0 ? "No results yet." : $"{snapshot.Results.Count} indicators checked; none flagged.");
        foreach (var record in snapshot.RecentLookups.Take(15))
            IntelLog.Add($"{record.SentAtUtc.ToLocalTime():MM-dd HH:mm:ss}  {record.Service,-10} {record.IndicatorKind,-6} {record.Outcome}");
        if (IntelLog.Count == 0) IntelLog.Add("Nothing has been sent.");
    }

    private async Task SetSensorSettingAsync(string key, bool value)
    {
        if (_loading) return;
        var response = await _sensorSettings.SetAsync(key, value);
        SensorSettingsState.Text = response is { Accepted: true } ? "Saved by the sensor service." : "The sensor service did not save the change.";
        if (response is not { Accepted: true }) await LoadSensorSettingsAsync();
    }

    private void Save(Action apply)
    {
        if (!_loading) apply();
        SoundHighToggle.IsEnabled = SoundAlarmToggle.IsOn;
        ShowSaveState();
    }

    private void TestAlarm_Click(object sender, Microsoft.UI.Xaml.RoutedEventArgs e) =>
        AlertNotifier.PlayAlarm(AppPreferences.SoundAlarmIncludesHigh ? "HIGH" : "CRITICAL");

    /// <summary>
    /// Writes the local support bundle. The service snapshot is read once, on a short deadline, and an absent
    /// service is recorded as unknown rather than as a healthy state.
    /// </summary>
    private async void ExportDiagnostics_Click(object sender, Microsoft.UI.Xaml.RoutedEventArgs e)
    {
        DiagnosticsButton.IsEnabled = false;
        DiagnosticsState.Text = "Gathering local facts…";
        try
        {
            await App.EnsureSensorServiceAsync();
            Downpour.Contracts.ThreatDatabaseSnapshot? databases = null;
            string? databaseFailure = null;
            var client = new Downpour.Core.ThreatDatabaseClient();
            try
            {
                using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(8));
                var response = await client.GetSnapshotAsync(deadline.Token);
                if (response is { Accepted: true, Snapshot: { } snapshot }) databases = snapshot;
                else databaseFailure = client.FailureMessage;
            }
            catch (OperationCanceledException)
            {
                databaseFailure = "The sensor service did not answer within eight seconds, so database state is unknown.";
            }

            Downpour.Contracts.AlertRuleCoverageSummary? coverage = null;
            try
            {
                using var alertDeadline = new CancellationTokenSource(TimeSpan.FromSeconds(4));
                coverage = (await new Downpour.Core.SecurityAlertClient().TryGetSnapshotAsync(alertDeadline.Token))?.Coverage;
            }
            catch (OperationCanceledException) { }

            var version = DesktopRelease.CurrentVersion.ToString(3);
            var inputs = new Downpour.Core.DiagnosticsInputs(
                version,
                System.Runtime.InteropServices.RuntimeInformation.FrameworkDescription,
                System.Runtime.InteropServices.RuntimeInformation.ProcessArchitecture.ToString(),
                App.SensorServiceStatusHint,
                databases,
                databaseFailure,
                coverage,
                RefreshTelemetry.Snapshot());
            var text = Downpour.Core.DiagnosticsBundle.Render(
                Downpour.Core.DiagnosticsBundle.Build(Downpour.Core.DiagnosticsReport.Compose(inputs)), version);

            var picker = new Windows.Storage.Pickers.FileSavePicker
            {
                SuggestedStartLocation = Windows.Storage.Pickers.PickerLocationId.DocumentsLibrary,
                SuggestedFileName = $"Downpour-diagnostics-{DateTimeOffset.Now:yyyyMMdd-HHmmss}",
            };
            picker.FileTypeChoices.Add("Text diagnostics", new List<string> { ".txt" });
            WinRT.Interop.InitializeWithWindow.Initialize(picker, App.MainWindowHandle);
            var file = await picker.PickSaveFileAsync();
            if (file is null)
            {
                DiagnosticsState.Text = "Diagnostics export cancelled.";
                return;
            }
            await Windows.Storage.FileIO.WriteTextAsync(file, text);
            DiagnosticsState.Text = $"Saved {text.Length:N0} characters. Review before sharing; nothing was uploaded.";
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or System.Runtime.InteropServices.COMException or InvalidOperationException)
        {
            DiagnosticsState.Text = $"Diagnostics export failed: {ex.Message}";
        }
        finally
        {
            DiagnosticsButton.IsEnabled = true;
        }
    }

    protected override void OnNavigatedTo(NavigationEventArgs e)
    {
        base.OnNavigatedTo(e);
        _ = RefreshCacheAsync();
        _ = RefreshRetentionAsync();
        _loading = true;
        try
        {
            RainEffectsToggle.IsOn = AppPreferences.RainEffectsEnabled;
            ReduceMotionToggle.IsOn = AppPreferences.ReduceMotion;
            AutoStormToggle.IsOn = AppPreferences.AutoStormCycle;
            StormIntensitySlider.Value = StormModeController.CurrentMode;
            StormIntensityLabel.Text = StormModeController.Modes[StormModeController.CurrentMode];
            LoadDisplayPickers();
            NotificationsToggle.IsOn = AppPreferences.NotificationsEnabled;
            MinimizeToTrayToggle.IsOn = AppPreferences.MinimizeToTray;
            SoundAlarmToggle.IsOn = AppPreferences.SoundAlarmEnabled;
            SoundHighToggle.IsOn = AppPreferences.SoundAlarmIncludesHigh;
            RansomwareSamplingToggle.IsOn = AppPreferences.RansomwareContentSampling;
            SoundHighToggle.IsEnabled = SoundAlarmToggle.IsOn;
            NotificationState.Text = App.NotificationsUnavailable ?? "";
            _ = LoadSensorSettingsAsync();
            _ = LoadIntelStatusAsync();
        }
        finally
        {
            _loading = false;
        }
        ShowSaveState();
    }

    private void LoadDisplayPickers()
    {
        var appChoices = DisplayChoices.ForWindow(AppPreferences.WindowMonitorId);
        AppMonitorPicker.ItemsSource = appChoices;
        var appSelected = DisplayChoices.Selected(appChoices, AppPreferences.WindowMonitorId);
        AppMonitorPicker.SelectedItem = appSelected;

        var visualsChoices = DisplayChoices.ForVisuals(AppPreferences.VisualsMonitorId);
        VisualsMonitorPicker.ItemsSource = visualsChoices;
        var visualsSelected = DisplayChoices.Selected(visualsChoices, AppPreferences.VisualsMonitorId);
        VisualsMonitorPicker.SelectedItem = visualsSelected;

        // A save that still names the attached monitor the old way (\\.\DISPLAYn, or a port it has since left) is
        // rewritten to that same monitor's stable id, so the next renumbering cannot lose it. Nothing else changes.
        if (appSelected.Id.Length > 0 && !string.Equals(appSelected.Id, AppPreferences.WindowMonitorId, StringComparison.OrdinalIgnoreCase))
            AppPreferences.WindowMonitorId = appSelected.Id;
        if (visualsSelected.Id.Length > 0 && !string.Equals(visualsSelected.Id, AppPreferences.VisualsMonitorId, StringComparison.OrdinalIgnoreCase))
            AppPreferences.VisualsMonitorId = visualsSelected.Id;

        DisplayState.Text = "";
    }

    private void AppMonitor_SelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        if (_loading || AppMonitorPicker.SelectedItem is not DisplayChoice choice) return;
        AppPreferences.WindowMonitorId = choice.Id;
        DisplayState.Text = choice.Id.Length == 0
            ? "The Downpour window will keep opening where Windows places it."
            : $"The Downpour window will open on {choice.Label} next time it starts.";
        ShowSaveState();
    }

    private void VisualsMonitor_SelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        if (_loading || VisualsMonitorPicker.SelectedItem is not DisplayChoice choice) return;
        AppPreferences.VisualsMonitorId = choice.Id;
        DisplayState.Text = choice.Id.Length == 0
            ? "Fullscreen Visuals will keep following the Downpour window."
            : $"Fullscreen Visuals will open on {choice.Label} from now on.";
        ShowSaveState();
    }

    private void RainEffects_Toggled(object sender, Microsoft.UI.Xaml.RoutedEventArgs e)
    {
        if (!_loading) AppPreferences.RainEffectsEnabled = RainEffectsToggle.IsOn;
        ShowSaveState();
    }

    private void ReduceMotion_Toggled(object sender, Microsoft.UI.Xaml.RoutedEventArgs e)
    {
        if (!_loading) AppPreferences.ReduceMotion = ReduceMotionToggle.IsOn;
        ShowSaveState();
    }

    private void AutoStorm_Toggled(object sender, Microsoft.UI.Xaml.RoutedEventArgs e)
    {
        if (!_loading)
        {
            AppPreferences.AutoStormCycle = AutoStormToggle.IsOn;
            StormModeController.SetAutomaticCycling(AppPreferences.AutoStormCycle);
        }
        ShowSaveState();
    }

    private void SettingsPage_Loaded(object sender, Microsoft.UI.Xaml.RoutedEventArgs e) => StormModeController.ModeChanged += StormMode_ModeChanged;

    private void SettingsPage_Unloaded(object sender, Microsoft.UI.Xaml.RoutedEventArgs e) => StormModeController.ModeChanged -= StormMode_ModeChanged;

    private void StormMode_ModeChanged(int mode)
    {
        if (!DispatcherQueue.HasThreadAccess)
        {
            DispatcherQueue.TryEnqueue(() => SyncStormIntensity(mode));
            return;
        }
        SyncStormIntensity(mode);
    }

    private void SyncStormIntensity(int mode)
    {
        mode = Math.Clamp(mode, 0, StormModeController.Modes.Length - 1);
        _syncingStormIntensity = true;
        try
        {
            StormIntensitySlider.Value = mode;
            StormIntensityLabel.Text = StormModeController.Modes[mode];
        }
        finally
        {
            _syncingStormIntensity = false;
        }
    }

    private void StormIntensity_ValueChanged(object sender, RangeBaseValueChangedEventArgs e)
    {
        if (_loading || _syncingStormIntensity) return;
        var mode = Math.Clamp((int)Math.Round(e.NewValue), 0, StormModeController.Modes.Length - 1);
        StormIntensityLabel.Text = StormModeController.Modes[mode];
        StormModeController.SetAutomaticCycling(false);
        StormModeController.SetMode(mode);
    }

    private void ShowSaveState() => SaveState.Text = AppPreferences.PersistenceAvailable
        ? "Preferences are saved locally for this Windows user."
        : "Local preference storage is unavailable; current choices last only until the app closes.";
}
