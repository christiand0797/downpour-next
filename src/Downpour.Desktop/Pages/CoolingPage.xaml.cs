using System;
using System.Collections.Generic;
using System.Linq;
using Downpour_Desktop.Cooling;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Controls.Primitives;

namespace Downpour_Desktop.Pages;

public sealed partial class CoolingPage : Page
{
    private readonly FanService _fans = CoolingHost.Fans;
    private readonly EventHandler _tickHandler;
    private readonly EventHandler _channelsHandler;

    private bool _loading;
    private FanChannelState? _selected;
    private AlertAction _alertAction = AlertAction.None;

    private enum AlertAction
    {
        None,
        InstallPawnIo,
        Elevate
    }

    public CoolingPage()
    {
        InitializeComponent();

        _tickHandler = (_, _) => DispatcherQueue.TryEnqueue(ApplySnapshot);
        _channelsHandler = (_, _) => DispatcherQueue.TryEnqueue(ReloadChannels);

        _fans.Tick += _tickHandler;
        _fans.ChannelsChanged += _channelsHandler;
        Editor.CurveChanged += Editor_CurveChanged;

        Loaded += Page_Loaded;
        Unloaded += Page_Unloaded;
    }

    private void Page_Loaded(object sender, RoutedEventArgs e)
    {
        _loading = true;
        RestoreOnExitToggle.IsOn = _fans.Settings.RestoreBiosOnExit;
        _loading = false;

        ReloadChannels();
    }

    private void Page_Unloaded(object sender, RoutedEventArgs e)
    {
        _fans.Tick -= _tickHandler;
        _fans.ChannelsChanged -= _channelsHandler;
        Editor.CurveChanged -= Editor_CurveChanged;
    }

    private void ReloadChannels()
    {
        _loading = true;

        string? keepKey = _selected?.Key;
        ChannelList.ItemsSource = _fans.Channels;

        _selected = keepKey is null
            ? _fans.Channels.FirstOrDefault()
            : _fans.Channels.FirstOrDefault(c => c.Key == keepKey) ?? _fans.Channels.FirstOrDefault();

        ChannelList.SelectedItem = _selected;

        _loading = false;

        RefreshDetail();
        ApplySnapshot();
    }

    private void ChannelList_SelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        if (_loading)
        {
            return;
        }

        _selected = ChannelList.SelectedItem as FanChannelState;
        RefreshDetail();
    }

    private void RefreshDetail()
    {
        if (_selected is null)
        {
            DetailPanel.Visibility = Visibility.Collapsed;
            EmptyDetail.Visibility = Visibility.Visible;
            return;
        }

        EmptyDetail.Visibility = Visibility.Collapsed;
        DetailPanel.Visibility = Visibility.Visible;

        _loading = true;

        ChannelName.Text = _selected.Name;
        ChannelHardware.Text = $"{_selected.HardwareName} · {_selected.Group}";
        StatusChipText.Text = _selected.Status;

        BiosToggle.IsChecked = _selected.Mode == FanMode.Bios;
        ManualToggle.IsChecked = _selected.Mode == FanMode.Manual;
        CurveToggle.IsChecked = _selected.Mode == FanMode.Curve;

        AutoHint.Visibility = _selected.IsBios ? Visibility.Visible : Visibility.Collapsed;
        ManualSection.Visibility = _selected.IsManual ? Visibility.Visible : Visibility.Collapsed;
        CurveSection.Visibility = _selected.IsCurve ? Visibility.Visible : Visibility.Collapsed;

        ManualSlider.Minimum = Math.Max(0, _selected.MinPercent);
        ManualSlider.Maximum = _selected.MaxPercent > 0 ? _selected.MaxPercent : 100;
        ManualSlider.Value = Math.Clamp(_selected.ManualPercent, ManualSlider.Minimum, ManualSlider.Maximum);
        ManualValueText.Text = $"{ManualSlider.Value:F0}%";

        BuildTempOptions();
        Editor.Load(_selected.Points, _selected.SourceTemp);
        UpdateCurveSummary();

        _loading = false;

        UpdateLiveReadout();
    }

    private void BuildTempOptions()
    {
        Snapshot snapshot = _fans.Snapshot;

        List<TempOption> options = snapshot.Temps
            .Where(kv => FanService.IsPlausibleTemp(kv.Value))
            .Select(kv => new TempOption(kv.Key, snapshot.TempLabels.TryGetValue(kv.Key, out string? label) ? label : kv.Key))
            .OrderBy(o => o.Label, StringComparer.OrdinalIgnoreCase)
            .ToList();

        TempCombo.ItemsSource = options;
        TempCombo.SelectedItem = options.FirstOrDefault(o => o.Key == _selected?.TempSourceKey) ?? options.FirstOrDefault();
    }

    private void UpdateCurveSummary()
    {
        if (_selected is null)
        {
            CurveSummaryText.Text = string.Empty;
            return;
        }

        string points = string.Join("  ·  ", _selected.Points
            .OrderBy(p => p.Temp)
            .Select(p => $"{p.Temp:F0}° / {p.Percent:F0}%"));

        CurveSummaryText.Text = points;
    }

    private void ApplySnapshot()
    {
        Snapshot snapshot = _fans.Snapshot;
        StatusLineText.Text = snapshot.StatusLine;

        foreach (FanChannelState channel in _fans.Channels)
        {
            if (snapshot.Rpm.TryGetValue(channel.Key, out double? rpm))
            {
                channel.Rpm = rpm;
            }

            if (snapshot.Applied.TryGetValue(channel.Key, out double? applied))
            {
                channel.Applied = applied;
            }

            if (snapshot.Status.TryGetValue(channel.Key, out string? status))
            {
                channel.Status = status;
            }

            if (channel.TempSourceKey is string key && snapshot.Temps.TryGetValue(key, out double? temp))
            {
                channel.SourceTemp = temp;
            }
        }

        UpdateChips(snapshot);
        UpdateAlert(snapshot);
        UpdateLiveReadout();

        if (_selected is not null && _selected.IsCurve)
        {
            Editor.UpdateCurrentTemp(_selected.SourceTemp);
        }
    }

    private void UpdateLiveReadout()
    {
        if (_selected is null)
        {
            return;
        }

        AppliedMetric.Text = _selected.PercentText;
        RpmMetric.Text = _selected.RpmText;
        TempMetric.Text = _selected.SourceTempText;
        StatusChipText.Text = _selected.Status;
    }

    private void UpdateChips(Snapshot snapshot)
    {
        DriverChipText.Text = _fans.PawnIoInstalled
            ? (snapshot.LowLevelActive ? "PAWNIO · LINKED" : "PAWNIO · NO DATA")
            : "PAWNIO · MISSING";

        ElevationChipText.Text = _fans.IsElevated ? "ADMIN · ELEVATED" : "STANDARD USER";
        ChannelChipText.Text = $"{_fans.Channels.Count} CHANNEL{(_fans.Channels.Count == 1 ? string.Empty : "S")}";
    }

    private void UpdateAlert(Snapshot snapshot)
    {
        if (!_fans.PawnIoInstalled)
        {
            ShowAlert(
                AlertAction.InstallPawnIo,
                "PAWNIO DRIVER NOT FOUND",
                "Motherboard, CPU and case fans need LibreHardwareMonitor's signed PawnIO driver to reach the Super I/O chip. "
                + "Install it from the official site, then reopen this app. GPU fans can be controlled without it.",
                "GET PAWNIO",
                "RESTART AS ADMIN");
            return;
        }

        if (!_fans.IsElevated)
        {
            ShowAlert(
                AlertAction.Elevate,
                "ADMINISTRATOR REQUIRED",
                "Fan writes and low-level sensor reads need elevation. Restart the app as administrator to control every channel.",
                "RESTART AS ADMIN",
                null);
            return;
        }

        if (_fans.Channels.Count == 0)
        {
            ShowAlert(
                AlertAction.None,
                "NO CONTROLLABLE CHANNELS",
                snapshot.LowLevelActive
                    ? "No fan headers on this machine report a controllable channel. Check that fans are plugged into PWM headers on the motherboard or GPU."
                    : "The driver loaded but no sensors responded. A reboot usually clears a stale PawnIO session.",
                null,
                null);
            return;
        }

        AlertCard.Visibility = Visibility.Collapsed;
        _alertAction = AlertAction.None;
    }

    private void ShowAlert(AlertAction action, string title, string text, string? primary, string? secondary)
    {
        _alertAction = action;
        AlertCard.Visibility = Visibility.Visible;
        AlertTitle.Text = title;
        AlertText.Text = text;

        AlertPrimaryButton.Content = primary ?? string.Empty;
        AlertPrimaryButton.Visibility = primary is null ? Visibility.Collapsed : Visibility.Visible;

        AlertSecondaryButton.Content = secondary ?? string.Empty;
        AlertSecondaryButton.Visibility = secondary is null ? Visibility.Collapsed : Visibility.Visible;
    }

    private void AlertPrimary_Click(object sender, RoutedEventArgs e)
    {
        switch (_alertAction)
        {
            case AlertAction.InstallPawnIo:
                FanService.OpenUrl(_fans.PawnIoUrl);
                break;
            case AlertAction.Elevate:
                Elevate();
                break;
        }
    }

    private void AlertSecondary_Click(object sender, RoutedEventArgs e)
    {
        Elevate();
    }

    private void Elevate()
    {
        if (FanService.RestartElevated())
        {
            Application.Current.Exit();
        }
    }

    private void Mode_Click(object sender, RoutedEventArgs e)
    {
        if (_loading || _selected is null)
        {
            return;
        }

        FanMode mode = ReferenceEquals(sender, ManualToggle)
            ? FanMode.Manual
            : ReferenceEquals(sender, CurveToggle)
                ? FanMode.Curve
                : FanMode.Bios;

        _fans.SetMode(_selected, mode);
        RefreshDetail();
    }

    private void ManualSlider_ValueChanged(object sender, RangeBaseValueChangedEventArgs e)
    {
        if (_loading || _selected is null)
        {
            return;
        }

        ManualValueText.Text = $"{e.NewValue:F0}%";
        _fans.SetManualPercent(_selected, e.NewValue);
    }

    private void TempCombo_SelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        if (_loading || _selected is null || TempCombo.SelectedItem is not TempOption option)
        {
            return;
        }

        _fans.SetTempSource(_selected, option.Key);
    }

    private void Editor_CurveChanged(object? sender, EventArgs e)
    {
        if (_loading || _selected is null)
        {
            return;
        }

        _fans.SetPoints(_selected, Editor.Points.Select(p => new CurvePoint(p.Temp, p.Percent)).ToList());
        UpdateCurveSummary();
    }

    private void ResetCurve_Click(object sender, RoutedEventArgs e)
    {
        if (_selected is null)
        {
            return;
        }

        _fans.SetPoints(_selected, FanCurve.CreateDefault());
        Editor.Load(_selected.Points, _selected.SourceTemp);
        UpdateCurveSummary();
    }

    private void RestoreOnExit_Toggled(object sender, RoutedEventArgs e)
    {
        if (_loading)
        {
            return;
        }

        _fans.SetRestoreOnExit(RestoreOnExitToggle.IsOn);
    }

    private void RestoreAll_Click(object sender, RoutedEventArgs e)
    {
        _fans.RestoreAllToBios();
        RefreshDetail();
    }
}
