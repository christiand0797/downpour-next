using System.Collections.ObjectModel;
using System.Net.Http;
using System.Text.Json;
using Downpour.Contracts;
using Downpour.Core;
using Downpour_Desktop.Weather;
using Microsoft.UI;
using Microsoft.UI.Dispatching;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Media;
using Microsoft.UI.Xaml.Navigation;
using Microsoft.UI.Xaml.Shapes;
using Microsoft.UI.Text;
using Windows.Foundation;
using Windows.UI;

namespace Downpour_Desktop.Pages;

public sealed partial class HomePage : Page
{
    private readonly DispatcherQueueTimer _snapshotTimer;
    private readonly SystemSnapshotClient _snapshotClient = new();
    private readonly Queue<ResourceSample> _history = new();
    private bool _snapshotRequestInFlight;
    private bool _updateRequestInFlight;
    private bool _securityRequestInFlight;
    private readonly ThreatDatabaseClient _threatClient = new();
    private DateTimeOffset _setupFeedsCheckedAt = DateTimeOffset.MinValue;
    private bool _setupFeedsAnswered;
    private int _setupFeedsReady;
    private int _setupFeedsFailed;
    private DateTimeOffset? _setupObservingSince;
    private OnboardingStep _setupStep = OnboardingStep.DownloadFeeds;
    private DateTimeOffset _hardeningCheckedAt = DateTimeOffset.MinValue;
    private readonly SecurityAlertClient _alertClient = new();
    private readonly BlossomScene _blossom = new();
    private readonly List<(Rectangle All, Rectangle Serious)> _pulseBars = [];
    private Line? _pulseThreshold;
    private ThreatPulseReading? _pulse;
    private readonly HardeningPostureClient _hardeningClient = new();
    private readonly SensorSettingsClient _settingsClient = new();
    private DateTimeOffset _settingsCheckedAt = DateTimeOffset.MinValue;
    private CircularGauge? _cpuGauge;
    private CircularGauge? _memoryGauge;
    private ChartGrid? _resourceGrid;
    private ChartLineRenderer? _cpuSeries;
    private ChartLineRenderer? _memorySeries;
    private WeatherSnapshot? _weather;
    private DateTimeOffset _weatherAttemptedAt = DateTimeOffset.MinValue;
    private bool _weatherRequestInFlight;

    public ObservableCollection<DashboardProcessRow> Processes { get; } = [];

    public HomePage()
    {
        InitializeComponent();
        SakuraLayer.Content = _blossom;
        _blossom.Attach(HomeContent, BlossomBand, CatPerch);
        _cpuGauge = new CircularGauge("CPU", Color.FromArgb(255, 74, 220, 243));
        _memoryGauge = new CircularGauge("MEMORY", Color.FromArgb(255, 178, 121, 248));
        GaugeHost.Children.Add(_cpuGauge);
        GaugeHost.Children.Add(_memoryGauge);

        _snapshotTimer = DispatcherQueue.GetForCurrentThread().CreateTimer();
        _snapshotTimer.Interval = TimeSpan.FromMilliseconds(500);
        _snapshotTimer.IsRepeating = true;
        _snapshotTimer.Tick += async (_, _) =>
        {
            await RefreshSnapshotAsync();
            await RefreshSecurityAsync();
            if (DateTimeOffset.UtcNow - _weatherAttemptedAt > TimeSpan.FromMinutes(10)) await RefreshWeatherAsync();
        };
        _snapshotTimer.Start();
        _ = RefreshSnapshotAsync();
        _ = RefreshSecurityAsync();
        _ = RefreshWeatherAsync();
    }

    protected override void OnNavigatedTo(NavigationEventArgs e)
    {
        base.OnNavigatedTo(e);
        StormModeController.ModeChanged += UpdateStormModeButton;
        UpdateStormModeButton(StormModeController.CurrentMode);
        if (!_snapshotTimer.IsRunning) _snapshotTimer.Start();
        _ = RefreshSnapshotAsync();
        if (DateTimeOffset.UtcNow - _weatherAttemptedAt > TimeSpan.FromMinutes(10)) _ = RefreshWeatherAsync();
    }

    protected override void OnNavigatedFrom(NavigationEventArgs e)
    {
        StormModeController.ModeChanged -= UpdateStormModeButton;
        _snapshotTimer.Stop();
        base.OnNavigatedFrom(e);
    }

    private void VisualsButton_Click(object sender, Microsoft.UI.Xaml.RoutedEventArgs e)
    {
        App.NavigateToRoute("visuals", true);
    }

    private void VisualsFullscreenButton_Click(object sender, Microsoft.UI.Xaml.RoutedEventArgs e)
    {
        App.NavigateToRoute("visuals", new VisualsOpenRequest(Start: true, Fullscreen: true));
    }

    private void StormModeButton_Click(object sender, Microsoft.UI.Xaml.RoutedEventArgs e) => StormModeController.Cycle();

    private async void UpdateButton_Click(object sender, Microsoft.UI.Xaml.RoutedEventArgs e)
    {
        if (_updateRequestInFlight) return;
        var restarting = false;
        _updateRequestInFlight = true;
        UpdateButton.IsEnabled = false;
        UpdateButton.Content = "Checking updates…";
        try
        {
            var progress = new Progress<string>(message => UpdateButton.Content = message);
            var result = await PortableUpdateInstaller.CheckAndStageAsync(progress);
            UpdateButton.Content = result.Updated ? "Restarting to update…" : "⟳  Update Downpour";
            ToolTipService.SetToolTip(UpdateButton, result.Message);
            if (result.Updated)
            {
                restarting = true;
                App.CloseMainWindow();
            }
        }
        catch (Exception exception)
        {
            UpdateButton.Content = "⟳  Update Downpour";
            var detail = exception.Message.Length > 220 ? exception.Message[..220] : exception.Message;
            ToolTipService.SetToolTip(UpdateButton, $"Update did not complete: {detail}");
            SensorDescription.Text = $"Update did not complete: {detail}";
        }
        finally
        {
            _updateRequestInFlight = false;
            if (!restarting) UpdateButton.IsEnabled = true;
        }
    }

    private void UpdateStormModeButton(int mode)
    {
        if (DispatcherQueue.HasThreadAccess)
        {
            StormModeButton.Content = $"⛈  {StormModeController.Modes[mode]} · {(StormModeController.IsManual ? "MANUAL" : "AUTO")}";
            return;
        }
        _ = DispatcherQueue.TryEnqueue(() => StormModeButton.Content = $"⛈  {StormModeController.Modes[mode]} · {(StormModeController.IsManual ? "MANUAL" : "AUTO")}");
    }

    /// <summary>
    /// Security status from data the service already collects: open CRITICAL/HIGH or verified alerts (Threats), the
    /// Security Center antivirus check, and hardening findings. Posture is re-read at most once a minute.
    /// </summary>
    /// <summary>Response-action switches (every 10 s) and the route catalog, so the strip never shows stale claims.</summary>
    private async Task RefreshFooterAsync()
    {
        if (MigrationStatusText.Text.Length == 0)
        {
            try
            {
                var routes = CapabilityRegistry.Load(System.IO.Path.Combine(AppContext.BaseDirectory, "capabilities.json"));
                var complete = routes.Count(r => !r.Status.Equals("in-progress", StringComparison.OrdinalIgnoreCase));
                MigrationStatusText.Text = $"{routes.Count} routes · {complete} complete · {routes.Count - complete} in progress";
            }
            catch (Exception ex) when (ex is IOException or InvalidDataException or UnauthorizedAccessException)
            {
                MigrationStatusText.Text = "Route catalog unavailable";
            }
        }
        if (DateTimeOffset.UtcNow - _settingsCheckedAt < TimeSpan.FromSeconds(10)) return;
        _settingsCheckedAt = DateTimeOffset.UtcNow;
        var response = await _settingsClient.GetAsync();
        if (response?.Settings is not { } settings)
        {
            ActionsStatusText.Text = "Unknown · sensor service offline";
            return;
        }
        var enabled = new[]
        {
            (settings.QuarantineActions, "quarantine"), (settings.ProcessTerminationActions, "process"), (settings.FirewallActions, "firewall"),
            (settings.UsbActions, "USB"), (settings.HostIsolationActions, "isolation"),
        }.Where(a => a.Item1).Select(a => a.Item2).ToArray();
        ActionsStatusText.Text = enabled.Length == 0
            ? "All switched off in Settings · observe only"
            : $"Confirm to act · {string.Join(", ", enabled)}";
    }

    private void PulseChart_SizeChanged(object sender, Microsoft.UI.Xaml.SizeChangedEventArgs e) => RenderPulse();

    /// <summary>Threat Pulse bars: created once, then only resized and recoloured, so the 1 s refresh costs no layout churn.</summary>
    private void RenderPulse()
    {
        if (_pulse is not { } pulse) return;
        // Words first: they must update even before the chart has been laid out.
        var tone = pulse.State switch
        {
            ThreatPulseStates.Spike => "HudMagentaBrush",
            ThreatPulseStates.Elevated => "HudAmberBrush",
            ThreatPulseStates.Learning => "HudTextDimBrush",
            _ => "HudGreenBrush",
        };
        var current = (Brush)Microsoft.UI.Xaml.Application.Current.Resources[tone];
        PulseHeadline.Text = pulse.Headline;
        PulseDetail.Text = pulse.Detail;
        PulseDot.Fill = current;
        if (PulseChart.ActualWidth < 40) return;
        if (_pulseBars.Count == 0)
        {
            for (var i = 0; i < 24; i++)
            {
                var all = new Rectangle { RadiusX = 2, RadiusY = 2 };
                var serious = new Rectangle { RadiusX = 2, RadiusY = 2, Fill = (Brush)Microsoft.UI.Xaml.Application.Current.Resources["HudRedBrush"] };
                PulseChart.Children.Add(all);
                PulseChart.Children.Add(serious);
                _pulseBars.Add((all, serious));
            }
            _pulseThreshold = new Line
            {
                Stroke = (Brush)Microsoft.UI.Xaml.Application.Current.Resources["HudAmberBrush"],
                StrokeThickness = 1,
                StrokeDashArray = [4, 3],
                Opacity = 0.8,
            };
            PulseChart.Children.Add(_pulseThreshold);
        }

        var width = PulseChart.ActualWidth;
        var height = PulseChart.Height;
        var scale = Math.Max(1, Math.Max(pulse.Last24Hours.Max(h => h.Count), pulse.Threshold));
        var slot = width / 24;
        var barWidth = Math.Max(2, slot - 3);
        var normal = (Brush)Microsoft.UI.Xaml.Application.Current.Resources["HudCyanBrush"];
        for (var i = 0; i < 24; i++)
        {
            var hour = pulse.Last24Hours[i];
            var (all, serious) = _pulseBars[i];
            var h = hour.Count == 0 ? 2 : Math.Max(3, hour.Count / scale * (height - 2));
            var sh = hour.Serious == 0 ? 0 : Math.Max(2, hour.Serious / scale * (height - 2));
            all.Width = serious.Width = barWidth;
            all.Height = h;
            serious.Height = sh;
            all.Fill = i == 23 ? current : normal;
            all.Opacity = hour.Count == 0 ? 0.25 : i == 23 ? 1 : 0.65;
            Microsoft.UI.Xaml.Controls.Canvas.SetLeft(all, i * slot);
            Microsoft.UI.Xaml.Controls.Canvas.SetTop(all, height - h);
            Microsoft.UI.Xaml.Controls.Canvas.SetLeft(serious, i * slot);
            Microsoft.UI.Xaml.Controls.Canvas.SetTop(serious, height - sh);
            Microsoft.UI.Xaml.Automation.AutomationProperties.SetName(all, $"{hour.StartUtc.ToLocalTime():HH}:00, {hour.Count} new findings, {hour.Serious} high or critical");
        }
        if (_pulseThreshold is not null)
        {
            var y = height - pulse.Threshold / scale * (height - 2);
            _pulseThreshold.X1 = 0;
            _pulseThreshold.X2 = width;
            _pulseThreshold.Y1 = _pulseThreshold.Y2 = y;
            _pulseThreshold.Visibility = pulse.State == ThreatPulseStates.Learning ? Microsoft.UI.Xaml.Visibility.Collapsed : Microsoft.UI.Xaml.Visibility.Visible;
        }
    }

    private async Task RefreshSecurityAsync()
    {
        if (_securityRequestInFlight) return;
        _securityRequestInFlight = true;
        try
        {
            var alerts = await _alertClient.TryGetSnapshotAsync();
            EngineStatusText.Text = alerts is null
                ? "Sensor service offline · no counts shown"
                : $"Running · {alerts.Alerts.Count:N0} alerts from {alerts.Alerts.Select(a => a.LogName).Distinct().Count():N0} sources";
            await RefreshFooterAsync();
            if (alerts is null)
            {
                ThreatsMetricValue.Text = "—";
                ThreatsMetricDetail.Text = "Alert store unavailable while the sensor service is offline";
            }
            else
            {
                _pulse = ThreatPulse.Compute(alerts, DateTimeOffset.UtcNow);
                RenderPulse();
                var open = alerts.Alerts.Where(a => a.State is "Open" or "Acknowledged").ToArray();
                var threats = open.Count(SecurityFindingCatalog.IsThreat);
                ThreatsMetricValue.Text = threats.ToString("N0");
                _blossom.SetThreats(threats);
                ThreatsMetricDetail.Text = threats == 0
                    ? $"No open threats · {open.Length - threats:N0} possible threats awaiting review"
                    : $"{open.Count(a => a.Severity == "CRITICAL"):N0} critical · {open.Length - threats:N0} possible threats · open Triage to review";
            }

            await RefreshSetupAsync(alerts);

            if (DateTimeOffset.UtcNow - _hardeningCheckedAt < TimeSpan.FromMinutes(1)) return;
            var posture = await _hardeningClient.TryGetSnapshotAsync();
            if (posture is null)
            {
                AntivirusMetricValue.Text = "—";
                AntivirusMetricDetail.Text = "Posture unavailable while the sensor service is offline";
                HardeningMetricValue.Text = "—";
                HardeningMetricDetail.Text = "Posture unavailable while the sensor service is offline";
                return;
            }
            _hardeningCheckedAt = DateTimeOffset.UtcNow;
            var antivirus = posture.Checks.FirstOrDefault(check => check.Id == "antivirus");
            AntivirusMetricValue.Text = antivirus?.State switch
            {
                PostureStates.Pass => "On",
                PostureStates.Finding => "At risk",
                _ => "Unknown",
            };
            AntivirusMetricDetail.Text = antivirus?.Detail ?? "Not reported by this version of the service";
            var findings = posture.Checks.Count(check => check.State == PostureStates.Finding);
            var unknown = posture.Checks.Count(check => check.State == PostureStates.Unknown);
            HardeningMetricValue.Text = findings.ToString("N0");
            HardeningMetricDetail.Text = $"of {posture.Checks.Count} checks · {unknown} need administrator rights or are unreadable";
        }
        finally
        {
            _securityRequestInFlight = false;
        }
    }

    private async void WeatherRefreshButton_Click(object sender, Microsoft.UI.Xaml.RoutedEventArgs e) =>
        await RefreshWeatherAsync(force: true);

    /// <summary>
    /// Approximate local forecast from the public IP and Open-Meteo. The card keeps the last good reading
    /// when the network is unavailable and says so instead of blanking out.
    /// </summary>
    private async Task RefreshWeatherAsync(bool force = false)
    {
        if (_weatherRequestInFlight) return;
        if (!force && DateTimeOffset.UtcNow - _weatherAttemptedAt < TimeSpan.FromMinutes(10)) return;

        _weatherAttemptedAt = DateTimeOffset.UtcNow;
        _weatherRequestInFlight = true;
        WeatherStatus.Text = _weather is null ? "Locating…" : "Refreshing…";
        try
        {
            var snapshot = await WeatherService.FetchAsync();
            _weather = snapshot;
            RenderWeather(snapshot);
        }
        catch (Exception exception) when (exception is HttpRequestException or TaskCanceledException
                                              or JsonException or InvalidOperationException or FormatException)
        {
            if (_weather is null)
            {
                WeatherStatus.Text = "Offline";
                WeatherCondition.Text = "Forecast unavailable";
                WeatherDetail.Text = "No answer from the weather service. Check the connection and refresh.";
                WeatherPlace.Text = "Local conditions";
                WeatherChartEmpty.Text = "The hourly forecast appears once the weather service answers";
                WeatherChartEmpty.Visibility = Microsoft.UI.Xaml.Visibility.Visible;
            }
            else
            {
                WeatherStatus.Text = $"Offline · last update {_weather.Retrieved:HH:mm}";
            }
        }
        finally
        {
            _weatherRequestInFlight = false;
        }
    }

    private void RenderWeather(WeatherSnapshot snapshot)
    {
        var (condition, glyph) = WeatherText.Describe(snapshot.Code, snapshot.IsDay);
        WeatherGlyph.Text = glyph;
        WeatherTemp.Text = snapshot.TemperatureText;
        WeatherCondition.Text = condition;
        WeatherDetail.Text = $"Feels like {snapshot.FeelsLikeText} · Wind {snapshot.WindText} · Humidity {snapshot.Humidity}%";
        WeatherPlace.Text = snapshot.LocationText;
        WeatherStatus.Text = $"Updated {snapshot.Retrieved:HH:mm} · {snapshot.Hours.Count} h ahead";
        RenderWeatherDays(snapshot);
        DrawWeatherChart();
    }

    private void RenderWeatherDays(WeatherSnapshot snapshot)
    {
        WeatherDays.Children.Clear();
        var dim = new SolidColorBrush(Color.FromArgb(200, 0x9C, 0xC9, 0xDC));
        foreach (var day in snapshot.Days)
        {
            var (_, glyph) = WeatherText.Describe(day.Code, true);
            var row = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 6 };
            row.Children.Add(new TextBlock
            {
                Text = day.Date.DayOfWeek.ToString()[..3], FontSize = 11, Width = 30, Foreground = dim
            });
            row.Children.Add(new TextBlock
            {
                Text = glyph, FontFamily = new FontFamily("Segoe UI Emoji"), FontSize = 12, Width = 20
            });
            row.Children.Add(new TextBlock
            {
                Text = $"{Math.Round(day.Max)}° / {Math.Round(day.Min)}°", FontSize = 11, Width = 62
            });
            row.Children.Add(new TextBlock
            {
                Text = $"{day.RainChance}%", FontSize = 11, Width = 30, Foreground = dim
            });
            WeatherDays.Children.Add(row);
        }
    }

    private void WeatherChart_SizeChanged(object sender, Microsoft.UI.Xaml.SizeChangedEventArgs e) => DrawWeatherChart();

    /// <summary>Hourly temperature line with rain-chance columns, drawn at the card's current width.</summary>
    private void DrawWeatherChart()
    {
        WeatherChart.Children.Clear();
        var hours = _weather?.Hours;
        var width = WeatherChart.ActualWidth;
        var height = WeatherChart.ActualHeight;
        if (hours is null || hours.Count < 2 || width < 60 || height < 40)
        {
            WeatherChartEmpty.Visibility = Microsoft.UI.Xaml.Visibility.Visible;
            return;
        }
        WeatherChartEmpty.Visibility = Microsoft.UI.Xaml.Visibility.Collapsed;

        var minimum = hours.Min(point => point.Temperature);
        var maximum = hours.Max(point => point.Temperature);
        if (maximum - minimum < 2)
        {
            maximum += 1;
            minimum -= 1;
        }

        const double left = 6, right = 6, top = 18, bottom = 18;
        var plotWidth = width - left - right;
        var plotHeight = height - top - bottom;
        double X(int index) => left + plotWidth * index / (hours.Count - 1);
        double Y(double value) => top + (1 - (value - minimum) / (maximum - minimum)) * plotHeight;

        for (var index = 0; index < hours.Count; index++)
        {
            var chance = hours[index].RainChance / 100d;
            if (chance < 0.02) continue;
            var barHeight = Math.Max(2, chance * plotHeight * 0.6);
            var bar = new Rectangle
            {
                Width = Math.Max(3, plotWidth / hours.Count - 4),
                Height = barHeight,
                RadiusX = 1,
                RadiusY = 1,
                Fill = new SolidColorBrush(Color.FromArgb(64, 0x00, 0xE5, 0xFF))
            };
            Canvas.SetLeft(bar, X(index) - bar.Width / 2);
            Canvas.SetTop(bar, height - bottom - barHeight);
            WeatherChart.Children.Add(bar);
        }

        var line = new Polyline
        {
            Stroke = new SolidColorBrush(Color.FromArgb(255, 0x5C, 0xEE, 0xFF)),
            StrokeThickness = 1.8,
            StrokeLineJoin = PenLineJoin.Round
        };
        for (var index = 0; index < hours.Count; index++)
        {
            line.Points.Add(new Point(X(index), Y(hours[index].Temperature)));
        }
        WeatherChart.Children.Add(line);

        var dotBrush = new SolidColorBrush(Color.FromArgb(255, 0xEA, 0xFB, 0xFF));
        var labelBrush = new SolidColorBrush(Color.FromArgb(170, 0x9C, 0xC9, 0xDC));
        for (var index = 0; index < hours.Count; index++)
        {
            var dot = new Ellipse { Width = 3.6, Height = 3.6, Fill = dotBrush };
            Canvas.SetLeft(dot, X(index) - 1.8);
            Canvas.SetTop(dot, Y(hours[index].Temperature) - 1.8);
            WeatherChart.Children.Add(dot);

            if (index % 3 != 0 && index != hours.Count - 1) continue;
            var hour = new TextBlock { Text = hours[index].Time.ToString("h tt"), FontSize = 9, Foreground = labelBrush };
            Canvas.SetLeft(hour, X(index) - 14);
            Canvas.SetTop(hour, height - bottom + 4);
            WeatherChart.Children.Add(hour);

            var temperature = new TextBlock
            {
                Text = $"{Math.Round(hours[index].Temperature)}°", FontSize = 9, Foreground = labelBrush
            };
            Canvas.SetLeft(temperature, X(index) - 9);
            Canvas.SetTop(temperature, Y(hours[index].Temperature) - 16);
            WeatherChart.Children.Add(temperature);
        }
    /// <summary>
    /// First-run guidance from facts the dashboard already holds: whether the feed service answered, how many feeds hold
    /// entries, when alert observation started, and the two acknowledgements stored locally. Feed facts are re-read at
    /// most once a minute, and a transient miss keeps the last answer instead of walking the card backwards.
    /// </summary>
    }

    private async Task RefreshSetupAsync(SecurityAlertSnapshot? alerts)
    {
        if (alerts?.Coverage is { } coverage) _setupObservingSince = coverage.ObservedSinceUtc;
        if (DateTimeOffset.UtcNow - _setupFeedsCheckedAt >= TimeSpan.FromMinutes(1))
        {
            _setupFeedsCheckedAt = DateTimeOffset.UtcNow;
            var response = await _threatClient.GetSnapshotAsync();
            if (response?.Snapshot is { } feeds)
            {
                _setupFeedsAnswered = true;
                _setupFeedsReady = feeds.Feeds.Count(feed => feed.Entries > 0 &&
                    feed.State is ThreatFeedStates.Current or ThreatFeedStates.Stale);
                _setupFeedsFailed = feeds.Feeds.Count(feed => feed.State == ThreatFeedStates.Failed);
            }
        }
        RenderSetup();
    }

    private void RenderSetup()
    {
        var guidance = OnboardingPlan.Next(OnboardingPlan.StateFrom(
            _setupFeedsAnswered, _setupFeedsReady, _setupFeedsFailed, _setupObservingSince, DateTimeOffset.UtcNow,
            AppPreferences.SetupPermissionsSeen, AppPreferences.SetupQuietPeriodSeen));
        _setupStep = guidance.Step;
        SetupCard.Visibility = guidance.Step == OnboardingStep.Ready ? Microsoft.UI.Xaml.Visibility.Collapsed : Microsoft.UI.Xaml.Visibility.Visible;
        if (guidance.Step == OnboardingStep.Ready) return;
        SetupStepLabel.Text = guidance.Step switch
        {
            OnboardingStep.DownloadFeeds => _setupFeedsAnswered && _setupFeedsReady == 0 && _setupFeedsFailed > 0
                ? "SETUP · FEEDS BLOCKED"
                : "SETUP · FEEDS",
            OnboardingStep.EstablishBaseline => "SETUP · BASELINE",
            OnboardingStep.ConfirmPermissions => "SETUP · PERMISSIONS",
            _ => "SETUP · FIRST DAYS",
        };
        SetupHeadline.Text = guidance.Headline;
        SetupDetail.Text = guidance.Detail;
        SetupActionButton.Visibility = guidance.Step is OnboardingStep.ConfirmPermissions or OnboardingStep.ExplainQuietPeriod
            ? Microsoft.UI.Xaml.Visibility.Visible
            : Microsoft.UI.Xaml.Visibility.Collapsed;
    }

    private void SetupAction_Click(object sender, Microsoft.UI.Xaml.RoutedEventArgs e)
    {
        if (_setupStep == OnboardingStep.ConfirmPermissions) AppPreferences.SetupPermissionsSeen = true;
        else if (_setupStep == OnboardingStep.ExplainQuietPeriod) AppPreferences.SetupQuietPeriodSeen = true;
        else return;
        RenderSetup();
    }

    private async Task RefreshSnapshotAsync()
    {
        if (_snapshotRequestInFlight) return;
        _snapshotRequestInFlight = true;
        try
        {
            var snapshot = await _snapshotClient.TryGetSnapshotAsync();
            if (snapshot is null)
            {
                await App.EnsureSensorServiceAsync();
                snapshot = await _snapshotClient.TryGetSnapshotAsync();
            }

            if (snapshot is null)
            {
                SensorHeadline.Text = "Downpour is running · sensor service offline";
                SensorDescription.Text = $"{App.SensorServiceStatusHint} The chart stops at the last received sample.";
                SensorBadge.Text = "SERVICE OFFLINE";
                SensorDot.Fill = new SolidColorBrush(Color.FromArgb(255, 255, 180, 85));
                _cpuGauge?.SetValue(null);
                _memoryGauge?.SetValue(null);
                SetMetricCards("—", "Service connection unavailable", "—", "Service connection unavailable",
                    "—", "No current service data", "Offline", "No current measurements");
                CollectionReconciler.Apply(Processes, Array.Empty<DashboardProcessRow>(), row => row.ProcessId, (_, _) => { });
                ChartEmpty.Text = _history.Count > 0 ? "Service unavailable · awaiting a new sample" : "Awaiting live samples from Downpour.Service";
                ChartEmpty.Visibility = Microsoft.UI.Xaml.Visibility.Visible;
                return;
            }

            App.MarkSensorServiceConnected();
            SensorHeadline.Text = "Sensor service connected · live";
            SensorDescription.Text = "Downpour is online with live local measurements updating twice a second. Detections feed Triage; response actions run only after you confirm each one.";
            SensorBadge.Text = "ONLINE";
            SensorDot.Fill = new SolidColorBrush(Color.FromArgb(255, 73, 227, 193));
            var captured = snapshot.CapturedAtUtc.ToLocalTime();
            var usedBytes = snapshot.MemoryTotalBytes - Math.Min(snapshot.MemoryTotalBytes, snapshot.MemoryAvailableBytes);
            double? memoryPercent = snapshot.MemoryTotalBytes > 0 ? usedBytes * 100d / snapshot.MemoryTotalBytes : null;
            _cpuGauge?.SetValue(snapshot.CpuPercent);
            _memoryGauge?.SetValue(memoryPercent);
            _blossom.SetLoad(snapshot.CpuPercent ?? 0, memoryPercent ?? 0);

            SetMetricCards(snapshot.ProcessCount.ToString("N0"), "Current Windows process snapshot",
                snapshot.ActiveTcpConnections?.ToString("N0") ?? "—", "Current connection count",
                captured.ToString("HH:mm:ss"), captured.ToString("MMM d · h:mm:ss tt"),
                "Confirm to act", "Detection is automatic; quarantine, process, firewall, and USB actions need your confirmation");

            _history.Enqueue(new ResourceSample(snapshot.CpuPercent, memoryPercent));
            while (_history.Count > 240) _history.Dequeue();
            DrawResourceChart();

            var dashboardProcesses = snapshot.TopProcesses.Take(8).ToArray();
            var largestWorkingSet = dashboardProcesses.Length > 0 ? dashboardProcesses.Max(process => process.WorkingSetBytes) : 0;
            var dashboardRows = dashboardProcesses.Select(process => new DashboardProcessRow(
                process.ProcessId,
                process.Name,
                $"PID {process.ProcessId}  ·  {process.WorkingSetBytes / 1024d / 1024d:0} MB  ·  {process.ThreadCount} threads",
                largestWorkingSet > 0 ? Math.Clamp(process.WorkingSetBytes * 100d / largestWorkingSet, 0, 100) : 0)).ToArray();
            CollectionReconciler.Apply(Processes, dashboardRows, row => row.ProcessId, (current, incoming) =>
            {
                current.Name = incoming.Name;
                current.Detail = incoming.Detail;
                current.MemoryShare = incoming.MemoryShare;
            });
        }
        catch (Exception exception)
        {
            // The snapshot pipe can fail while the UI is starting or a service restarts.
            // Keep the app usable and never leave old data presented as a live sample.
            SensorHeadline.Text = "Downpour is running · current sensor sample unavailable";
            SensorDescription.Text = $"{App.SensorServiceStatusHint} {exception.GetType().Name}: {(exception.Message.Length > 180 ? exception.Message[..180] : exception.Message)}";
            SensorBadge.Text = "SAMPLE UNAVAILABLE";
            SensorDot.Fill = new SolidColorBrush(Color.FromArgb(255, 255, 180, 85));
            _cpuGauge?.SetValue(null);
            _memoryGauge?.SetValue(null);
            SetMetricCards("—", "Current sample unavailable", "—", "Current sample unavailable",
                "—", "No current service data", "Unknown", "Current sample unavailable");
            CollectionReconciler.Apply(Processes, Array.Empty<DashboardProcessRow>(), row => row.ProcessId, (_, _) => { });
            _history.Enqueue(new ResourceSample(null, null));
            while (_history.Count > 240) _history.Dequeue();
            DrawResourceChart();
            ChartEmpty.Text = "Sample unavailable · waiting for current telemetry";
            ChartEmpty.Visibility = Microsoft.UI.Xaml.Visibility.Visible;
        }
        finally
        {
            _snapshotRequestInFlight = false;
        }
    }

    private void SetMetricCards(string processValue, string processDetail, string tcpValue, string tcpDetail,
        string snapshotValue, string snapshotDetail, string modeValue, string modeDetail)
    {
        ProcessMetricValue.Text = processValue;
        ProcessMetricDetail.Text = processDetail;
        TcpMetricValue.Text = tcpValue;
        TcpMetricDetail.Text = tcpDetail;
        SnapshotMetricValue.Text = snapshotValue;
        SnapshotMetricDetail.Text = snapshotDetail;
        SensorModeMetricValue.Text = modeValue;
        SensorModeMetricDetail.Text = modeDetail;
    }

    private void ResourceChartHost_SizeChanged(object sender, Microsoft.UI.Xaml.SizeChangedEventArgs e) => DrawResourceChart();

    private void DrawResourceChart()
    {
        if (ResourceChart is null) return;
        var width = ResourceChart.ActualWidth;
        var height = ResourceChart.ActualHeight;
        if (!double.IsFinite(width) || !double.IsFinite(height) || width <= 1 || height <= 1) return;
        const double insetX = 38;
        const double insetY = 7;
        _resourceGrid ??= new ChartGrid(ResourceChart, insetX, insetY, 31, 14, 9,
            Color.FromArgb(38, 190, 220, 242), Color.FromArgb(190, 164, 184, 199));
        _cpuSeries ??= new ChartLineRenderer(ResourceChart, Color.FromArgb(255, 80, 219, 241));
        _memorySeries ??= new ChartLineRenderer(ResourceChart, Color.FromArgb(255, 180, 122, 248));
        _resourceGrid.Update(width, height, ["100%", "75%", "50%", "25%", "0%"]);

        var samples = _history.ToArray();
        _cpuSeries.Update(MapSeries(samples.Select(sample => sample.CpuPercent).ToArray(), width, height, insetX, insetY), width - 8.1);
        _memorySeries.Update(MapSeries(samples.Select(sample => sample.MemoryPercent).ToArray(), width, height, insetX, insetY), width - 8.1);
        ChartEmpty.Visibility = samples.Any(sample => sample.CpuPercent.HasValue || sample.MemoryPercent.HasValue)
            ? Microsoft.UI.Xaml.Visibility.Collapsed
            : Microsoft.UI.Xaml.Visibility.Visible;
    }

    private static Point?[] MapSeries(double?[] values, double width, double height, double insetX, double insetY)
    {
        var points = new Point?[values.Length];
        for (var index = 0; index < values.Length; index++)
        {
            if (values[index] is not { } value) continue;
            var x = insetX + (width - insetX - 8) * index / Math.Max(1, values.Length - 1);
            var y = insetY + (height - insetY * 2) * (1 - Math.Clamp(value, 0, 100) / 100d);
            if (double.IsFinite(x) && double.IsFinite(y)) points[index] = new Point(x, y);
        }
        return points;
    }
}

public sealed class DashboardProcessRow : ObservableRow
{
    private int _processId;
    private string _name = "";
    private string _detail = "";
    private double _memoryShare;

    public DashboardProcessRow() { }
    public DashboardProcessRow(int processId, string name, string detail, double memoryShare) =>
        (_processId, _name, _detail, _memoryShare) = (processId, name, detail, memoryShare);
    public int ProcessId { get => _processId; set => SetProperty(ref _processId, value); }
    public string Name { get => _name; set => SetProperty(ref _name, value); }
    public string Detail { get => _detail; set => SetProperty(ref _detail, value); }
    public double MemoryShare { get => _memoryShare; set => SetProperty(ref _memoryShare, value); }
}

internal sealed record ResourceSample(double? CpuPercent, double? MemoryPercent);
