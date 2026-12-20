using System.Globalization;
using Downpour.Contracts;
using Downpour.Core;
using Downpour_Desktop.Cooling;
using Downpour_Desktop.Pages;
using Microsoft.UI.Windowing;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Input;
using Microsoft.UI.Xaml.Media;
using Microsoft.UI.Xaml.Shapes;
using Windows.UI;

namespace Downpour_Desktop;

public sealed partial class MainWindow : Window
{
    private readonly IReadOnlyList<CapabilityDefinition> _capabilities;
    private readonly SciFiEffects _effects;
    private readonly Dictionary<string, NavigationViewItem> _routeItems = new(StringComparer.OrdinalIgnoreCase);
    private readonly List<StormDrop> _rainDrops = [];
    private readonly List<Ellipse> _stars = [];
    private readonly List<List<Line>> _auroraBands = [];
    private readonly List<Line> _lightningBolts = [];
    private readonly Random _random = new();
    private MangaImpactLayer? _impactLayer;
    private Microsoft.UI.Dispatching.DispatcherQueueTimer? _rainTimer;
    private Microsoft.UI.Dispatching.DispatcherQueueTimer? _starTimer;
    private bool _closed;
    private string? _currentRouteId;
    private int _stormPhaseIndex = 1;
    private int _stormPhaseTarget = 1;
    private int _stormPhaseAge;
    private int _phaseTransitionTicks;
    private int _lightningTicksRemaining;
    private int _windTicksRemaining;
    private double _auroraPhase;
    private double _wind;
    private double _windTarget;

    private static readonly (string Name, double RainMultiplier, double WindMultiplier, double LightningChance)[] StormPhases =
    [
        ("DRIZZLE", 0.7, 0.45, 0.0002),
        ("STORM", 1.15, 0.8, 0.0008),
        ("THUNDERSTORM", 1.65, 1.1, 0.0024),
        ("HURRICANE", 2.1, 2.0, 0.0011)
    ];

    public MainWindow()
    {
        _capabilities = CapabilityRegistry.Load(System.IO.Path.Combine(AppContext.BaseDirectory, "capabilities.json"));
        InitializeComponent();
        _impactLayer = new MangaImpactLayer();
        Grid.SetRowSpan(_impactLayer, 2);
        ShellRoot.Children.Add(_impactLayer);
        ShellRoot.AddHandler(UIElement.PointerPressedEvent, new PointerEventHandler(ShellRoot_PointerPressed), true);
        // N/P and the arrow keys must change the Visuals theme even when focus sits in the navigation
        // pane (a page only sees keys while one of its own controls has focus).
        ShellRoot.PreviewKeyDown += ShellRoot_PreviewKeyDown;
        _effects = new SciFiEffects(ShellRoot, FxLayer, NavFrame);
        Closed += Window_Closed;
        ExtendsContentIntoTitleBar = true;
        SetTitleBar(AppTitleBar);
        AppWindow.TitleBar.PreferredHeightOption = TitleBarHeightOption.Tall;
        AppWindow.SetIcon("Assets/AppIcon.ico");
        FitToWorkArea();
        ApplySavedWindowMonitor();
        AppWindow.Changed += AppWindow_Changed;
        UpdateMaximizedInset();
        InitializeStorm();
        StormModeController.ModeChanged += ApplyStormMode;
        AppPreferences.Changed += ApplyVisualPreferences;
        StormModeController.SetAutomaticCycling(AppPreferences.AutoStormCycle);
        ApplyVisualPreferences();
        Activated += Window_Activated;
        NavFrame.Navigated += NavFrame_Navigated;
        BuildNavigation();
        Navigate(_capabilities[0]);
    }

    private void ShellRoot_PreviewKeyDown(object sender, Microsoft.UI.Xaml.Input.KeyRoutedEventArgs e)
    {
        if (e.Handled) return;
        if (NavFrame.Content is IRouteShortcuts route && route.HandleShortcutKey(e)) e.Handled = true;
    }

    private void InitializeStorm()
    {
        _rainTimer = Microsoft.UI.Dispatching.DispatcherQueue.GetForCurrentThread().CreateTimer();
        _rainTimer.Interval = TimeSpan.FromMilliseconds(33);
        _rainTimer.IsRepeating = true;
        _rainTimer.Tick += RainTimer_Tick;

        _starTimer = Microsoft.UI.Dispatching.DispatcherQueue.GetForCurrentThread().CreateTimer();
        _starTimer.Interval = TimeSpan.FromMilliseconds(720);
        _starTimer.IsRepeating = true;
        _starTimer.Tick += StarTimer_Tick;
    }

    private void RainTimer_Tick(Microsoft.UI.Dispatching.DispatcherQueueTimer sender, object args) => AnimateRain();

    private void StarTimer_Tick(Microsoft.UI.Dispatching.DispatcherQueueTimer sender, object args) => TwinkleStars();

    private void AppWindow_Changed(AppWindow sender, AppWindowChangedEventArgs args)
    {
        if (!_closed && (args.DidPresenterChange || args.DidSizeChange)) UpdateMaximizedInset();
    }

    private void Window_Closed(object sender, WindowEventArgs args)
    {
        if (_closed) return;
        _closed = true;
        // Dispatcher shutdown drains queued callbacks after the XAML window closes.
        // Stop and detach timers before that drain, and prevent queued callbacks restarting them.
        if (_rainTimer is not null)
        {
            _rainTimer.Stop();
            _rainTimer.Tick -= RainTimer_Tick;
        }
        if (_starTimer is not null)
        {
            _starTimer.Stop();
            _starTimer.Tick -= StarTimer_Tick;
        }
        StormModeController.ModeChanged -= ApplyStormMode;
        AppPreferences.Changed -= ApplyVisualPreferences;
        Activated -= Window_Activated;
        AppWindow.Changed -= AppWindow_Changed;
        NavFrame.Navigated -= NavFrame_Navigated;
        ShellRoot.RemoveHandler(UIElement.PointerPressedEvent, new PointerEventHandler(ShellRoot_PointerPressed));
        _effects.Dispose();

        // The fan loop outlives the Cooling tab, so it is released here: it hands the fans back to
        // the firmware first when that preference is on.
        CoolingHost.Shutdown();
    }

    /// <summary>Fires the manga impact layer for the button or switch that was pressed.</summary>
    private void ShellRoot_PointerPressed(object sender, PointerRoutedEventArgs e)
    {
        if (_closed || _impactLayer is null || AppPreferences.ReduceMotion) return;
        if (e.OriginalSource is not DependencyObject source) return;
        FrameworkElement? anchor = FindAncestor<Button>(source);
        anchor ??= FindAncestor<ToggleSwitch>(source);
        if (anchor is not null) _impactLayer.PlayAt(anchor);
    }

    private static T? FindAncestor<T>(DependencyObject start) where T : DependencyObject
    {
        for (var current = start; current is not null; current = current is UIElement element ? VisualTreeHelper.GetParent(element) : null)
        {
            if (current is T match) return match;
        }
        return null;
    }

    private void ShellRoot_SizeChanged(object sender, SizeChangedEventArgs e)
    {
        if (_closed || e.NewSize.Width <= 0 || e.NewSize.Height <= 0 || _rainDrops.Count > 0) return;

        CreateAurora(e.NewSize.Width, e.NewSize.Height);

        for (var index = 0; index < 280; index++)
        {
            var foregroundDrop = index % 5 == 0;
            var streak = new Rectangle
            {
                Width = foregroundDrop ? _random.NextDouble() * 1.4 + 1.2 : _random.NextDouble() * 0.8 + 0.7,
                Height = foregroundDrop ? _random.Next(28, 54) : _random.Next(13, 31),
                Opacity = foregroundDrop ? _random.NextDouble() * 0.2 + 0.16 : _random.NextDouble() * 0.24 + 0.1,
                Fill = new SolidColorBrush(_random.Next(4) == 0
                    ? Color.FromArgb(255, 168, 197, 255)
                    : Color.FromArgb(255, 87, 207, 240)),
                RenderTransform = new RotateTransform { Angle = 8 }
            };
            var baseOpacity = streak.Opacity;
            var drop = new StormDrop(streak, _random.NextDouble() * e.NewSize.Width,
                _random.NextDouble() * e.NewSize.Height, foregroundDrop ? _random.NextDouble() * 8 + 13 : _random.NextDouble() * 6 + 7,
                _random.NextDouble() * 0.55 + 0.6, baseOpacity);
            _rainDrops.Add(drop);
            StormCanvas.Children.Add(streak);
            Canvas.SetLeft(streak, drop.X);
            Canvas.SetTop(streak, drop.Y);
        }

        for (var index = 0; index < 46; index++)
        {
            var star = new Ellipse
            {
                Width = _random.NextDouble() * 1.5 + 0.8,
                Height = _random.NextDouble() * 1.5 + 0.8,
                Opacity = _random.NextDouble() * 0.45 + 0.16,
                Fill = new SolidColorBrush(Color.FromArgb(255, 184, 226, 255))
            };
            _stars.Add(star);
            StormCanvas.Children.Add(star);
            Canvas.SetLeft(star, _random.NextDouble() * e.NewSize.Width);
            Canvas.SetTop(star, _random.NextDouble() * e.NewSize.Height);
        }

        ApplyVisualPreferences();
    }

    private void AnimateRain()
    {
        if (_closed) return;
        var width = ShellRoot.ActualWidth;
        var height = ShellRoot.ActualHeight;
        if (width <= 0 || height <= 0) return;
        _stormPhaseAge++;
        if (_stormPhaseAge >= 1150)
        {
            _stormPhaseAge = 0;
            if (AppPreferences.AutoStormCycle && !StormModeController.IsManual) _stormPhaseTarget = _random.Next(StormPhases.Length);
        }
        if (_stormPhaseIndex != _stormPhaseTarget && ++_phaseTransitionTicks >= 24)
        {
            _phaseTransitionTicks = 0;
            _stormPhaseIndex += Math.Sign(_stormPhaseTarget - _stormPhaseIndex);
            StormModeController.SetAutomaticMode(_stormPhaseTarget);
        }

        var phase = StormPhases[_stormPhaseIndex];
        if (--_windTicksRemaining <= 0)
        {
            _windTarget = (_random.NextDouble() * 2 - 1) * phase.WindMultiplier;
            _windTicksRemaining = _random.Next(30, 120);
        }
        _wind += (_windTarget - _wind) * 0.035;
        foreach (var drop in _rainDrops)
        {
            drop.Y += drop.Speed * phase.RainMultiplier;
            drop.Shape.Opacity = Math.Clamp(drop.BaseOpacity * phase.RainMultiplier, 0.08, 0.82);
            drop.X += _wind * drop.WindResponse * phase.WindMultiplier;
            if (drop.Y > height)
            {
                drop.Y = -drop.Shape.Height;
                drop.X = _random.NextDouble() * width;
            }
            if (drop.X < -4) drop.X = width + 4;
            if (drop.X > width + 4) drop.X = -4;
            Canvas.SetLeft(drop.Shape, drop.X);
            Canvas.SetTop(drop.Shape, drop.Y);
        }

        AnimateAurora(width);
        if (_lightningTicksRemaining > 0)
        {
            _lightningTicksRemaining--;
            LightningFlash.Opacity = _lightningTicksRemaining is 12 or 11 or 6 ? 0.16
                : _lightningTicksRemaining is 10 or 5 or 4 ? 0.065 : 0;
            foreach (var bolt in _lightningBolts)
            {
                bolt.Opacity = _lightningTicksRemaining > 3 ? 0.96 : 0.45;
            }
            if (_lightningTicksRemaining == 0)
            {
                LightningFlash.Opacity = 0;
                foreach (var bolt in _lightningBolts) StormCanvas.Children.Remove(bolt);
                _lightningBolts.Clear();
            }
        }
        else if (_random.NextDouble() < phase.LightningChance)
        {
            TriggerLightning(width, height);
        }
    }

    private void CreateAurora(double width, double height)
    {
        var colors = new[]
        {
            Color.FromArgb(255, 59, 225, 220),
            Color.FromArgb(255, 109, 120, 255),
            Color.FromArgb(255, 57, 211, 162)
        };
        for (var band = 0; band < colors.Length; band++)
        {
            var segments = new List<Line>(18);
            var brush = new SolidColorBrush(colors[band]);
            for (var segment = 0; segment < 18; segment++)
            {
                var line = new Line
                {
                    Stroke = brush,
                    StrokeThickness = 12 + band * 3,
                    StrokeStartLineCap = PenLineCap.Round,
                    StrokeEndLineCap = PenLineCap.Round,
                    Opacity = 0.035
                };
                segments.Add(line);
                StormCanvas.Children.Add(line);
            }
            _auroraBands.Add(segments);
        }
        AnimateAurora(width, height);
    }

    private void AnimateAurora(double width, double? knownHeight = null)
    {
        if (_auroraBands.Count == 0 || !double.IsFinite(width) || width <= 0) return;
        var height = knownHeight ?? ShellRoot.ActualHeight;
        if (!double.IsFinite(height) || height <= 0) return;
        _auroraPhase += 0.012;
        for (var band = 0; band < _auroraBands.Count; band++)
        {
            var segments = _auroraBands[band];
            var previousX = 0d;
            var previousY = height * (0.12 + band * 0.045)
                + Math.Sin(_auroraPhase + band * 1.4) * (11 + band * 2);
            for (var segment = 0; segment < segments.Count; segment++)
            {
                var point = segment + 1;
                var x = width * point / segments.Count;
                var wave = Math.Sin(_auroraPhase + point * 0.43 + band * 1.4) * (11 + band * 2);
                var y = height * (0.12 + band * 0.045) + wave;
                segments[segment].X1 = previousX;
                segments[segment].Y1 = previousY;
                segments[segment].X2 = x;
                segments[segment].Y2 = y;
                previousX = x;
                previousY = y;
            }
            var opacity = 0.035 + (Math.Sin(_auroraPhase * 0.7 + band) + 1) * 0.04;
            foreach (var segment in segments) segment.Opacity = opacity;
        }
    }

    private void TriggerLightning(double width, double height)
    {
        _lightningTicksRemaining = 14;
        var startX = _random.NextDouble() * width * 0.46 + width * 0.27;
        var startY = height * 0.035;
        var endY = height * (_random.NextDouble() * 0.08 + 0.19);
        var currentX = startX;
        var points = new List<Windows.Foundation.Point> { new(currentX, startY) };
        for (var index = 0; index < 9; index++)
        {
            currentX += (_random.NextDouble() - 0.5) * width * 0.035;
            points.Add(new Windows.Foundation.Point(currentX, startY + (endY - startY) * (index + 1) / 9d));
        }
        AddBolt(points, 2.4, 0.96);

        if (_random.NextDouble() < 0.72)
        {
            var branch = new List<Windows.Foundation.Point>();
            var startAt = Math.Clamp(_random.Next(3, points.Count - 1), 0, points.Count - 1);
            var branchStart = points[startAt];
            branch.Add(branchStart);
            branch.Add(new Windows.Foundation.Point(branchStart.X + (_random.NextDouble() - 0.5) * width * 0.08, branchStart.Y + height * 0.035));
            branch.Add(new Windows.Foundation.Point(branchStart.X + (_random.NextDouble() - 0.5) * width * 0.12, branchStart.Y + height * 0.065));
            AddBolt(branch, 1.3, 0.7);
        }

        void AddBolt(IReadOnlyList<Windows.Foundation.Point> boltPoints, double thickness, double opacity)
        {
            var brush = new SolidColorBrush(Color.FromArgb(255, 206, 241, 255));
            for (var index = 1; index < boltPoints.Count; index++)
            {
                var start = boltPoints[index - 1];
                var end = boltPoints[index];
                var bolt = new Line
                {
                    X1 = start.X,
                    Y1 = start.Y,
                    X2 = end.X,
                    Y2 = end.Y,
                    Stroke = brush,
                    StrokeThickness = thickness,
                    StrokeStartLineCap = PenLineCap.Round,
                    StrokeEndLineCap = PenLineCap.Round,
                    Opacity = opacity
                };
                _lightningBolts.Add(bolt);
                StormCanvas.Children.Add(bolt);
            }
        }
    }

    private void ApplyStormMode(int mode)
    {
        if (_closed) return;
        _stormPhaseTarget = Math.Clamp(mode, 0, StormPhases.Length - 1);
        _stormPhaseAge = 0;
        _phaseTransitionTicks = 0;
    }

    private void TwinkleStars()
    {
        if (_closed) return;
        foreach (var star in _stars)
        {
            var target = _random.NextDouble() * 0.72 + 0.12;
            star.Opacity = Math.Abs(star.Opacity - target) < 0.12 ? target : star.Opacity + Math.Sign(target - star.Opacity) * 0.12;
        }
    }

    private void Window_Activated(object sender, WindowActivatedEventArgs args)
    {
        if (_closed) return;
        if (args.WindowActivationState == WindowActivationState.Deactivated)
        {
            _rainTimer?.Stop();
            _starTimer?.Stop();
            return;
        }
        if (_rainDrops.Count > 0 && _rainTimer is { IsRunning: false }) _rainTimer.Start();
        if (_stars.Count > 0 && _starTimer is { IsRunning: false }) _starTimer.Start();
        ApplyVisualPreferences();
    }

    private void ApplyVisualPreferences()
    {
        if (_closed) return;
        if (!DispatcherQueue.HasThreadAccess)
        {
            _ = DispatcherQueue.TryEnqueue(ApplyVisualPreferences);
            return;
        }

        StormCanvas.Visibility = AppPreferences.RainEffectsEnabled ? Visibility.Visible : Visibility.Collapsed;
        if (!AppPreferences.RainEffectsEnabled || AppPreferences.ReduceMotion)
        {
            _rainTimer?.Stop();
            _starTimer?.Stop();
            LightningFlash.Opacity = 0;
            foreach (var bolt in _lightningBolts) StormCanvas.Children.Remove(bolt);
            _lightningBolts.Clear();
            _lightningTicksRemaining = 0;
            return;
        }
        if (_rainDrops.Count > 0 && _rainTimer is { IsRunning: false }) _rainTimer.Start();
        if (_stars.Count > 0 && _starTimer is { IsRunning: false }) _starTimer.Start();
    }

    private void BuildNavigation()
    {
        var home = _capabilities.FirstOrDefault(capability => capability.RouteId.Equals("dashboard", StringComparison.OrdinalIgnoreCase));
        if (home is not null) AddRouteItem(NavView.MenuItems, home);

        NavView.MenuItems.Add(new NavigationViewItemHeader { Content = "WORKSPACE" });
        var groupIcons = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
        {
            ["Triage"] = "E7BA",
            ["Monitoring"] = "E9D9",
            ["Protection"] = "E72E",
            ["Analysis"] = "E721",
            ["Forensics"] = "E8A5",
            ["Operations"] = "E713"
        };

        foreach (var group in _capabilities.Where(capability => !capability.RouteId.Equals("dashboard", StringComparison.OrdinalIgnoreCase))
                     .GroupBy(capability => capability.Group))
        {
            var groupItem = new NavigationViewItem
            {
                Content = group.Key,
                Icon = new FontIcon
                {
                    Glyph = char.ConvertFromUtf32(int.Parse(groupIcons.GetValueOrDefault(group.Key, "E8A5"), NumberStyles.HexNumber, CultureInfo.InvariantCulture))
                },
                IsExpanded = group.Key.Equals("Monitoring", StringComparison.OrdinalIgnoreCase)
            };
            foreach (var capability in group) AddRouteItem(groupItem.MenuItems, capability);
            NavView.MenuItems.Add(groupItem);
        }
    }

    private void AddRouteItem(IList<object> menuItems, CapabilityDefinition capability)
    {
        var routeId = capability.RouteId.Trim();
        if (routeId.Length == 0 || _routeItems.ContainsKey(routeId)) return;
        var item = new NavigationViewItem
        {
            Content = capability.Title,
            Tag = routeId,
            Icon = new FontIcon { Glyph = char.ConvertFromUtf32(int.Parse(capability.Icon, NumberStyles.HexNumber, CultureInfo.InvariantCulture)) }
        };
        _routeItems.Add(routeId, item);
        menuItems.Add(item);
    }

    /// <summary>
    /// Moves the maximized shell onto the requested display (1-based, in DisplayArea order) before a route is shown.
    /// A bad index leaves the window where Windows placed it; placement is never worth failing startup over.
    /// </summary>
    internal void PlaceOnDisplay(int oneBasedIndex)
    {
        try
        {
            var monitors = MonitorLayout.All();
            if (oneBasedIndex < 1 || oneBasedIndex > monitors.Count) return;
            var monitor = monitors[oneBasedIndex - 1];
            AppWindow.MoveAndResize(new Windows.Graphics.RectInt32(monitor.X, monitor.Y, monitor.Width, monitor.Height));
            if (AppWindow.Presenter is Microsoft.UI.Windowing.OverlappedPresenter presenter) presenter.Maximize();
            UpdateMaximizedInset();
        }
        catch { /* the window keeps the display Windows chose */ }
    }

    /// <summary>
    /// Moves the shell onto the display saved in Settings before the first maximize. No saved id keeps Windows' own
    /// placement (the shipped behavior), and a monitor that is no longer attached also keeps it.
    /// </summary>
    private void ApplySavedWindowMonitor()
    {
        var saved = AppPreferences.WindowMonitorId;
        if (saved.Length == 0) return;
        try
        {
            var monitor = DisplayChoices.Monitor(saved);
            if (monitor is not null)
                AppWindow.MoveAndResize(new Windows.Graphics.RectInt32(
                    monitor.X, monitor.Y, monitor.Width, monitor.Height));
        }
        catch { /* display enumeration must never block startup */ }
    }

    /// <summary>Keeps the first window inside the usable screen area (above the taskbar), centered.</summary>
    private void FitToWorkArea()
    {
        var area = Microsoft.UI.Windowing.DisplayArea.GetFromWindowId(AppWindow.Id, Microsoft.UI.Windowing.DisplayAreaFallback.Primary).WorkArea;
        var width = Math.Min(AppWindow.Size.Width, area.Width);
        var height = Math.Min(AppWindow.Size.Height, area.Height);
        var x = Math.Clamp(AppWindow.Position.X, area.X, area.X + area.Width - width);
        var y = Math.Clamp(AppWindow.Position.Y, area.Y, area.Y + area.Height - height);
        if (width != AppWindow.Size.Width || height != AppWindow.Size.Height || x != AppWindow.Position.X || y != AppWindow.Position.Y)
            AppWindow.MoveAndResize(new Windows.Graphics.RectInt32(x, y, width, height));
    }

    /// <summary>
    /// A maximized window with content extended into the title bar also draws into the hidden resize border, so the
    /// bottom few pixels would sit under the taskbar. Pad the content by that border while maximized.
    /// </summary>
    private void UpdateMaximizedInset()
    {
        if (_closed) return;
        var maximized = AppWindow.Presenter is Microsoft.UI.Windowing.OverlappedPresenter { State: Microsoft.UI.Windowing.OverlappedPresenterState.Maximized };
        var scale = ShellRoot.XamlRoot?.RasterizationScale ?? 1.0;
        var border = maximized ? (GetSystemMetrics(SmCySizeFrame) + GetSystemMetrics(SmCxPaddedBorder)) / Math.Max(1.0, scale) : 0;
        ShellRoot.Padding = new Thickness(0, 0, 0, border);
    }

    private const int SmCySizeFrame = 33;
    private const int SmCxPaddedBorder = 92;

    [System.Runtime.InteropServices.DefaultDllImportSearchPaths(System.Runtime.InteropServices.DllImportSearchPath.System32)]
    [System.Runtime.InteropServices.DllImport("user32.dll")]
    private static extern int GetSystemMetrics(int index);

    /// <summary>Navigates to a route by id (used when a notification is clicked).</summary>
    internal bool ShowRoute(string routeId, object? parameter = null)
    {
        if (_closed) return false;
        var capability = _capabilities.FirstOrDefault(candidate => candidate.RouteId.Equals(routeId, StringComparison.OrdinalIgnoreCase));
        if (capability is null) return false;
        if (string.Equals(_currentRouteId, capability.RouteId, StringComparison.OrdinalIgnoreCase)) return false;
        Navigate(capability, parameter);
        return true;
    }

    private void Navigate(CapabilityDefinition capability, object? parameter = null)
    {
        if (_closed) return;
        if (string.Equals(_currentRouteId, capability.RouteId, StringComparison.OrdinalIgnoreCase)) return;
        _currentRouteId = capability.RouteId;
        NavView.SelectedItem = _routeItems[capability.RouteId];
        if (capability.RouteId.Equals("dashboard", StringComparison.OrdinalIgnoreCase))
            NavFrame.Navigate(typeof(HomePage), parameter);
        else if (capability.RouteId.Equals("processes", StringComparison.OrdinalIgnoreCase))
            NavFrame.Navigate(typeof(ProcessPage), parameter);
        else if (capability.RouteId.Equals("drivers", StringComparison.OrdinalIgnoreCase))
            NavFrame.Navigate(typeof(DriverPage), parameter);
        else if (capability.RouteId.Equals("driver-packages", StringComparison.OrdinalIgnoreCase))
            NavFrame.Navigate(typeof(DriverPackagesPage), parameter);
        else if (capability.RouteId.Equals("services", StringComparison.OrdinalIgnoreCase))
            NavFrame.Navigate(typeof(ServicesPage), parameter);
        else if (capability.RouteId.Equals("network", StringComparison.OrdinalIgnoreCase))
            NavFrame.Navigate(typeof(NetworkPage), parameter);
        else if (capability.RouteId.Equals("performance", StringComparison.OrdinalIgnoreCase))
            NavFrame.Navigate(typeof(PerformancePage), parameter);
        else if (capability.RouteId.Equals("cooling", StringComparison.OrdinalIgnoreCase))
            NavFrame.Navigate(typeof(CoolingPage), parameter);
        else if (capability.RouteId.Equals("security-events", StringComparison.OrdinalIgnoreCase))
            NavFrame.Navigate(typeof(SecurityEventsPage), parameter);
        else if (capability.RouteId.Equals("alerts", StringComparison.OrdinalIgnoreCase))
            NavFrame.Navigate(typeof(AlertsPage), parameter);
        else if (capability.RouteId.Equals("intel", StringComparison.OrdinalIgnoreCase))
            NavFrame.Navigate(typeof(IntelPage), parameter);
        else if (capability.RouteId.Equals("vulnerabilities", StringComparison.OrdinalIgnoreCase))
            NavFrame.Navigate(typeof(VulnerabilitiesPage), parameter);
        else if (capability.RouteId.Equals("scanner", StringComparison.OrdinalIgnoreCase))
            NavFrame.Navigate(typeof(ScannerPage), parameter);
        else if (capability.RouteId.Equals("threat-intel", StringComparison.OrdinalIgnoreCase))
            NavFrame.Navigate(typeof(ThreatIntelligencePage), parameter);
        else if (capability.RouteId.Equals("settings", StringComparison.OrdinalIgnoreCase))
            NavFrame.Navigate(typeof(SettingsPage), parameter);
        else if (capability.RouteId.Equals("hardening", StringComparison.OrdinalIgnoreCase))
            NavFrame.Navigate(typeof(HardeningPage), parameter);
        else if (capability.RouteId.Equals("firewall", StringComparison.OrdinalIgnoreCase))
            NavFrame.Navigate(typeof(FirewallPage), parameter);
        else if (capability.RouteId.Equals("hunt", StringComparison.OrdinalIgnoreCase))
            NavFrame.Navigate(typeof(PersistencePage), parameter);
        else if (capability.RouteId.Equals("scheduled-tasks", StringComparison.OrdinalIgnoreCase))
            NavFrame.Navigate(typeof(ScheduledTasksPage));
        else if (capability.RouteId.Equals("remote-access", StringComparison.OrdinalIgnoreCase))
            NavFrame.Navigate(typeof(RemoteAccessPage), parameter);
        else if (capability.RouteId.Equals("usb", StringComparison.OrdinalIgnoreCase))
            NavFrame.Navigate(typeof(UsbPage), parameter);
        else if (capability.RouteId.Equals("wifi", StringComparison.OrdinalIgnoreCase))
            NavFrame.Navigate(typeof(WifiPage), parameter);
        else if (capability.RouteId.Equals("dns", StringComparison.OrdinalIgnoreCase))
            NavFrame.Navigate(typeof(DnsPage), parameter);
        else if (capability.RouteId.Equals("timeline", StringComparison.OrdinalIgnoreCase))
            NavFrame.Navigate(typeof(InvestigationTimelinePage), parameter);
        else if (capability.RouteId.Equals("aegis", StringComparison.OrdinalIgnoreCase))
            NavFrame.Navigate(typeof(AegisPage), parameter);
        else if (capability.RouteId.Equals("cleanup", StringComparison.OrdinalIgnoreCase))
            NavFrame.Navigate(typeof(CleanupPage), parameter);
        else if (capability.RouteId.Equals("forensics", StringComparison.OrdinalIgnoreCase))
            NavFrame.Navigate(typeof(ForensicsPage), parameter);
        else if (capability.RouteId.Equals("sandbox", StringComparison.OrdinalIgnoreCase))
            NavFrame.Navigate(typeof(SandboxPage), parameter);
        else if (capability.RouteId.Equals("ransomware", StringComparison.OrdinalIgnoreCase))
            NavFrame.Navigate(typeof(RansomwarePage), parameter);
        else if (capability.RouteId.Equals("memory", StringComparison.OrdinalIgnoreCase))
            NavFrame.Navigate(typeof(MemoryPage), parameter);
        else if (capability.RouteId.Equals("vpn", StringComparison.OrdinalIgnoreCase))
            NavFrame.Navigate(typeof(VpnPage), parameter);
        else if (capability.RouteId.Equals("anti-stalker", StringComparison.OrdinalIgnoreCase))
            NavFrame.Navigate(typeof(AntiStalkerPage), parameter);
        else if (capability.RouteId.Equals("identity-theft", StringComparison.OrdinalIgnoreCase))
            NavFrame.Navigate(typeof(IdentityTheftPage));
        else if (capability.RouteId.Equals("audio", StringComparison.OrdinalIgnoreCase))
            NavFrame.Navigate(typeof(AudioPage), parameter);
        else if (capability.RouteId.Equals("visuals", StringComparison.OrdinalIgnoreCase))
            NavFrame.Navigate(typeof(VisualsPage), parameter);
        else if (capability.RouteId.Equals("devices", StringComparison.OrdinalIgnoreCase))
            NavFrame.Navigate(typeof(DevicesPage), parameter);
        else if (capability.RouteId.Equals("cve", StringComparison.OrdinalIgnoreCase))
            NavFrame.Navigate(typeof(CvePage), parameter);
        else if (capability.RouteId.Equals("threat-databases", StringComparison.OrdinalIgnoreCase))
            NavFrame.Navigate(typeof(ThreatDatabasesPage), parameter);
        else if (capability.RouteId.Equals("remediation", StringComparison.OrdinalIgnoreCase))
            NavFrame.Navigate(typeof(RemediationPage), parameter);
        else if (capability.RouteId.Equals("iot", StringComparison.OrdinalIgnoreCase))
            NavFrame.Navigate(typeof(IoTPage), parameter);
        else if (capability.RouteId.Equals("emergency", StringComparison.OrdinalIgnoreCase))
            NavFrame.Navigate(typeof(EmergencyPage), parameter);
        else if (capability.RouteId.Equals("parental-controls", StringComparison.OrdinalIgnoreCase))
            NavFrame.Navigate(typeof(ParentalControlsPage), parameter);
        else if (capability.RouteId.Equals("defense", StringComparison.OrdinalIgnoreCase))
            NavFrame.Navigate(typeof(DefenseSuitePage), parameter);
        else if (capability.RouteId.Equals("cognitive-immune-system", StringComparison.OrdinalIgnoreCase))
            NavFrame.Navigate(typeof(CognitiveImmuneSystemPage), parameter);
        else if (capability.RouteId.Equals("tools", StringComparison.OrdinalIgnoreCase))
            NavFrame.Navigate(typeof(ToolsPage), parameter);
        else if (capability.RouteId.Equals("threats", StringComparison.OrdinalIgnoreCase))
            NavFrame.Navigate(typeof(TriagePage), TriagePage.ThreatsMode);
        else if (capability.RouteId.Equals("possible-threats", StringComparison.OrdinalIgnoreCase))
            NavFrame.Navigate(typeof(TriagePage), TriagePage.PossibleMode);
        else
            NavFrame.Navigate(typeof(CapabilityPage), capability);
    }

    private void TitleBar_PaneToggleRequested(TitleBar sender, object args)
    {
        if (_closed) return;
        NavView.IsPaneOpen = !NavView.IsPaneOpen;
        UpdateNavigationContentWidth();
    }

    private void NavView_SizeChanged(object sender, SizeChangedEventArgs e) => UpdateNavigationContentWidth();

    private void UpdateNavigationContentWidth()
    {
        if (_closed) return;
        if (NavigationIdentity is not null)
            NavigationIdentity.Visibility = NavView.IsPaneOpen ? Visibility.Visible : Visibility.Collapsed;
        var paneWidth = NavView.IsPaneOpen ? NavView.OpenPaneLength : NavView.CompactPaneLength;
        var contentWidth = Math.Max(0, NavView.ActualWidth - paneWidth);
        if (contentWidth > 0 && Math.Abs(NavFrame.Width - contentWidth) > 0.5) NavFrame.Width = contentWidth;
    }

    private void TitleBar_BackRequested(TitleBar sender, object args)
    {
        if (_closed) return;
        if (NavFrame.CanGoBack) NavFrame.GoBack();
    }

    private void NavView_SelectionChanged(NavigationView sender, NavigationViewSelectionChangedEventArgs args)
    {
        if (_closed) return;
        if (args.SelectedItem is not NavigationViewItem item || item.Tag is not string routeId) return;
        var capability = _capabilities.FirstOrDefault(candidate => candidate.RouteId.Equals(routeId, StringComparison.OrdinalIgnoreCase));
        if (capability is not null) Navigate(capability);
    }

    private void NavFrame_Navigated(object sender, Microsoft.UI.Xaml.Navigation.NavigationEventArgs args)
    {
        if (_closed) return;
        // Rows are template content, so nothing names them until the page is on screen.
        if (args.Content is FrameworkElement page) RowNaming.AttachToPage(page);
        _effects.RouteSweep();
        var routeId = args.Content is CapabilityPage && args.Parameter is CapabilityDefinition capability
            ? capability.RouteId
            : args.Content is HomePage ? "dashboard"
            : args.Content is ProcessPage ? "processes"
            : args.Content is DriverPage ? "drivers"
            : args.Content is DriverPackagesPage ? "driver-packages"
            : args.Content is ServicesPage ? "services"
            : args.Content is NetworkPage ? "network"
            : args.Content is PerformancePage ? "performance"
            : args.Content is SecurityEventsPage ? "security-events" : null;
        if (routeId is null && args.Content is AlertsPage) routeId = "alerts";
        if (routeId is null && args.Content is IntelPage) routeId = "intel";
        if (routeId is null && args.Content is VulnerabilitiesPage) routeId = "vulnerabilities";
        if (routeId is null && args.Content is ScannerPage) routeId = "scanner";
        if (routeId is null && args.Content is ThreatIntelligencePage) routeId = "threat-intel";
        if (routeId is null && args.Content is SettingsPage) routeId = "settings";
        if (routeId is null && args.Content is HardeningPage) routeId = "hardening";
        if (routeId is null && args.Content is FirewallPage) routeId = "firewall";
        if (routeId is null && args.Content is PersistencePage) routeId = "hunt";
        if (routeId is null && args.Content is ScheduledTasksPage) routeId = "scheduled-tasks";
        if (routeId is null && args.Content is RemoteAccessPage) routeId = "remote-access";
        if (routeId is null && args.Content is UsbPage) routeId = "usb";
        if (routeId is null && args.Content is WifiPage) routeId = "wifi";
        if (routeId is null && args.Content is DnsPage) routeId = "dns";
        if (routeId is null && args.Content is InvestigationTimelinePage) routeId = "timeline";
        if (routeId is null && args.Content is AegisPage) routeId = "aegis";
        if (routeId is null && args.Content is CleanupPage) routeId = "cleanup";
        if (routeId is null && args.Content is ForensicsPage) routeId = "forensics";
        if (routeId is null && args.Content is SandboxPage) routeId = "sandbox";
        if (routeId is null && args.Content is RansomwarePage) routeId = "ransomware";
        if (routeId is null && args.Content is MemoryPage) routeId = "memory";
        if (routeId is null && args.Content is VpnPage) routeId = "vpn";
        if (routeId is null && args.Content is RemediationPage) routeId = "remediation";
        if (routeId is null && args.Content is AntiStalkerPage) routeId = "anti-stalker";
        if (routeId is null && args.Content is IdentityTheftPage) routeId = "identity-theft";
        if (routeId is null && args.Content is AudioPage) routeId = "audio";
        if (routeId is null && args.Content is VisualsPage) routeId = "visuals";
        if (routeId is null && args.Content is CoolingPage) routeId = "cooling";
        if (routeId is null && args.Content is DevicesPage) routeId = "devices";
        if (routeId is null && args.Content is CvePage) routeId = "cve";
        if (routeId is null && args.Content is ThreatDatabasesPage) routeId = "threat-databases";
        if (routeId is null && args.Content is IoTPage) routeId = "iot";
        if (routeId is null && args.Content is EmergencyPage) routeId = "emergency";
        if (routeId is null && args.Content is ParentalControlsPage) routeId = "parental-controls";
        if (routeId is null && args.Content is TriagePage) routeId = args.Parameter as string == TriagePage.PossibleMode ? "possible-threats" : "threats";

        if (routeId is null || !_routeItems.TryGetValue(routeId, out var item)) return;
        _currentRouteId = routeId;
        NavView.SelectedItem = item;
    }

    private sealed class StormDrop(Rectangle shape, double x, double y, double speed, double windResponse, double baseOpacity)
    {
        public Rectangle Shape { get; } = shape;
        public double X { get; set; } = x;
        public double Y { get; set; } = y;
        public double Speed { get; } = speed;
        public double WindResponse { get; } = windResponse;
        public double BaseOpacity { get; } = baseOpacity;
    }
}
