using Downpour.Core;
using Downpour_Desktop.Visuals;
using Microsoft.UI.Dispatching;
using DQT = Microsoft.UI.Dispatching.DispatcherQueueTimer;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Controls.Primitives;
using Microsoft.UI.Xaml.Navigation;
using System.Runtime.InteropServices;
using Microsoft.UI.Windowing;
using Windows.System;
using Windows.UI.ViewManagement;
using SkiaSharp.Views.Windows;

namespace Downpour_Desktop.Pages;

/// <summary>
/// Visuals: a native, audio-reactive display drawn straight onto the tab with Skia.
/// </summary>
public sealed partial class VisualsPage : Page
{
    private static readonly (string Label, string? Theme)[] Choices =
    [
        ("All themes · shuffle", null),
        ("Night City", "night-city"),
        ("Neon Drift", "neon"),
        ("Plasma", "plasma"),
        ("Retro EQ", "eq"),
        ("Oscilloscope", "scope"),
        ("Aquarium", "aquarium"),
        ("Shark Tank", "shark-tank"),
        ("Alien World", "alien"),
        ("Neon Tunnel", "tunnel"),
        ("Aurora", "aurora"),
        ("Data Rain", "data-rain"),
        ("Hyperspace", "hyperspace"),
        ("Synth Grid", "synth-grid"),
        ("Vectorscope", "vectorscope"),
        ("Ember Field", "ember"),
        ("Kaleidoscope", "kaleidoscope"),
        ("Ripples", "ripple"),
        ("Galaxy", "galaxy"),
        ("Spectrogram", "spectrogram"),
        ("Circuit Board", "circuit"),
        ("Molten", "molten"),
        ("Wormhole", "wormhole"),
        ("Snowfall", "snowfall"),
        ("Rain on Glass", "rain-glass"),
        ("Fireworks", "fireworks"),
        ("Helix", "helix"),
        ("Orrery", "orrery"),
        ("Wire Terrain", "terrain"),
        ("Bubbles", "bubbles"),
        ("Lissajous", "lissajous"),
        ("Radial EQ", "radial-eq"),
        ("Swarm", "swarm"),
        ("Truchet", "truchet"),
        ("Prism", "prism"),
        ("Clockwork", "clockwork"),
        ("Night Bloom", "bloom"),
        ("Slab City", "slab-city"),
        ("Night Garage", "night-garage"),
        ("Heat Pursuit", "heat-pursuit"),
        ("Canyon Run", "canyon"),
        ("Festival Run", "festival-run"),
        ("Crash Lab", "crash-lab"),
        ("Loop Track", "loop-track"),
        ("Wasteland", "wasteland"),
        ("Palm Sunset", "palm-sunset"),
        ("Drift Smoke", "drift-smoke"),
        ("Voxel World", "voxel-world"),
        ("Rally Stage", "rally-stage"),
    ];

#if DEBUG
    private static void ValidateThemeChoices()
    {
        var all = VisualShow.Catalog.Select(theme => theme.Name).ToHashSet(StringComparer.Ordinal);
        var picker = Choices.Where(choice => choice.Theme is not null)
            .Select(choice => choice.Theme!).ToHashSet(StringComparer.Ordinal);
        System.Diagnostics.Debug.Assert(all.SetEquals(picker), "Theme picker does not match VisualThemes.All.");
        System.Diagnostics.Debug.Assert(
            Choices.Select(choice => choice.Label).Distinct(StringComparer.Ordinal).Count() == Choices.Length,
            "Theme picker labels must be unique.");
    }
#endif

    private readonly NativeVisualsSession _session = new();
    private DQT? _frameTimer;
    private bool _resumeOnReturn;
    private bool _isFullscreen;

    public VisualsPage()
    {
        InitializeComponent();
#if DEBUG
        ValidateThemeChoices();
#endif
        NavigationCacheMode = NavigationCacheMode.Required;
        ThemePicker.ItemsSource = Choices.Select(choice => choice.Label).ToList();
        ThemePicker.SelectedIndex = 0;
        PreviewKeyDown += VisualsPage_PreviewKeyDown;
    }

    protected override void OnNavigatedTo(NavigationEventArgs e)
    {
        base.OnNavigatedTo(e);
        bool requested = VisualsStartRequest.Consume();
        if ((App.AutoStartVisuals || requested) && !_session.Running)
        {
            StartVisuals();
            return;
        }
        if (_resumeOnReturn && !_session.Running) StartVisuals();
    }

    protected override void OnNavigatedFrom(NavigationEventArgs e)
    {
        base.OnNavigatedFrom(e);
        _resumeOnReturn = _session.Running;
        if (_session.Running) StopVisuals("Paused while another tab is open.");
    }

    private void Start_Click(object sender, RoutedEventArgs e)
    {
        if (_session.Running)
        {
            _resumeOnReturn = false;
            StopVisuals("Stopped");
            return;
        }
        StartVisuals();
    }

    private void Skip_Click(object sender, RoutedEventArgs e) => _session.Skip();

    private void ThemePicker_SelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        if (_session.Running) _session.SetThemes(SelectedThemes());
    }

    private void StartVisuals()
    {
        StagePlaceholder.Visibility = Visibility.Collapsed;
        SetStatus("Starting…", "Opening the speaker tap.");
        try
        {
            if (!_session.Start(SelectedThemes(), out var message))
            {
                StopVisuals(message);
                return;
            }
            _frameTimer ??= CreateFrameTimer();
            _frameTimer.Start();
            StartButton.Content = "Stop visuals";
            SkipButton.IsEnabled = true;
            Surface.Invalidate();
            SetStatus("Live", message);
        }
        catch (Exception ex)
        {
            StopVisuals(ex.Message);
        }
    }

    private DQT CreateFrameTimer()
    {
        var timer = DispatcherQueue.CreateTimer();
        timer.Interval = TimeSpan.FromMilliseconds(1000.0 / 60.0);
        timer.Tick += (_, _) =>
        {
            if (!_session.Running) return;
            _session.Tick();
            // While the dedicated fullscreen window is open it is the visible surface; the page canvas
            // behind it must not keep compositing a second copy of the show.
            if (_isFullscreen) _fullscreenWindow?.Invalidate();
            else Surface.Invalidate();
        };
        return timer;
    }

    private void StopVisuals(string message)
    {
        _frameTimer?.Stop();
        _session.Stop();
        _fullscreenWindow?.Close();
        StagePlaceholder.Visibility = Visibility.Visible;
        StartButton.Content = "Start visuals";
        SkipButton.IsEnabled = false;
        SetStatus("Stopped", message);
    }

    private void Surface_PaintSurface(object? sender, SKPaintSurfaceEventArgs e)
    {
        if (!_session.Running) return;
        _session.Draw(e.Surface.Canvas, e.Info);
    }

    private IReadOnlyList<string>? SelectedThemes()
    {
        int index = ThemePicker.SelectedIndex;
        if (index <= 0 || index >= Choices.Length) return null;
        var theme = Choices[index].Theme;
        return theme is null ? null : new[] { theme };
    }

    private void SetStatus(string status, string detail)
    {
        StatusText.Text = status;
        DetailText.Text = detail;
    }

    private void VisualsPage_PreviewKeyDown(object sender, Microsoft.UI.Xaml.Input.KeyRoutedEventArgs e)
    {
        if (!_session.Running) return;

        if (e.Key == Windows.System.VirtualKey.F11)
        {
            if (e.KeyStatus.WasKeyDown) return;

            // WinUI can deliver one physical F11 press twice (the second after the fullscreen window
            // takes focus), which would toggle straight back. Debounce the toggle.
            var now = Environment.TickCount64;
            if (now - _lastFullscreenToggle < 400) return;
            _lastFullscreenToggle = now;
            e.Handled = true;

            if (_isFullscreen)
                LeaveFullscreen();
            else
                EnterFullscreen();
        }
        else if (_isFullscreen && e.Key == Windows.System.VirtualKey.Escape)
        {
            LeaveFullscreen();
        }
    }

    private void EnterFullscreen()
    {
        if (_isFullscreen || !_session.Running) return;

        var fullscreenWindow = new VisualsFullscreenWindow();
        bool overlayClosed = false;
        fullscreenWindow.Closed += (_, _) =>
        {
            overlayClosed = true;
            if (_isFullscreen) OnFullscreenClosed();
        };

        try
        {
            fullscreenWindow.AttachAndShow(
                e => _session.Draw(e.Surface.Canvas, e.Info),
                _session.Title + " · " + _session.SourceLabel,
                FullscreenBounds());
        }
        catch (Exception ex)
        {
            // A window failure must not leave the page stuck in a fullscreen state it cannot draw.
            try { fullscreenWindow.Close(); } catch { /* already gone */ }
            SetStatus("Live", "Fullscreen unavailable: " + ex.Message);
            return;
        }

        if (overlayClosed)
        {
            // Closed during activation (for example Alt+F4); never arm the fullscreen state afterwards.
            App.FocusMainWindow();
            return;
        }

        _fullscreenWindow = fullscreenWindow;
        _isFullscreen = true;
        App.MainWindowClosing += OnMainWindowClosing;
        SetStatus("Fullscreen", "Press F11 or Esc to exit");
    }

    /// <summary>Close path for the page's F11/Esc handling; the overlay's Closed handler resets state.</summary>
    private void LeaveFullscreen()
    {
        if (!_isFullscreen) return;
        try
        {
            _fullscreenWindow?.Close();
        }
        catch
        {
            OnFullscreenClosed();
        }
    }

    private void OnFullscreenClosed()
    {
        if (!_isFullscreen) return;
        _isFullscreen = false;
        _fullscreenWindow = null;
        App.MainWindowClosing -= OnMainWindowClosing;
        Surface.Invalidate();

        if (_session.Running)
        {
            SetStatus("Live", "Visuals running");
            App.FocusMainWindow();
        }
        else
        {
            SetStatus("Stopped", "Visuals stopped");
        }
    }

    /// <summary>Close the overlay without trying to restore focus to a window that is closing.</summary>
    private void OnMainWindowClosing()
    {
        _isFullscreen = false;
        App.MainWindowClosing -= OnMainWindowClosing;
        var window = _fullscreenWindow;
        _fullscreenWindow = null;
        try { window?.Close(); } catch { /* the app is shutting down */ }
    }

    /// <summary>The work area of the display that currently holds the main window.</summary>
    private static Windows.Graphics.RectInt32 FullscreenBounds()
    {
        try
        {
            var windowId = Microsoft.UI.Win32Interop.GetWindowIdFromWindow(App.MainWindowHandle);
            return Microsoft.UI.Windowing.DisplayArea
                .GetFromWindowId(windowId, Microsoft.UI.Windowing.DisplayAreaFallback.Primary)
                .WorkArea;
        }
        catch
        {
            return Microsoft.UI.Windowing.DisplayArea.Primary.WorkArea;
        }
    }

    private VisualsFullscreenWindow? _fullscreenWindow;
    private long _lastFullscreenToggle;

}

