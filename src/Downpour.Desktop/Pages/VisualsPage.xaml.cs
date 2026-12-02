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
    private static readonly (string Label, string? Theme)[] Choices = BuildChoices();

    private static (string Label, string? Theme)[] BuildChoices()
    {
        var choices = new List<(string Label, string? Theme)> { ("All themes · shuffle", null) };
        foreach (var theme in VisualShow.Catalog) choices.Add((DisplayLabel(theme.Title), theme.Name));
        return choices.ToArray();
    }

    private static string DisplayLabel(string title)
    {
        string[] words = title.Split(' ', StringSplitOptions.RemoveEmptyEntries);
        for (int i = 0; i < words.Length; i++)
        {
            string word = words[i];
            if (word.Length <= 2 && word.All(char.IsUpper)) continue;
            if (i > 0 && word is "ON" or "OF" or "THE" or "AND" or "A" or "IN" or "TO")
                words[i] = word.ToLowerInvariant();
            else
                words[i] = char.ToUpperInvariant(word[0]) + word[1..].ToLowerInvariant();
        }
        return string.Join(' ', words);
    }

    private readonly NativeVisualsSession _session = new();
    private DQT? _frameTimer;
    private bool _resumeOnReturn;
    private bool _isFullscreen;

    public VisualsPage()
    {
        InitializeComponent();
        NavigationCacheMode = NavigationCacheMode.Required;
        ThemePicker.ItemsSource = Choices.Select(choice => choice.Label).ToList();
        ThemePicker.SelectedIndex = 0;
        // The page XAML already routes PreviewKeyDown here; subscribing again would run every key twice.
    }

    protected override void OnNavigatedTo(NavigationEventArgs e)
    {
        base.OnNavigatedTo(e);
        var request = e.Parameter as VisualsOpenRequest;
        bool requested = request?.Start == true || e.Parameter is true;
        // Consume the launch flag on every visit; a one-shot CLI request must not survive a manual navigation.
        bool fullscreenRequested = App.ConsumeAutoStartVisualsFullscreen() || request?.Fullscreen == true;
        if ((App.AutoStartVisuals || requested) && !_session.Running)
        {
            StartVisuals();
            if (fullscreenRequested && _session.Running) EnterFullscreen();
            return;
        }
        if (fullscreenRequested && _session.Running) EnterFullscreen();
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
        if (e.Key == Windows.System.VirtualKey.F11)
        {
            if (!_session.Running || e.KeyStatus.WasKeyDown) return;

            // WinUI can deliver one physical F11 press twice (the second after the fullscreen window
            // takes focus), which would toggle straight back. Debounce the toggle.
            var now = Environment.TickCount64;
            if (now - _lastFullscreenToggle < FullscreenToggleDebounceMilliseconds) return;
            _lastFullscreenToggle = now;
            e.Handled = true;

            if (_isFullscreen)
                LeaveFullscreen();
            else
                EnterFullscreen();
            return;
        }

        if (e.Key == Windows.System.VirtualKey.Escape)
        {
            if (_isFullscreen) LeaveFullscreen();
            return;
        }

        if (HandleThemeKey(e)) e.Handled = true;
    }

    /// <summary>
    /// Applies N/P or the arrow keys to the theme selection. Returns true when the key changed the theme,
    /// so the page and the shell can both route it without stepping twice.
    /// </summary>
    internal bool HandleThemeKey(Microsoft.UI.Xaml.Input.KeyRoutedEventArgs e)
    {
        int step = e.Key switch
        {
            Windows.System.VirtualKey.N or Windows.System.VirtualKey.Right => ThemeCycle.Next,
            Windows.System.VirtualKey.P or Windows.System.VirtualKey.Left => ThemeCycle.Previous,
            _ => 0,
        };
        // Auto-repeat would race through the whole catalogue; one theme per physical press.
        if (step == 0 || e.KeyStatus.WasKeyDown || ThemeKeyBlocked()) return false;
        StepTheme(step);
        return true;
    }

    /// <summary>
    /// Moves the theme selection by <paramref name="step"/> and applies it. Choosing a theme while the
    /// show runs restarts it on that theme; choosing one while it is stopped prepares the next start.
    /// </summary>
    private void StepTheme(int step)
    {
        if (Choices.Length == 0) return;
        int index = ThemeCycle.Step(ThemePicker.SelectedIndex, Choices.Length, step);
        if (index == ThemePicker.SelectedIndex) return;
        // SelectionChanged applies the choice to a running session.
        ThemePicker.SelectedIndex = index;
        SetStatus(_isFullscreen ? "Fullscreen" : _session.Running ? "Live" : "Stopped",
            "Theme · " + Choices[index].Label);
    }

    /// <summary>True while another control should keep N/P and the arrow keys for itself.</summary>
    private bool ThemeKeyBlocked()
    {
        // Ctrl/Alt belong to other shortcuts; an open picker and text fields use these keys themselves.
        if (ModifierDown(Windows.System.VirtualKey.Control) || ModifierDown(Windows.System.VirtualKey.Menu)) return true;
        if (ThemePicker.IsDropDownOpen) return true;
        return XamlRoot is not null &&
            Microsoft.UI.Xaml.Input.FocusManager.GetFocusedElement(XamlRoot)
                is TextBox or PasswordBox or AutoSuggestBox or RichEditBox;
    }

    private static bool ModifierDown(Windows.System.VirtualKey key) =>
        (Microsoft.UI.Input.InputKeyboardSource.GetKeyStateForCurrentThread(key)
            & Windows.UI.Core.CoreVirtualKeyStates.Down) != 0;

    private void EnterFullscreen()
    {
        if (_isFullscreen || !_session.Running) return;

        var fullscreenWindow = new VisualsFullscreenWindow();
        fullscreenWindow.ThemeStepRequested += StepTheme;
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
            // A saved display wins unless a shortcut explicitly asked for one with --display; FullscreenBounds is
            // only called after the main window has already been placed by that launch option.
            if (!App.DisplayChosenOnLaunch && DisplayChoices.Monitor(AppPreferences.VisualsMonitorId) is { } preferred)
                return new Windows.Graphics.RectInt32(preferred.X, preferred.Y, preferred.Width, preferred.Height);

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
    private const int FullscreenToggleDebounceMilliseconds = 400;

}

/// <summary>Navigation request for a one-click Visuals start, optionally followed by the fullscreen overlay.</summary>
internal sealed record VisualsOpenRequest(bool Start, bool Fullscreen);

