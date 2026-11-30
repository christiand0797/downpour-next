using System.Runtime.InteropServices;
using Downpour_Desktop.Visuals;
using Microsoft.UI.Dispatching;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Navigation;
using Windows.Graphics;

namespace Downpour_Desktop.Pages;

/// <summary>
/// Visuals: hosts the audio-reactive visualizer inside this tab.
///
/// The page owns a <see cref="VisualsHost"/>, which starts the bundled Python visualizer with a fixed argument list and
/// parks its borderless window over the stage border. A dispatcher timer keeps the window aligned while the window is
/// resized. Leaving the tab stops the process so a hidden tab costs nothing; returning to it resumes if it was running.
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
    ];

    private readonly VisualsHost _host = new();
    private DispatcherQueueTimer? _stageTimer;
    private bool _starting;
    private bool _resumeOnReturn;

    public VisualsPage()
    {
        InitializeComponent();
        NavigationCacheMode = NavigationCacheMode.Required;
        ThemePicker.ItemsSource = Choices.Select(choice => choice.Label).ToList();
        ThemePicker.SelectedIndex = 0;
        Loaded += OnLoaded;
        Unloaded += OnUnloaded;
    }

    protected override void OnNavigatedTo(NavigationEventArgs e)
    {
        base.OnNavigatedTo(e);
        if (_resumeOnReturn && !_host.IsRunning) _ = StartVisualsAsync();
    }

    protected override void OnNavigatedFrom(NavigationEventArgs e)
    {
        base.OnNavigatedFrom(e);
        _resumeOnReturn = _host.IsRunning;
        if (_host.IsRunning) StopVisuals("Paused while another tab is open.");
    }

    private void OnLoaded(object sender, RoutedEventArgs e)
    {
        _stageTimer ??= DispatcherQueue.CreateTimer();
        _stageTimer.Interval = TimeSpan.FromMilliseconds(120);
        _stageTimer.Tick -= OnStageTick;
        _stageTimer.Tick += OnStageTick;
        _stageTimer.Start();
    }

    private void OnUnloaded(object sender, RoutedEventArgs e)
    {
        _stageTimer?.Stop();
    }

    private async void Start_Click(object sender, RoutedEventArgs e)
    {
        if (_host.IsRunning)
        {
            _resumeOnReturn = false;
            StopVisuals("Stopped");
            return;
        }
        await StartVisualsAsync();
    }

    private async Task StartVisualsAsync()
    {
        if (_starting || _host.IsRunning) return;
        var stage = ComputeStageRect();
        if (stage.Width < 240 || stage.Height < 140)
        {
            SetStatus("Stopped", "The tab is too small for the visualizer. Enlarge the window and try again.");
            return;
        }

        _starting = true;
        StartButton.IsEnabled = false;
        SetStatus("Starting…", "Opening the visualizer inside this tab.");
        try
        {
            var result = await _host.StartAsync(
                stage,
                SelectedTheme(),
                ShuffleToggle.IsChecked == true,
                fontSize: 20,
                fps: 24,
                owner: App.MainWindowHandle);

            if (result.Started)
            {
                StagePlaceholder.Visibility = Visibility.Collapsed;
                StartButton.Content = "Stop visuals";
                SetStatus("Live", SelectedTheme() is null
                    ? "Shuffling all themes · reacting to system audio"
                    : $"Theme: {ThemePicker.SelectedItem} · reacting to system audio");
                _stageTimer?.Start();
            }
            else
            {
                StagePlaceholder.Visibility = Visibility.Visible;
                SetStatus("Stopped", result.Message);
            }
        }
        catch (Exception ex)
        {
            SetStatus("Stopped", ex.Message);
        }
        finally
        {
            _starting = false;
            StartButton.IsEnabled = true;
        }
    }

    private void StopVisuals(string message)
    {
        _host.Stop();
        _stageTimer?.Stop();
        StagePlaceholder.Visibility = Visibility.Visible;
        StartButton.Content = "Start visuals";
        SetStatus("Stopped", message);
    }

    private void OnStageTick(DispatcherQueueTimer sender, object args)
    {
        if (_host.IsRunning)
        {
            var stage = ComputeStageRect();
            if (stage.Width >= 200 && stage.Height >= 120) _host.MoveTo(stage);
            return;
        }
        if (_starting) return;
        StopVisuals("The visualizer closed.");
    }

    private string? SelectedTheme()
    {
        var index = ThemePicker.SelectedIndex;
        return index >= 0 && index < Choices.Length ? Choices[index].Theme : null;
    }

    private void SetStatus(string status, string detail)
    {
        StatusText.Text = status;
        DetailText.Text = detail;
    }

    /// <summary>Stage rectangle in physical screen pixels (DPI aware, client origin included).</summary>
    private RectInt32 ComputeStageRect()
    {
        var scale = Stage.XamlRoot?.RasterizationScale ?? 1.0;
        var bounds = Stage.TransformToVisual(null).TransformBounds(
            new Windows.Foundation.Rect(0, 0, Math.Max(1.0, Stage.ActualWidth), Math.Max(1.0, Stage.ActualHeight)));
        var origin = new NativePoint();
        ClientToScreen(App.MainWindowHandle, ref origin);
        return new RectInt32(
            (int)Math.Round(origin.X + bounds.X * scale),
            (int)Math.Round(origin.Y + bounds.Y * scale),
            (int)Math.Round(bounds.Width * scale),
            (int)Math.Round(bounds.Height * scale));
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct NativePoint
    {
        public int X;
        public int Y;
    }

    [DllImport("user32.dll")]
    private static extern bool ClientToScreen(IntPtr hwnd, ref NativePoint point);
}
