using Downpour.Core;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Windowing;
using SkiaSharp;
using SkiaSharp.Views.Windows;
using Windows.Graphics;

namespace Downpour_Desktop.Pages;

/// <summary>
/// A borderless, top-level window that shows only the Visuals canvas fullscreen.
/// It is opened on F11 (only while the Visuals session is running) and closed on
/// F11 or Esc, so the rest of Downpour—title bar, navigation, status—stays in the tab.
/// </summary>
public sealed class VisualsFullscreenWindow : Window
{
    private readonly SKXamlCanvas _canvas;
    private bool _configured;
    private long _shownAtTicks;
    private RectInt32 _bounds;

    public VisualsFullscreenWindow()
    {
        // Paint the scene and the HUD at the window's native size. The scene itself is still composed at
        // 960 x 540, but the HUD is rasterised at native resolution and a single smooth blit avoids the
        // soft, resampled text that a scaled intermediate surface produced.
        _canvas = new SKXamlCanvas
        {
            HorizontalAlignment = HorizontalAlignment.Stretch,
            VerticalAlignment = VerticalAlignment.Stretch,
            Background = new Microsoft.UI.Xaml.Media.SolidColorBrush(Microsoft.UI.Colors.Black),
            IsTabStop = true,
        };
        Content = _canvas;

        // Window has no KeyDown event in WinUI 3, so the canvas (the only element) owns the key handling.
        _canvas.KeyDown += (s, e) =>
        {
            // Ignore the keypress that opened this window (and its auto-repeat): focus moves to this
            // canvas while the opening key is still down, so a repeat would otherwise act immediately.
            if (e.KeyStatus.WasKeyDown) return;
            if (Environment.TickCount64 - _shownAtTicks < 600) return;

            if (e.Key is Windows.System.VirtualKey.F11 or Windows.System.VirtualKey.Escape)
            {
                e.Handled = true;
                Close();
                return;
            }

            int step = e.Key switch
            {
                Windows.System.VirtualKey.N or Windows.System.VirtualKey.Right => ThemeCycle.Next,
                Windows.System.VirtualKey.P or Windows.System.VirtualKey.Left => ThemeCycle.Previous,
                _ => 0,
            };
            if (step == 0 || ModifierDown(Windows.System.VirtualKey.Control) || ModifierDown(Windows.System.VirtualKey.Menu)) return;
            e.Handled = true;
            ThemeStepRequested?.Invoke(step);
        };
        _canvas.Loaded += (_, _) => _canvas.Focus(FocusState.Programmatic);
    }

    /// <summary>
    /// Install the paint handler and then show the window fullscreen.
    /// </summary>
    public void AttachAndShow(Action<SKPaintSurfaceEventArgs> onPaint, string titleBarLabel, RectInt32 bounds)
    {
        _canvas.PaintSurface += (sender, e) =>
        {
            try { onPaint(e); }
            catch { /* per-frame errors must not crash the app */ }
        };

        TitleBarLabel = titleBarLabel;
        _bounds = bounds;

        // Place the window on the display that owns the main window before it is shown, so it does not
        // flash on (or stay on) the primary display when Downpour is running on another monitor.
        Place();

        Activated += (_, args) =>
        {
            if (_configured) return;
            _configured = true;
            _shownAtTicks = Environment.TickCount64;

            try { AppWindow.SetIcon("Assets/AppIcon.ico"); } catch { /* icon is cosmetic */ }
            try
            {
                // AppWindowTitleBar customization throws E_INVALIDARG in this host, so the presenter owns
                // the border and title bar: a borderless, maximized window that fills the work area.
                var presenter = OverlappedPresenter.Create();
                presenter.SetBorderAndTitleBar(false, false);
                presenter.IsResizable = false;
                presenter.IsMaximizable = false;
                presenter.IsMinimizable = false;
                AppWindow.SetPresenter(presenter);
                Place();
                presenter.Maximize();
            }
            catch
            {
                try
                {
                    var fallback = OverlappedPresenter.Create();
                    AppWindow.SetPresenter(fallback);
                    Place();
                    fallback.Maximize();
                }
                catch { /* the canvas still fills the window */ }
            }

            _canvas.Focus(FocusState.Programmatic);
            _canvas.Invalidate();
        };

        Activate();
    }

    /// <summary>Raised when N/P or the arrow keys ask the page to move the theme selection.</summary>
    public event Action<int>? ThemeStepRequested;

    private static bool ModifierDown(Windows.System.VirtualKey key) =>
        (Microsoft.UI.Input.InputKeyboardSource.GetKeyStateForCurrentThread(key)
            & Windows.UI.Core.CoreVirtualKeyStates.Down) != 0;

    private void Place()
    {
        try { AppWindow.MoveAndResize(_bounds); } catch { /* the window still opens on some display */ }
    }

    /// <summary>Ask the hosted canvas to paint the next frame.</summary>
    public void Invalidate() => _canvas.Invalidate();

    public string TitleBarLabel
    {
        set => AppWindow.Title = value;
    }
}
