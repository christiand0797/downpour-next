using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Windowing;
using Windows.Graphics;
using Windows.Graphics.Display;
using SkiaSharp;
using SkiaSharp.Views.Windows;

namespace Downpour_Desktop.Pages;

/// <summary>
/// A borderless, top-level window that shows only the Visuals canvas fullscreen.
/// It is opened on F11 (only while the Visuals session is running) and closed on
/// F11 or Esc, so the rest of Downpour—title bar, navigation, status—stays in the tab.
/// </summary>
public sealed class VisualsFullscreenWindow : Window
{
    private readonly SKXamlCanvas _canvas;

    public VisualsFullscreenWindow()
    {
        _canvas = new SKXamlCanvas
        {
            HorizontalAlignment = HorizontalAlignment.Stretch,
            VerticalAlignment = VerticalAlignment.Stretch,
            Background = new Microsoft.UI.Xaml.Media.SolidColorBrush(Microsoft.UI.Colors.Black),
        };
        Content = _canvas;
    }

    /// <summary>
    /// Install the paint handler and then show the window fullscreen.
    /// </summary>
    public void AttachAndShow(Action<SKPaintSurfaceEventArgs> onPaint, string titleBarLabel)
    {
        _canvas.PaintSurface += (sender, e) =>
        {
            try { onPaint(e); }
            catch { /* per-frame errors must not crash the app */ }
        };

        TitleBarLabel = titleBarLabel;

        Activated += (_, args) =>
        {
            // Only configure AppWindow properties after the window is fully initialized.
            AppWindow.TitleBar.ExtendsContentIntoTitleBar = false;
            AppWindow.SetIcon("Assets/AppIcon.ico");
            AppWindow.SetPresenter(OverlappedPresenter.Create());
            AppWindow.TitleBar.BackgroundColor = Microsoft.UI.Colors.Black;
            AppWindow.TitleBar.ButtonBackgroundColor = Microsoft.UI.Colors.Black;

            var workArea = Microsoft.UI.Windowing.DisplayArea.GetFromWindowId(AppWindow.Id, Microsoft.UI.Windowing.DisplayAreaFallback.Primary).WorkArea;
            var size = new SizeInt32((int)workArea.Width, (int)workArea.Height);
            AppWindow.MoveAndResize(new RectInt32(workArea.X, workArea.Y, size.Width, size.Height));
            _canvas.Invalidate();
        };

        Activate();
    }

    public string TitleBarLabel
    {
        set => AppWindow.Title = value;
    }
}
