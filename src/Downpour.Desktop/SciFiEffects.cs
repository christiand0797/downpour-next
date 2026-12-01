using System.Numerics;
using Microsoft.UI.Composition;
using Microsoft.UI.Dispatching;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Hosting;
using Microsoft.UI.Xaml.Input;
using Microsoft.UI.Xaml.Media;
using Microsoft.UI.Xaml.Shapes;
using Windows.Foundation;
using Windows.UI;

namespace Downpour_Desktop;

/// <summary>
/// HUD interaction feedback drawn above the whole shell: a targeting reticle with expanding rings on press, a
/// confirm pulse on release, corner brackets that lock onto the control under the pointer, and a short
/// press-scale on the control itself. The overlay is never hit-testable, so it cannot swallow input, and all
/// motion runs on the composition thread rather than a UI timer.
/// </summary>
internal sealed class SciFiEffects : IDisposable
{
    private static readonly Color Cyan = Color.FromArgb(255, 0x00, 0xE5, 0xFF);
    private static readonly Color Magenta = Color.FromArgb(255, 0xFF, 0x2B, 0xD6);
    private static readonly Color Ice = Color.FromArgb(255, 0xEA, 0xFB, 0xFF);

    private const double HoverPad = 4;
    private const double HoverThickness = 1.6;
    private const double HoverArm = 16;

    private readonly FrameworkElement _root;
    private readonly Canvas _layer;
    private readonly FrameworkElement? _content;
    private readonly Compositor _compositor;
    private readonly DispatcherQueue _queue;
    private readonly SolidColorBrush _cyan = new(Cyan);
    private readonly SolidColorBrush _magenta = new(Magenta);
    private readonly List<(UIElement Element, long Expires)> _live = [];
    private readonly Canvas _hoverFrame = new() { Opacity = 0, IsHitTestVisible = false };
    private readonly Rectangle[] _hoverBars = new Rectangle[8];
    private DispatcherQueueTimer? _purge;
    private UIElement? _hoverTarget;
    private bool _hoverShown;
    private bool _disposed;

    public SciFiEffects(FrameworkElement root, Canvas layer, FrameworkElement? content = null)
    {
        _root = root;
        _layer = layer;
        _content = content;
        _compositor = ElementCompositionPreview.GetElementVisual(layer).Compositor;
        _queue = DispatcherQueue.GetForCurrentThread()!;

        for (int i = 0; i < _hoverBars.Length; i++)
        {
            var bar = new Rectangle { Fill = _cyan, Opacity = 0.9, IsHitTestVisible = false };
            _hoverBars[i] = bar;
            _hoverFrame.Children.Add(bar);
        }
        _layer.Children.Add(_hoverFrame);

        root.AddHandler(UIElement.PointerPressedEvent, new PointerEventHandler(OnPressed), true);
        root.AddHandler(UIElement.PointerReleasedEvent, new PointerEventHandler(OnReleased), true);
        root.AddHandler(UIElement.PointerMovedEvent, new PointerEventHandler(OnMoved), true);
        root.AddHandler(UIElement.PointerExitedEvent, new PointerEventHandler(OnExited), true);
        root.AddHandler(UIElement.KeyDownEvent, new KeyEventHandler(OnKeyDown), true);
    }

    public void Dispose()
    {
        if (_disposed) return;
        _disposed = true;
        _root.RemoveHandler(UIElement.PointerPressedEvent, new PointerEventHandler(OnPressed));
        _root.RemoveHandler(UIElement.PointerReleasedEvent, new PointerEventHandler(OnReleased));
        _root.RemoveHandler(UIElement.PointerMovedEvent, new PointerEventHandler(OnMoved));
        _root.RemoveHandler(UIElement.PointerExitedEvent, new PointerEventHandler(OnExited));
        _root.RemoveHandler(UIElement.KeyDownEvent, new KeyEventHandler(OnKeyDown));
        if (_purge is not null)
        {
            _purge.Stop();
            _purge = null;
        }
        _live.Clear();
        _layer.Children.Clear();
    }

    // ------------------------------------------------------------------ input

    private void OnPressed(object sender, PointerRoutedEventArgs e)
    {
        if (_disposed) return;
        Burst(e.GetCurrentPoint(_root).Position);
        if (FindTarget(e.OriginalSource as DependencyObject) is UIElement target) PressScale(target);
    }

    private void OnReleased(object sender, PointerRoutedEventArgs e)
    {
        if (_disposed) return;
        var point = e.GetCurrentPoint(_root).Position;
        var pulse = new Ellipse { Width = 26, Height = 26, Stroke = _magenta, StrokeThickness = 1.1 };
        Place(pulse, point, 26);
        Add(pulse, 340);
        AnimateScale(pulse, 0.35f, 1.9f, 300);
        AnimateOpacity(pulse, 0.8f, 0f, 300);
    }

    private void OnMoved(object sender, PointerRoutedEventArgs e)
    {
        if (_disposed) return;
        var target = FindTarget(e.OriginalSource as DependencyObject);
        if (ReferenceEquals(target, _hoverTarget)) return;
        _hoverTarget = target;

        if (target is FrameworkElement element && element.ActualWidth > 0 && element.ActualHeight > 0)
        {
            var bounds = element.TransformToVisual(_root)
                .TransformBounds(new Rect(0, 0, element.ActualWidth, element.ActualHeight));
            LayoutHover(bounds);
            AnimateOpacity(_hoverFrame, _hoverShown ? 1f : 0f, 1f, 150);
            _hoverShown = true;
        }
        else
        {
            HideHover(130);
        }
    }

    private void OnExited(object sender, PointerRoutedEventArgs e)
    {
        _hoverTarget = null;
        HideHover(130);
    }

    private void HideHover(int ms)
    {
        AnimateOpacity(_hoverFrame, _hoverShown ? 1f : 0f, 0f, ms);
        _hoverShown = false;
    }

    // Keyboard activation gets the same burst, anchored on the focused control.
    private void OnKeyDown(object sender, KeyRoutedEventArgs e)
    {
        if (_disposed) return;
        if (e.Key is not (Windows.System.VirtualKey.Enter or Windows.System.VirtualKey.Space)) return;
        if (_root.XamlRoot is null) return;
        if (FindTarget(FocusManager.GetFocusedElement(_root.XamlRoot) as DependencyObject) is not UIElement target) return;
        if (target is not FrameworkElement fe || fe.ActualWidth <= 0 || fe.ActualHeight <= 0) return;

        var bounds = fe.TransformToVisual(_root).TransformBounds(new Rect(0, 0, fe.ActualWidth, fe.ActualHeight));
        Burst(new Point(bounds.X + bounds.Width / 2, bounds.Y + bounds.Height / 2));
        PressScale(fe);
    }

    private static UIElement? FindTarget(DependencyObject? source)
    {
        for (int depth = 0; depth < 20 && source is not null; depth++)
        {
            if (source is Button or NavigationViewItem or ToggleSwitch) return source as UIElement;
            source = VisualTreeHelper.GetParent(source);
        }
        return null;
    }

    // ------------------------------------------------------------------ effects

    private void Burst(Point point)
    {
        var reticle = CreateReticle(54, Cyan, Ice);
        Place(reticle, point, 54);
        Add(reticle, 480);
        AnimateScale(reticle, 1.65f, 0.92f, 420);
        AnimateOpacity(reticle, 0.95f, 0f, 430);
        AnimateRotation(reticle, -22f, 6f, 460);

        var outer = new Ellipse { Width = 58, Height = 58, Stroke = _cyan, StrokeThickness = 1.4 };
        Place(outer, point, 58);
        Add(outer, 560);
        AnimateScale(outer, 0.25f, 2.1f, 540);
        AnimateOpacity(outer, 0.9f, 0f, 540);

        var inner = new Ellipse { Width = 40, Height = 40, Stroke = _magenta, StrokeThickness = 1.2 };
        Place(inner, point, 40);
        Add(inner, 560);
        AnimateScale(inner, 0.2f, 1.5f, 500, 40);
        AnimateOpacity(inner, 0.85f, 0f, 500, 40);

        // A short horizontal scan flare through the click point.
        var scan = new Rectangle { Width = 132, Height = 1.4, Fill = _cyan };
        Canvas.SetLeft(scan, point.X - 66);
        Canvas.SetTop(scan, point.Y);
        Add(scan, 420);
        AnimateScaleVector(scan, new Vector3(0.15f, 1f, 1f), new Vector3(2.6f, 1f, 1f), 380);
        AnimateOpacity(scan, 0.9f, 0f, 380);

        var core = new Ellipse { Width = 8, Height = 8, Fill = new SolidColorBrush(Ice) };
        Place(core, point, 8);
        Add(core, 260);
        AnimateScale(core, 0.4f, 2.4f, 240);
        AnimateOpacity(core, 1f, 0f, 240);
    }

    /// <summary>
    /// Route change: a translucent scan band sweeps across the shell while the new page settles from a
    /// slightly dimmed state, so navigation reads as a HUD refresh rather than an instant swap.
    /// </summary>
    public void RouteSweep()
    {
        if (_disposed) return;
        _hoverTarget = null;
        HideHover(110);

        double width = _layer.ActualWidth > 0 ? _layer.ActualWidth : _root.ActualWidth;
        double height = _layer.ActualHeight > 0 ? _layer.ActualHeight : _root.ActualHeight;
        if (width <= 0 || height <= 0) return;

        var band = new Canvas { Width = 220, Height = height, IsHitTestVisible = false };
        band.Children.Add(new Rectangle
        {
            Width = 220,
            Height = height,
            Fill = new LinearGradientBrush
            {
                StartPoint = new Point(0, 0),
                EndPoint = new Point(1, 0),
                GradientStops =
                {
                    new GradientStop { Color = Color.FromArgb(0, 0x00, 0xE5, 0xFF), Offset = 0 },
                    new GradientStop { Color = Color.FromArgb(34, 0x00, 0xE5, 0xFF), Offset = 0.7 },
                    new GradientStop { Color = Color.FromArgb(118, 0x8A, 0xF6, 0xFF), Offset = 1 }
                }
            }
        });
        var edge = new Rectangle { Width = 2, Height = height, Fill = _cyan };
        Canvas.SetLeft(edge, 218);
        band.Children.Add(edge);
        Canvas.SetLeft(band, 0);
        Canvas.SetTop(band, 0);
        Add(band, 800);

        var visual = ElementCompositionPreview.GetElementVisual(band);
        var slide = _compositor.CreateVector3KeyFrameAnimation();
        slide.InsertKeyFrame(0f, new Vector3(-230f, 0f, 0f));
        slide.InsertKeyFrame(1f, new Vector3((float)width, 0f, 0f),
            _compositor.CreateCubicBezierEasingFunction(new Vector2(0.1f, 0.82f), new Vector2(0.2f, 1f)));
        slide.Duration = TimeSpan.FromMilliseconds(620);
        visual.StartAnimation("Offset", slide);
        AnimateOpacity(band, 1f, 0f, 200, 430);

        if (_content is not null) AnimateOpacity(_content, 0.62f, 1f, 300);
    }

    private void PressScale(UIElement element)
    {
        if (element is not FrameworkElement fe || fe.ActualWidth <= 0 || fe.ActualHeight <= 0) return;
        var visual = ElementCompositionPreview.GetElementVisual(fe);
        visual.CenterPoint = new Vector3((float)fe.ActualWidth / 2f, (float)fe.ActualHeight / 2f, 0f);
        var anim = _compositor.CreateVector3KeyFrameAnimation();
        anim.InsertKeyFrame(0f, Vector3.One);
        anim.InsertKeyFrame(0.4f, new Vector3(0.962f, 0.962f, 1f));
        anim.InsertKeyFrame(1f, Vector3.One,
            _compositor.CreateCubicBezierEasingFunction(new Vector2(0.2f, 0.9f), new Vector2(0.3f, 1f)));
        anim.Duration = TimeSpan.FromMilliseconds(260);
        visual.StartAnimation("Scale", anim);
    }

    // ------------------------------------------------------------------ hover lock

    private void LayoutHover(Rect bounds)
    {
        double left = Math.Max(0, bounds.X - HoverPad);
        double top = Math.Max(0, bounds.Y - HoverPad);
        double w = Math.Max(24, bounds.Width + HoverPad * 2);
        double h = Math.Max(18, bounds.Height + HoverPad * 2);
        Canvas.SetLeft(_hoverFrame, left);
        Canvas.SetTop(_hoverFrame, top);
        _hoverFrame.Width = w;
        _hoverFrame.Height = h;

        double arm = Math.Min(HoverArm, Math.Min(w, h) / 3);
        double t = HoverThickness;
        PlaceBar(_hoverBars[0], 0, 0, arm, t);
        PlaceBar(_hoverBars[1], 0, 0, t, arm);
        PlaceBar(_hoverBars[2], w - arm, 0, arm, t);
        PlaceBar(_hoverBars[3], w - t, 0, t, arm);
        PlaceBar(_hoverBars[4], 0, h - t, arm, t);
        PlaceBar(_hoverBars[5], 0, h - arm, t, arm);
        PlaceBar(_hoverBars[6], w - arm, h - t, arm, t);
        PlaceBar(_hoverBars[7], w - t, h - arm, t, arm);
    }

    private static void PlaceBar(Rectangle bar, double x, double y, double width, double height)
    {
        bar.Width = width;
        bar.Height = height;
        Canvas.SetLeft(bar, x);
        Canvas.SetTop(bar, y);
    }

    private static Canvas CreateReticle(double size, Color main, Color dim)
    {
        var canvas = new Canvas { Width = size, Height = size };
        var mainBrush = new SolidColorBrush(main);
        var dimBrush = new SolidColorBrush(dim) { Opacity = 0.45 };
        double arm = size * 0.24;
        const double t = 1.5;

        AddBar(canvas, mainBrush, 0, 0, arm, t);
        AddBar(canvas, mainBrush, 0, 0, t, arm);
        AddBar(canvas, mainBrush, size - arm, 0, arm, t);
        AddBar(canvas, mainBrush, size - t, 0, t, arm);
        AddBar(canvas, mainBrush, 0, size - t, arm, t);
        AddBar(canvas, mainBrush, 0, size - arm, t, arm);
        AddBar(canvas, mainBrush, size - arm, size - t, arm, t);
        AddBar(canvas, mainBrush, size - t, size - arm, t, arm);

        AddBar(canvas, dimBrush, size / 2 - 7, size / 2 - 0.5, 14, 1);
        AddBar(canvas, dimBrush, size / 2 - 0.5, size / 2 - 7, 1, 14);
        return canvas;
    }

    private static void AddBar(Canvas canvas, Brush brush, double x, double y, double width, double height)
    {
        var bar = new Rectangle { Width = width, Height = height, Fill = brush, IsHitTestVisible = false };
        Canvas.SetLeft(bar, x);
        Canvas.SetTop(bar, y);
        canvas.Children.Add(bar);
    }

    // ------------------------------------------------------------------ plumbing

    private void Place(UIElement element, Point centre, double size)
    {
        Canvas.SetLeft(element, centre.X - size / 2);
        Canvas.SetTop(element, centre.Y - size / 2);
    }

    private void Add(UIElement element, int lifeMs)
    {
        element.IsHitTestVisible = false;
        _layer.Children.Add(element);
        _live.Add((element, Environment.TickCount64 + lifeMs));
        EnsurePurge();
    }

    private void EnsurePurge()
    {
        if (_purge is null)
        {
            _purge = _queue.CreateTimer();
            _purge.Interval = TimeSpan.FromMilliseconds(120);
            _purge.IsRepeating = true;
            _purge.Tick += (_, _) => Purge();
        }
        if (!_purge.IsRunning) _purge.Start();
    }

    private void Purge()
    {
        long now = Environment.TickCount64;
        for (int i = _live.Count - 1; i >= 0; i--)
        {
            if (_live[i].Expires > now) continue;
            _layer.Children.Remove(_live[i].Element);
            _live.RemoveAt(i);
        }
        if (_live.Count == 0) _purge?.Stop();
    }

    private void AnimateScale(UIElement element, float from, float to, int ms, int delay = 0) =>
        AnimateScaleVector(element, new Vector3(from, from, 1f), new Vector3(to, to, 1f), ms, delay);

    private void AnimateScaleVector(UIElement element, Vector3 from, Vector3 to, int ms, int delay = 0)
    {
        var visual = ElementCompositionPreview.GetElementVisual(element);
        if (element is FrameworkElement fe && fe.Width > 0 && fe.Height > 0)
            visual.CenterPoint = new Vector3((float)fe.Width / 2f, (float)fe.Height / 2f, 0f);

        var anim = _compositor.CreateVector3KeyFrameAnimation();
        anim.InsertKeyFrame(0f, from);
        anim.InsertKeyFrame(1f, to,
            _compositor.CreateCubicBezierEasingFunction(new Vector2(0.16f, 0.84f), new Vector2(0.2f, 1f)));
        anim.Duration = TimeSpan.FromMilliseconds(ms);
        if (delay > 0) anim.DelayTime = TimeSpan.FromMilliseconds(delay);
        visual.StartAnimation("Scale", anim);
    }

    private void AnimateRotation(UIElement element, float from, float to, int ms)
    {
        var visual = ElementCompositionPreview.GetElementVisual(element);
        if (element is FrameworkElement fe && fe.Width > 0 && fe.Height > 0)
            visual.CenterPoint = new Vector3((float)fe.Width / 2f, (float)fe.Height / 2f, 0f);

        var anim = _compositor.CreateScalarKeyFrameAnimation();
        anim.InsertKeyFrame(0f, from);
        anim.InsertKeyFrame(1f, to);
        anim.Duration = TimeSpan.FromMilliseconds(ms);
        visual.StartAnimation("RotationAngleInDegrees", anim);
    }

    private void AnimateOpacity(UIElement element, double from, double to, int ms, int delay = 0)
    {
        var visual = ElementCompositionPreview.GetElementVisual(element);
        var anim = _compositor.CreateScalarKeyFrameAnimation();
        anim.InsertKeyFrame(0f, (float)from);
        anim.InsertKeyFrame(1f, (float)to);
        anim.Duration = TimeSpan.FromMilliseconds(ms);
        if (delay > 0) anim.DelayTime = TimeSpan.FromMilliseconds(delay);
        visual.StartAnimation("Opacity", anim);
    }
}
