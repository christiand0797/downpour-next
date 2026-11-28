using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Media;
using Microsoft.UI.Xaml.Media.Animation;
using Microsoft.UI.Xaml.Shapes;
using Windows.Foundation;
using Windows.UI;

namespace Downpour_Desktop;

/// <summary>
/// A quiet, wordless impact flourish drawn above the shell: fine focus lines, hairline rings,
/// a small starburst and drifting particles. It never takes input and stays off with Reduce motion.
/// </summary>
public sealed class MangaImpactLayer : Canvas
{
    private const double BurstSize = 240;
    private const int MaximumConcurrentBursts = 4;

    private readonly Random _random = new();
    private readonly List<Storyboard> _running = [];

    public MangaImpactLayer()
    {
        IsHitTestVisible = false;
        HorizontalAlignment = HorizontalAlignment.Stretch;
        VerticalAlignment = VerticalAlignment.Stretch;
    }

    /// <summary>Draws one burst centred on <paramref name="anchor"/>. Safe to call for every press.</summary>
    public void PlayAt(FrameworkElement anchor)
    {
        if (AppPreferences.ReduceMotion || XamlRoot is null) return;
        if (_running.Count >= MaximumConcurrentBursts) return;
        if (anchor.ActualWidth <= 0 || anchor.ActualHeight <= 0 || ActualWidth <= 0 || ActualHeight <= 0) return;

        Point center;
        try
        {
            center = anchor.TransformToVisual(this).TransformPoint(
                new Point(anchor.ActualWidth / 2, anchor.ActualHeight / 2));
        }
        catch (Exception ex) when (ex is ArgumentException or InvalidOperationException or System.Runtime.InteropServices.COMException)
        {
            return;
        }
        if (center.X < -60 || center.Y < -60 || center.X > ActualWidth + 60 || center.Y > ActualHeight + 60) return;

        var burst = BuildBurst();
        Canvas.SetLeft(burst, center.X - BurstSize / 2);
        Canvas.SetTop(burst, center.Y - BurstSize / 2);
        Children.Add(burst);
        Animate(burst);
    }

    private Grid BuildBurst()
    {
        const double center = BurstSize / 2;
        var root = new Grid
        {
            Width = BurstSize,
            Height = BurstSize,
            Opacity = 0,
            IsHitTestVisible = false,
            RenderTransformOrigin = new Point(0.5, 0.5)
        };
        var scale = new ScaleTransform { ScaleX = 0.66, ScaleY = 0.66 };
        var rotate = new RotateTransform { Angle = -6 };
        var transforms = new TransformGroup();
        transforms.Children.Add(scale);
        transforms.Children.Add(rotate);
        root.RenderTransform = transforms;

        var art = new Canvas { Width = BurstSize, Height = BurstSize };

        // A barely-there bloom instead of a white blast.
        var glow = new Ellipse
        {
            Width = 176,
            Height = 176,
            IsHitTestVisible = false,
            Fill = new RadialGradientBrush
            {
                GradientStops =
                {
                    new GradientStop { Color = Color.FromArgb(64, 255, 255, 255), Offset = 0 },
                    new GradientStop { Color = Color.FromArgb(38, 0, 229, 255), Offset = 0.55 },
                    new GradientStop { Color = Color.FromArgb(0, 255, 43, 214), Offset = 1 }
                }
            }
        };
        Canvas.SetLeft(glow, center - 88);
        Canvas.SetTop(glow, center - 88);
        art.Children.Add(glow);

        // Dashed halo: reads as a drawn panel line, not a shockwave.
        var halo = new Ellipse
        {
            Width = 166,
            Height = 166,
            Stroke = new SolidColorBrush(Color.FromArgb(46, 168, 245, 255)),
            StrokeThickness = 0.8,
            StrokeDashArray = new DoubleCollection { 1, 4 },
            Fill = new SolidColorBrush(Color.FromArgb(0, 0, 0, 0)),
            IsHitTestVisible = false
        };
        Canvas.SetLeft(halo, center - 83);
        Canvas.SetTop(halo, center - 83);
        art.Children.Add(halo);

        // Two rings at slightly different radii, both hairline.
        var innerRing = Ring(118, Color.FromArgb(72, 126, 246, 255), 0.9);
        Canvas.SetLeft(innerRing, center - 59);
        Canvas.SetTop(innerRing, center - 59);
        art.Children.Add(innerRing);
        var outerRing = Ring(148, Color.FromArgb(34, 255, 43, 214), 0.6);
        Canvas.SetLeft(outerRing, center - 74);
        Canvas.SetTop(outerRing, center - 74);
        art.Children.Add(outerRing);

        // Short focus lines near the centre.
        var shortLines = _random.Next(12, 16);
        for (var index = 0; index < shortLines; index++)
        {
            var angle = index * (2 * Math.PI / shortLines) + (_random.NextDouble() - 0.5) * 0.11;
            var inner = 24 + _random.NextDouble() * 20;
            var outer = 62 + _random.NextDouble() * 30;
            art.Children.Add(FocusLine(center, angle, inner, outer, 0.7 + _random.NextDouble() * 0.7,
                0.22 + _random.NextDouble() * 0.24, index));
        }

        // A second, longer set stretched between the rings.
        var longLines = _random.Next(7, 10);
        for (var index = 0; index < longLines; index++)
        {
            var angle = index * (2 * Math.PI / longLines) + 0.28 + (_random.NextDouble() - 0.5) * 0.1;
            var inner = 54 + _random.NextDouble() * 16;
            var outer = 88 + _random.NextDouble() * 32;
            art.Children.Add(FocusLine(center, angle, inner, outer, 0.5, 0.12 + _random.NextDouble() * 0.1, index + 3));
        }

        var star = new Polygon
        {
            Fill = new SolidColorBrush(Color.FromArgb(74, 255, 255, 255)),
            Stroke = new SolidColorBrush(Color.FromArgb(120, 158, 248, 255)),
            StrokeThickness = 0.9
        };
        AddStarPoints(star, center, 40, 22, 12);
        art.Children.Add(star);

        var core = new Ellipse
        {
            Width = 18,
            Height = 18,
            Fill = new SolidColorBrush(Color.FromArgb(110, 255, 255, 255)),
            Stroke = new SolidColorBrush(Color.FromArgb(90, 0, 229, 255)),
            StrokeThickness = 0.7
        };
        Canvas.SetLeft(core, center - 9);
        Canvas.SetTop(core, center - 9);
        art.Children.Add(core);

        // Particles sit between the lines and fade with the burst.
        var particles = _random.Next(9, 13);
        for (var index = 0; index < particles; index++)
        {
            var angle = _random.NextDouble() * Math.PI * 2;
            var radius = 42 + _random.NextDouble() * 46;
            var size = 1.2 + _random.NextDouble() * 1.4;
            var particle = new Ellipse
            {
                Width = size,
                Height = size,
                Fill = new SolidColorBrush(index % 4 == 0
                    ? Color.FromArgb(150, 255, 43, 214)
                    : Color.FromArgb(170, 206, 248, 255))
            };
            Canvas.SetLeft(particle, center + Math.Cos(angle) * radius - size / 2);
            Canvas.SetTop(particle, center + Math.Sin(angle) * radius - size / 2);
            art.Children.Add(particle);
        }

        root.Children.Add(art);
        return root;
    }

    private static Ellipse Ring(double diameter, Color color, double thickness) => new()
    {
        Width = diameter,
        Height = diameter,
        Stroke = new SolidColorBrush(color),
        StrokeThickness = thickness,
        Fill = new SolidColorBrush(Color.FromArgb(0, 0, 0, 0)),
        IsHitTestVisible = false
    };

    private static Line FocusLine(double center, double angle, double inner, double outer,
        double thickness, double opacity, int index) => new()
    {
        X1 = center + Math.Cos(angle) * inner,
        Y1 = center + Math.Sin(angle) * inner,
        X2 = center + Math.Cos(angle) * outer,
        Y2 = center + Math.Sin(angle) * outer,
        Stroke = new SolidColorBrush(index % 6 == 0
            ? Color.FromArgb(255, 255, 43, 214)
            : index % 4 == 0
                ? Color.FromArgb(255, 163, 113, 255)
                : Color.FromArgb(255, 126, 246, 255)),
        StrokeThickness = thickness,
        StrokeStartLineCap = PenLineCap.Round,
        StrokeEndLineCap = PenLineCap.Round,
        Opacity = opacity
    };

    private void Animate(Grid root)
    {
        var storyboard = new Storyboard();
        var transforms = (TransformGroup)root.RenderTransform;
        var scale = (ScaleTransform)transforms.Children[0];
        var rotate = (RotateTransform)transforms.Children[1];

        var fade = new DoubleAnimationUsingKeyFrames();
        fade.KeyFrames.Add(new LinearDoubleKeyFrame { KeyTime = TimeSpan.Zero, Value = 0 });
        fade.KeyFrames.Add(new LinearDoubleKeyFrame { KeyTime = TimeSpan.FromMilliseconds(70), Value = 0.72 });
        fade.KeyFrames.Add(new LinearDoubleKeyFrame { KeyTime = TimeSpan.FromMilliseconds(300), Value = 0.72 });
        fade.KeyFrames.Add(new EasingDoubleKeyFrame
        {
            KeyTime = TimeSpan.FromMilliseconds(500),
            Value = 0,
            EasingFunction = new QuadraticEase { EasingMode = EasingMode.EaseIn }
        });
        Storyboard.SetTarget(fade, root);
        Storyboard.SetTargetProperty(fade, "Opacity");
        storyboard.Children.Add(fade);

        storyboard.Children.Add(ScaleTimeline("ScaleX", scale));
        storyboard.Children.Add(ScaleTimeline("ScaleY", scale));

        var spin = new DoubleAnimationUsingKeyFrames();
        spin.KeyFrames.Add(new EasingDoubleKeyFrame { KeyTime = TimeSpan.Zero, Value = -6 });
        spin.KeyFrames.Add(new EasingDoubleKeyFrame
        {
            KeyTime = TimeSpan.FromMilliseconds(240),
            Value = 0,
            EasingFunction = new CubicEase { EasingMode = EasingMode.EaseOut }
        });
        Storyboard.SetTarget(spin, rotate);
        Storyboard.SetTargetProperty(spin, "Angle");
        storyboard.Children.Add(spin);

        _running.Add(storyboard);
        storyboard.Completed += (_, _) =>
        {
            Children.Remove(root);
            _running.Remove(storyboard);
        };
        storyboard.Begin();
    }

    private static DoubleAnimationUsingKeyFrames ScaleTimeline(string property, ScaleTransform target)
    {
        var timeline = new DoubleAnimationUsingKeyFrames();
        timeline.KeyFrames.Add(new EasingDoubleKeyFrame { KeyTime = TimeSpan.Zero, Value = 0.66 });
        timeline.KeyFrames.Add(new EasingDoubleKeyFrame
        {
            KeyTime = TimeSpan.FromMilliseconds(130),
            Value = 1.0,
            EasingFunction = new CubicEase { EasingMode = EasingMode.EaseOut }
        });
        timeline.KeyFrames.Add(new EasingDoubleKeyFrame { KeyTime = TimeSpan.FromMilliseconds(220), Value = 1.025 });
        timeline.KeyFrames.Add(new EasingDoubleKeyFrame
        {
            KeyTime = TimeSpan.FromMilliseconds(500),
            Value = 1.1,
            EasingFunction = new QuadraticEase { EasingMode = EasingMode.EaseIn }
        });
        Storyboard.SetTarget(timeline, target);
        Storyboard.SetTargetProperty(timeline, property);
        return timeline;
    }

    private static void AddStarPoints(Polygon polygon, double center, double outer, double inner, int points)
    {
        for (var index = 0; index < points * 2; index++)
        {
            var angle = index * Math.PI / points - Math.PI / 2;
            var radius = index % 2 == 0 ? outer : inner;
            polygon.Points.Add(new Point(center + Math.Cos(angle) * radius, center + Math.Sin(angle) * radius));
        }
    }
}
