using System;
using System.Collections.Generic;
using System.Linq;
using Microsoft.UI.Text;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Input;
using Microsoft.UI.Xaml.Media;
using Microsoft.UI.Xaml.Shapes;
using Windows.Foundation;
using Windows.UI;

namespace Downpour_Desktop.Cooling;

/// <summary>
/// Draggable fan curve: X is temperature (°C), Y is fan speed (%). Left-drag a point to move it,
/// left-click empty space to add one, right-click a point to remove it.
/// </summary>
public sealed partial class CurveEditor : UserControl
{
    private const double PlotLeft = 46;
    private const double PlotRight = 14;
    private const double PlotTop = 12;
    private const double PlotBottom = 26;

    private readonly List<CurvePoint> _points = new();
    private int _dragIndex = -1;
    private double? _currentTemp;

    public CurveEditor()
    {
        InitializeComponent();
        Loaded += (_, _) => Render();
        IsTabStop = false;
    }

    /// <summary>Raised when the user finishes changing the curve (drag release, add, remove).</summary>
    public event EventHandler? CurveChanged;

    public IReadOnlyList<CurvePoint> Points => _points;

    public void Load(IReadOnlyList<CurvePoint> points, double? currentTemp)
    {
        _points.Clear();
        foreach (CurvePoint point in points)
        {
            _points.Add(new CurvePoint(point.Temp, point.Percent));
        }

        Normalize();
        _currentTemp = currentTemp;
        _dragIndex = -1;
        Render();
    }

    public void UpdateCurrentTemp(double? currentTemp)
    {
        double a = _currentTemp ?? double.NaN;
        double b = currentTemp ?? double.NaN;

        if (!double.IsNaN(a) && !double.IsNaN(b) && Math.Abs(a - b) < 0.15)
        {
            return;
        }

        if (double.IsNaN(a) && double.IsNaN(b))
        {
            return;
        }

        _currentTemp = currentTemp;
        Render();
    }

    private void HostGrid_SizeChanged(object sender, SizeChangedEventArgs e) => Render();

    private void Render()
    {
        PlotCanvas.Children.Clear();

        double width = HostGrid.ActualWidth;
        double height = HostGrid.ActualHeight;
        if (width < 60 || height < 60)
        {
            return;
        }

        double x0 = PlotLeft;
        double x1 = width - PlotRight;
        double y0 = PlotTop;
        double y1 = height - PlotBottom;

        var gridBrush = new SolidColorBrush(Color.FromArgb(0x44, 0x20, 0xC8, 0xFF));
        var axisBrush = new SolidColorBrush(Color.FromArgb(0xFF, 0x6F, 0x93, 0xA8));

        // Grid: 6 temperature columns, 4 speed rows.
        for (int i = 0; i <= 6; i++)
        {
            double x = x0 + ((x1 - x0) * i / 6.0);
            AddLine(x, y0, x, y1, gridBrush, 1);
        }

        for (int i = 0; i <= 4; i++)
        {
            double y = y0 + ((y1 - y0) * i / 4.0);
            AddLine(x0, y, x1, y, gridBrush, 1);
        }

        // Axis labels.
        AddLabel(FanCurve.TempMin.ToString("F0") + "°", x0 - 4, y1 + 6, axisBrush);
        AddLabel(FanCurve.TempMax.ToString("F0") + "°", x1 - 22, y1 + 6, axisBrush);
        AddLabel("100%", 6, y0 - 4, axisBrush);
        AddLabel("0%", 14, y1 - 12, axisBrush);

        if (_points.Count == 0)
        {
            return;
        }

        // Filled area under the curve.
        var polygon = new Polygon
        {
            Fill = new LinearGradientBrush
            {
                StartPoint = new Point(0, 0),
                EndPoint = new Point(0, 1),
                GradientStops =
                {
                    new GradientStop { Color = Color.FromArgb(0x55, 0x00, 0xE5, 0xFF), Offset = 0 },
                    new GradientStop { Color = Color.FromArgb(0x08, 0xFF, 0x2B, 0xD6), Offset = 1 }
                }
            },
            IsHitTestVisible = false
        };

        polygon.Points.Add(new Point(x0, y1));
        foreach (CurvePoint point in _points)
        {
            polygon.Points.Add(ToPixel(point, x0, x1, y0, y1));
        }

        polygon.Points.Add(new Point(ToPixel(_points[^1], x0, x1, y0, y1).X, y1));
        PlotCanvas.Children.Add(polygon);

        var polyline = new Polyline
        {
            Stroke = new LinearGradientBrush
            {
                StartPoint = new Point(0, 0),
                EndPoint = new Point(1, 0),
                GradientStops =
                {
                    new GradientStop { Color = Color.FromArgb(0xFF, 0x00, 0xE5, 0xFF), Offset = 0 },
                    new GradientStop { Color = Color.FromArgb(0xFF, 0x2F, 0x8B, 0xFF), Offset = 0.55 },
                    new GradientStop { Color = Color.FromArgb(0xFF, 0xFF, 0x2B, 0xD6), Offset = 1 }
                }
            },
            StrokeThickness = 2,
            IsHitTestVisible = false
        };

        foreach (CurvePoint point in _points)
        {
            polyline.Points.Add(ToPixel(point, x0, x1, y0, y1));
        }

        PlotCanvas.Children.Add(polyline);

        // Live temperature marker.
        if (_currentTemp is double temp && temp >= FanCurve.TempMin && temp <= FanCurve.TempMax)
        {
            double x = x0 + ((temp - FanCurve.TempMin) / (FanCurve.TempMax - FanCurve.TempMin) * (x1 - x0));
            var marker = new Line
            {
                X1 = x,
                X2 = x,
                Y1 = y0,
                Y2 = y1,
                Stroke = new SolidColorBrush(Color.FromArgb(0xCC, 0xFF, 0x2B, 0xD6)),
                StrokeThickness = 1,
                StrokeDashArray = new DoubleCollection { 3, 3 },
                IsHitTestVisible = false
            };

            PlotCanvas.Children.Add(marker);

            var label = new TextBlock
            {
                Text = $"{temp:F1}°",
                FontSize = 10,
                FontFamily = new FontFamily("Bahnschrift"),
                Foreground = new SolidColorBrush(Color.FromArgb(0xFF, 0xFF, 0x2B, 0xD6)),
                IsHitTestVisible = false
            };

            Canvas.SetLeft(label, Math.Clamp(x + 4, x0, x1 - 26));
            Canvas.SetTop(label, y0);
            PlotCanvas.Children.Add(label);
        }

        // Handles.
        for (int i = 0; i < _points.Count; i++)
        {
            Point pixel = ToPixel(_points[i], x0, x1, y0, y1);
            bool active = i == _dragIndex;

            var handle = new Ellipse
            {
                Width = active ? 14 : 11,
                Height = active ? 14 : 11,
                Fill = new SolidColorBrush(Color.FromArgb(0xFF, 0x03, 0x08, 0x12)),
                Stroke = new SolidColorBrush(active
                    ? Color.FromArgb(0xFF, 0xFF, 0x2B, 0xD6)
                    : Color.FromArgb(0xFF, 0x00, 0xE5, 0xFF)),
                StrokeThickness = 2,
                IsHitTestVisible = false
            };

            Canvas.SetLeft(handle, pixel.X - (handle.Width / 2));
            Canvas.SetTop(handle, pixel.Y - (handle.Height / 2));
            PlotCanvas.Children.Add(handle);
        }
    }

    private void AddLine(double x1, double y1, double x2, double y2, Brush stroke, double thickness)
    {
        PlotCanvas.Children.Add(new Line
        {
            X1 = x1,
            Y1 = y1,
            X2 = x2,
            Y2 = y2,
            Stroke = stroke,
            StrokeThickness = thickness,
            IsHitTestVisible = false
        });
    }

    private void AddLabel(string text, double left, double top, Brush brush)
    {
        var label = new TextBlock
        {
            Text = text,
            FontSize = 10,
            FontFamily = new FontFamily("Bahnschrift"),
            Foreground = brush,
            IsHitTestVisible = false
        };

        Canvas.SetLeft(label, left);
        Canvas.SetTop(label, top);
        PlotCanvas.Children.Add(label);
    }

    private static Point ToPixel(CurvePoint point, double x0, double x1, double y0, double y1)
    {
        double tx = (Math.Clamp(point.Temp, FanCurve.TempMin, FanCurve.TempMax) - FanCurve.TempMin)
                    / (FanCurve.TempMax - FanCurve.TempMin);
        double py = 1 - (Math.Clamp(point.Percent, 0, 100) / 100.0);
        return new Point(x0 + (tx * (x1 - x0)), y0 + (py * (y1 - y0)));
    }

    private (double Temp, double Percent) ToData(Point position)
    {
        double width = HostGrid.ActualWidth;
        double height = HostGrid.ActualHeight;
        double x0 = PlotLeft;
        double x1 = width - PlotRight;
        double y0 = PlotTop;
        double y1 = height - PlotBottom;

        double tx = Math.Clamp((position.X - x0) / Math.Max(1, x1 - x0), 0, 1);
        double py = Math.Clamp(1 - ((position.Y - y0) / Math.Max(1, y1 - y0)), 0, 1);

        double temp = FanCurve.TempMin + (tx * (FanCurve.TempMax - FanCurve.TempMin));
        return (Math.Round(temp), Math.Round(py * 100));
    }

    private int HitTest(Point position)
    {
        double width = HostGrid.ActualWidth;
        double height = HostGrid.ActualHeight;
        double x0 = PlotLeft;
        double x1 = width - PlotRight;
        double y0 = PlotTop;
        double y1 = height - PlotBottom;

        int best = -1;
        double bestDistance = 18;

        for (int i = 0; i < _points.Count; i++)
        {
            Point pixel = ToPixel(_points[i], x0, x1, y0, y1);
            double distance = Math.Sqrt(Math.Pow(pixel.X - position.X, 2) + Math.Pow(pixel.Y - position.Y, 2));
            if (distance < bestDistance)
            {
                bestDistance = distance;
                best = i;
            }
        }

        return best;
    }

    private void PlotCanvas_PointerPressed(object sender, PointerRoutedEventArgs e)
    {
        var current = e.GetCurrentPoint(PlotCanvas);
        Point position = current.Position;
        int hit = HitTest(position);

        if (current.Properties.IsRightButtonPressed)
        {
            if (hit >= 0 && _points.Count > 2)
            {
                _points.RemoveAt(hit);
                Normalize();
                Render();
                CurveChanged?.Invoke(this, EventArgs.Empty);
            }

            e.Handled = true;
            return;
        }

        if (hit < 0)
        {
            (double temp, double percent) = ToData(position);
            _points.Add(new CurvePoint(temp, percent));
            Normalize();
            hit = NearestIndex(temp);
            CurveChanged?.Invoke(this, EventArgs.Empty);
        }

        _dragIndex = hit;
        PlotCanvas.CapturePointer(e.Pointer);
        Render();
        e.Handled = true;
    }

    private void PlotCanvas_PointerMoved(object sender, PointerRoutedEventArgs e)
    {
        if (_dragIndex < 0 || _dragIndex >= _points.Count)
        {
            return;
        }

        Point position = e.GetCurrentPoint(PlotCanvas).Position;
        (double temp, double percent) = ToData(position);

        double low = _dragIndex > 0 ? _points[_dragIndex - 1].Temp + 1 : FanCurve.TempMin;
        double high = _dragIndex < _points.Count - 1 ? _points[_dragIndex + 1].Temp - 1 : FanCurve.TempMax;
        if (high < low)
        {
            high = low;
        }

        _points[_dragIndex].Temp = Math.Clamp(temp, low, high);
        _points[_dragIndex].Percent = Math.Clamp(percent, 0, 100);

        Render();
        e.Handled = true;
    }

    private void PlotCanvas_PointerReleased(object sender, PointerRoutedEventArgs e)
    {
        if (_dragIndex < 0)
        {
            return;
        }

        _dragIndex = -1;
        PlotCanvas.ReleasePointerCapture(e.Pointer);
        Render();
        CurveChanged?.Invoke(this, EventArgs.Empty);
        e.Handled = true;
    }

    private void PlotCanvas_PointerExited(object sender, PointerRoutedEventArgs e)
    {
        // Dragging continues while the pointer is captured; nothing to do here.
    }

    private void Normalize()
    {
        _points.Sort((a, b) => a.Temp.CompareTo(b.Temp));

        foreach (CurvePoint point in _points)
        {
            point.Temp = Math.Clamp(point.Temp, FanCurve.TempMin, FanCurve.TempMax);
            point.Percent = Math.Clamp(point.Percent, 0, 100);
        }

        if (_points.Count == 0)
        {
            foreach (CurvePoint point in FanCurve.CreateDefault())
            {
                _points.Add(point);
            }
        }
    }

    private int NearestIndex(double temp)
    {
        int best = 0;
        double bestDelta = double.MaxValue;

        for (int i = 0; i < _points.Count; i++)
        {
            double delta = Math.Abs(_points[i].Temp - temp);
            if (delta < bestDelta)
            {
                bestDelta = delta;
                best = i;
            }
        }

        return best;
    }
}
