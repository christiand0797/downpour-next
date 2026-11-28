namespace Downpour_Desktop.Cooling;

public enum FanMode
{
    Bios,
    Manual,
    Curve
}

public sealed class CurvePoint
{
    public CurvePoint()
    {
    }

    public CurvePoint(double temp, double percent)
    {
        Temp = temp;
        Percent = percent;
    }

    public double Temp { get; set; }

    public double Percent { get; set; }
}

public static class FanCurve
{
    /// <summary>Axis bounds shared by the editor and the interpolation.</summary>
    public const double TempMin = 20;
    public const double TempMax = 110;
    public const double PercentMin = 0;
    public const double PercentMax = 100;

    public static List<CurvePoint> CreateDefault()
    {
        return new List<CurvePoint>
        {
            new(30, 25),
            new(50, 40),
            new(70, 65),
            new(85, 100)
        };
    }

    /// <summary>
    /// Linear interpolation between the surrounding points; the ends are held flat so a curve never
    /// drops to zero outside its own range.
    /// </summary>
    public static double Evaluate(IReadOnlyList<CurvePoint> points, double temp)
    {
        if (points.Count == 0)
        {
            return 50;
        }

        var ordered = points.OrderBy(p => p.Temp).ToList();

        if (temp <= ordered[0].Temp)
        {
            return ordered[0].Percent;
        }

        if (temp >= ordered[^1].Temp)
        {
            return ordered[^1].Percent;
        }

        for (int i = 0; i < ordered.Count - 1; i++)
        {
            CurvePoint a = ordered[i];
            CurvePoint b = ordered[i + 1];

            if (temp >= a.Temp && temp <= b.Temp)
            {
                double span = b.Temp - a.Temp;
                if (span <= 0.0001)
                {
                    return b.Percent;
                }

                double t = (temp - a.Temp) / span;
                return a.Percent + ((b.Percent - a.Percent) * t);
            }
        }

        return ordered[^1].Percent;
    }
}
