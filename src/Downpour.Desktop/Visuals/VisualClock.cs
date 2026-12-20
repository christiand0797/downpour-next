using SkiaSharp;

namespace Downpour_Desktop.Visuals;

/// <summary>
/// The Visuals clock: one hundred styles drawn in the fixed top-centre zone and cycled with the 'C' key. Every
/// style is painted inside a constant low-alpha plate, stays inside its zone, never follows the beat and never
/// flashes the whole frame, so it stays photosafe over any theme. The chosen style is remembered between runs.
/// </summary>
internal static class VisualClock
{
    internal const float CenterX = 480f;
    internal const float CenterY = 54f;
    internal const float HalfWidth = 100f;
    internal const float PlateTop = 17f;
    internal const float PlateHeight = 74f;

    private static readonly SKTypeface DisplayFace =
        SKTypeface.FromFamilyName("Segoe UI Variable Display", SKFontStyle.Bold) ?? SKTypeface.Default;
    private static readonly SKTypeface BodyFace =
        SKTypeface.FromFamilyName("Segoe UI", SKFontStyle.Normal) ?? SKTypeface.Default;
    private static readonly SKTypeface MonoFace =
        SKTypeface.FromFamilyName("Consolas", SKFontStyle.Bold) ?? SKTypeface.Default;

    private static readonly SKFont ClockFont = new(DisplayFace, 34f);
    private static readonly SKFont ClockSmallFont = new(BodyFace, 11f);
    private static readonly SKFont ClockLabelFont = new(BodyFace, 8.5f);
    private static readonly SKFont FlipFont = new(DisplayFace, 19f);
    private static readonly SKFont FlipCompactFont = new(DisplayFace, 13f);
    private static readonly SKFont MonoFlipFont = new(MonoFace, 16f);
    private static readonly SKFont GlyphFont = new(DisplayFace, 12f);
    private static readonly SKFont RomanFaceFont = new(DisplayFace, 7f);
    private static readonly SKFont RomanFont = new(DisplayFace, 13f);
    private static readonly SKFont MonoClockFont = new(MonoFace, 30f);
    private static readonly SKFont MonoTinyFont = new(MonoFace, 9f);
    private static readonly SKFont WordFont = new(DisplayFace, 12.5f);
    private static readonly SKFont HexFont = new(MonoFace, 22f);
    private static readonly SKFont StackFont = new(DisplayFace, 17f);

    private enum Kind
    {
        Digital, Analog, Nixie, SciFi, Steampunk, Flip, Binary, Matrix,
        Segment, Dot, Roman, Orbit, Bars, Word, Morse, Hex, Sundial, Gauges, Compass, Ring, Stack, Neon,
    }

    private readonly record struct StyleDef(string Name, Kind Kind, int Variant);

    private static readonly StyleDef[] Styles =
    {
        new("Digital", Kind.Digital, 0),
        new("Analog", Kind.Analog, 0),
        new("Nixie", Kind.Nixie, 0),
        new("Sci-Fi", Kind.SciFi, 0),
        new("Steampunk", Kind.Steampunk, 0),
        new("Flip", Kind.Flip, 0),
        new("Binary", Kind.Binary, 0),
        new("Matrix", Kind.Matrix, 0),
        new("Digital Mono", Kind.Digital, 1),
        new("Digital Wire", Kind.Digital, 2),
        new("Digital Halo", Kind.Digital, 3),
        new("Digital Glow", Kind.Digital, 4),
        new("Digital Rule", Kind.Digital, 5),
        new("Analog Roman", Kind.Analog, 1),
        new("Analog Minimal", Kind.Analog, 2),
        new("Analog Crosshair", Kind.Analog, 3),
        new("Analog Twin", Kind.Analog, 4),
        new("Analog Compass", Kind.Analog, 5),
        new("Nixie Cyan", Kind.Nixie, 1),
        new("Nixie Rose", Kind.Nixie, 2),
        new("Nixie Mint", Kind.Nixie, 3),
        new("Nixie Violet", Kind.Nixie, 4),
        new("Nixie Ice", Kind.Nixie, 5),
        new("HUD Grid", Kind.SciFi, 1),
        new("HUD Beam", Kind.SciFi, 2),
        new("HUD Holo", Kind.SciFi, 3),
        new("HUD Reactor", Kind.SciFi, 4),
        new("HUD Vector", Kind.SciFi, 5),
        new("Brass Gauge", Kind.Steampunk, 1),
        new("Copper", Kind.Steampunk, 2),
        new("Patina", Kind.Steampunk, 3),
        new("Clockwork", Kind.Steampunk, 4),
        new("Iron", Kind.Steampunk, 5),
        new("Flip Compact", Kind.Flip, 1),
        new("Flip Wide", Kind.Flip, 2),
        new("Flip Board", Kind.Flip, 3),
        new("Flip Ticket", Kind.Flip, 4),
        new("Flip Rail", Kind.Flip, 5),
        new("Binary Column", Kind.Binary, 1),
        new("Binary Ring", Kind.Binary, 2),
        new("Binary Hex", Kind.Binary, 3),
        new("Binary Low", Kind.Binary, 4),
        new("Matrix Glyph", Kind.Matrix, 1),
        new("Matrix Stream", Kind.Matrix, 2),
        new("Matrix Static", Kind.Matrix, 3),
        new("Matrix Neon", Kind.Matrix, 4),
        new("Segment", Kind.Segment, 0),
        new("Segment Mint", Kind.Segment, 1),
        new("Segment Ice", Kind.Segment, 2),
        new("Segment Rose", Kind.Segment, 3),
        new("Dot Matrix", Kind.Dot, 0),
        new("Dot Amber", Kind.Dot, 1),
        new("Dot Cyan", Kind.Dot, 2),
        new("Dot Violet", Kind.Dot, 3),
        new("Roman", Kind.Roman, 0),
        new("Roman Gold", Kind.Roman, 1),
        new("Roman Ink", Kind.Roman, 2),
        new("Roman Wide", Kind.Roman, 3),
        new("Orbit", Kind.Orbit, 0),
        new("Orbit Dual", Kind.Orbit, 1),
        new("Orbit Comet", Kind.Orbit, 2),
        new("Orbit Steel", Kind.Orbit, 3),
        new("Bars", Kind.Bars, 0),
        new("Bars Flow", Kind.Bars, 1),
        new("Bars Split", Kind.Bars, 2),
        new("Bars Neon", Kind.Bars, 3),
        new("Word", Kind.Word, 0),
        new("Word Box", Kind.Word, 1),
        new("Word Amber", Kind.Word, 2),
        new("Word Stack", Kind.Word, 3),
        new("Morse", Kind.Morse, 0),
        new("Morse Flash", Kind.Morse, 1),
        new("Morse Amber", Kind.Morse, 2),
        new("Morse Green", Kind.Morse, 3),
        new("Hex", Kind.Hex, 0),
        new("Hex Stack", Kind.Hex, 1),
        new("Hex Amber", Kind.Hex, 2),
        new("Hex Mono", Kind.Hex, 3),
        new("Sundial", Kind.Sundial, 0),
        new("Sundial Brass", Kind.Sundial, 1),
        new("Sundial Shadow", Kind.Sundial, 2),
        new("Sundial Rose", Kind.Sundial, 3),
        new("Gauges", Kind.Gauges, 0),
        new("Gauges Ring", Kind.Gauges, 1),
        new("Gauges Line", Kind.Gauges, 2),
        new("Gauges Bold", Kind.Gauges, 3),
        new("Compass", Kind.Compass, 0),
        new("Compass Rose", Kind.Compass, 1),
        new("Compass Gold", Kind.Compass, 2),
        new("Compass Split", Kind.Compass, 3),
        new("Ring", Kind.Ring, 0),
        new("Ring Dual", Kind.Ring, 1),
        new("Ring Ticks", Kind.Ring, 2),
        new("Ring Quiet", Kind.Ring, 3),
        new("Stack", Kind.Stack, 0),
        new("Stack Wide", Kind.Stack, 1),
        new("Neon", Kind.Neon, 0),
        new("Neon Cyan", Kind.Neon, 1),
        new("Neon Pink", Kind.Neon, 2),
        new("Neon Broken", Kind.Neon, 3),
    };

    /// <summary>Every clock style name, in the order the 'C' key cycles them.</summary>
    internal static readonly string[] StyleNames = BuildNames();

    private static string[] BuildNames()
    {
        var names = new string[Styles.Length];
        for (int i = 0; i < Styles.Length; i++) names[i] = Styles[i].Name;
        return names;
    }

    private static int _style;

    /// <summary>The clock style index; the setter keeps a stored preference inside the catalogue.</summary>
    internal static int Style
    {
        get => _style;
        set => _style = Math.Clamp(value, 0, Styles.Length - 1);
    }

    internal static void Cycle() => Style = (_style + 1) % Styles.Length;

    private static int _second = -1;
    private static string _time = "00:00:00";
    private static string _date = "";
    private static string _dateShort = "";

    /// <summary>
    /// Formats the clock strings once per second instead of once per frame. The show redraws at 60 fps, so this
    /// removes three string allocations and three clock reads from the drawn style on every frame.
    /// </summary>
    private static void UpdateText(DateTime now)
    {
        if (now.Second == _second) return;
        _second = now.Second;
        _time = now.ToString("HH:mm:ss");
        _date = now.ToString("ddd  dd MMM yyyy");
        _dateShort = now.ToString("ddd dd MMM");
    }

    /// <summary>Draws the picked style on the clock's constant plate.</summary>
    internal static void Draw(SKCanvas canvas, SKColor accent, DateTime now)
    {
        UpdateText(now);
        DrawPlate(canvas, accent);
        var style = Styles[_style];
        switch (style.Kind)
        {
            case Kind.Digital: DrawDigital(canvas, accent, style.Variant); break;
            case Kind.Analog: DrawAnalog(canvas, accent, style.Variant, now); break;
            case Kind.Nixie: DrawNixie(canvas, accent, style.Variant); break;
            case Kind.SciFi: DrawSciFi(canvas, accent, style.Variant, now); break;
            case Kind.Steampunk: DrawSteampunk(canvas, accent, style.Variant, now); break;
            case Kind.Flip: DrawFlip(canvas, accent, style.Variant, now); break;
            case Kind.Binary: DrawBinary(canvas, accent, style.Variant, now); break;
            case Kind.Matrix: DrawMatrix(canvas, accent, style.Variant, now); break;
            case Kind.Segment: DrawSegmentClock(canvas, accent, style.Variant, now); break;
            case Kind.Dot: DrawDotClock(canvas, style.Variant); break;
            case Kind.Roman: DrawRomanClock(canvas, accent, style.Variant, now); break;
            case Kind.Orbit: DrawOrbit(canvas, accent, style.Variant, now); break;
            case Kind.Bars: DrawBars(canvas, accent, style.Variant, now); break;
            case Kind.Word: DrawWordClock(canvas, accent, style.Variant, now); break;
            case Kind.Morse: DrawMorse(canvas, accent, style.Variant, now); break;
            case Kind.Hex: DrawHexClock(canvas, accent, style.Variant, now); break;
            case Kind.Sundial: DrawSundial(canvas, accent, style.Variant, now); break;
            case Kind.Gauges: DrawGauges(canvas, accent, style.Variant, now); break;
            case Kind.Compass: DrawCompassClock(canvas, accent, style.Variant, now); break;
            case Kind.Ring: DrawRing(canvas, accent, style.Variant, now); break;
            case Kind.Stack: DrawStack(canvas, accent, style.Variant); break;
            default: DrawNeon(canvas, accent, style.Variant, now); break;
        }
    }

    /// <summary>
    /// The clock's constant backing plate. It never follows the beat and never changes alpha, so the numerals stay
    /// legible over a bright theme without any whole-frame flash.
    /// </summary>
    private static void DrawPlate(SKCanvas canvas, SKColor accent)
    {
        var plate = SKRect.Create(
            CenterX - HalfWidth - 8f, PlateTop,
            (HalfWidth + 8f) * 2f, PlateHeight);
        using (var back = new SKPaint { IsAntialias = true, Color = new SKColor(4, 6, 14, 150) })
            canvas.DrawRoundRect(plate, 8f, 8f, back);
        using (var edge = new SKPaint
               {
                   IsAntialias = true,
                   Style = SKPaintStyle.Stroke,
                   StrokeWidth = 1f,
                   Color = accent.WithAlpha(70),
               })
            canvas.DrawRoundRect(plate, 8f, 8f, edge);
    }

    // ---- Digital family: one time readout, six treatments.
    private static void DrawDigital(SKCanvas canvas, SKColor accent, int variant)
    {
        float cx = CenterX;
        float cy = CenterY;
        string text = _time;
        switch (variant)
        {
            case 1:
            {
                using var paint = new SKPaint { IsAntialias = true, Color = new SKColor(226, 236, 255, 236) };
                canvas.DrawText(text, cx, cy + 11, SKTextAlign.Center, MonoClockFont, paint);
                paint.Color = accent.WithAlpha(190);
                canvas.DrawText(_dateShort, cx, cy + 27, SKTextAlign.Center, MonoTinyFont, paint);
                break;
            }
            case 2:
            {
                using var wire = new SKPaint
                {
                    IsAntialias = true,
                    Style = SKPaintStyle.Stroke,
                    StrokeWidth = 1.1f,
                    Color = new SKColor(236, 244, 255, 228),
                };
                canvas.DrawText(text, cx, cy + 12, SKTextAlign.Center, ClockFont, wire);
                using var small = new SKPaint { IsAntialias = true, Color = new SKColor(150, 167, 205, 200) };
                canvas.DrawText(_date, cx, cy + 27, SKTextAlign.Center, ClockSmallFont, small);
                break;
            }
            case 3:
            {
                using var glow = new SKPaint
                {
                    IsAntialias = true,
                    Color = accent.WithAlpha(70),
                    MaskFilter = SKMaskFilter.CreateBlur(SKBlurStyle.Normal, 10f),
                };
                canvas.DrawText(text, cx, cy + 12, SKTextAlign.Center, ClockFont, glow);
                using var paint = new SKPaint { IsAntialias = true, Color = new SKColor(240, 246, 255, 250) };
                canvas.DrawText(text, cx, cy + 12, SKTextAlign.Center, ClockFont, paint);
                paint.Color = new SKColor(150, 167, 205, 205);
                canvas.DrawText(_date, cx, cy + 27, SKTextAlign.Center, ClockSmallFont, paint);
                break;
            }
            case 4:
            {
                using var glow = new SKPaint
                {
                    IsAntialias = true,
                    Color = accent.WithAlpha(90),
                    MaskFilter = SKMaskFilter.CreateBlur(SKBlurStyle.Normal, 7f),
                };
                canvas.DrawText(text, cx, cy + 11, SKTextAlign.Center, ClockFont, glow);
                using var paint = new SKPaint { IsAntialias = true, Color = accent.WithAlpha(240) };
                canvas.DrawText(text, cx, cy + 11, SKTextAlign.Center, ClockFont, paint);
                break;
            }
            case 5:
            {
                using var paint = new SKPaint { IsAntialias = true, Color = new SKColor(238, 244, 255, 245) };
                canvas.DrawText(text, cx, cy + 10, SKTextAlign.Center, ClockFont, paint);
                using var rule = new SKPaint
                {
                    IsAntialias = true,
                    Style = SKPaintStyle.Stroke,
                    StrokeWidth = 1.2f,
                    Color = accent.WithAlpha(190),
                };
                canvas.DrawLine(cx - 54f, cy + 19, cx - 27f, cy + 19, rule);
                canvas.DrawLine(cx + 27f, cy + 19, cx + 54f, cy + 19, rule);
                paint.Color = new SKColor(150, 167, 205, 210);
                canvas.DrawText(_dateShort, cx, cy + 23, SKTextAlign.Center, ClockSmallFont, paint);
                break;
            }
            default:
            {
                using var glow = new SKPaint { IsAntialias = true, Color = accent.WithAlpha(40) };
                canvas.DrawText(text, cx, cy + 12, SKTextAlign.Center, ClockFont, glow);
                using var paint = new SKPaint { IsAntialias = true, Color = new SKColor(238, 244, 255, 245) };
                canvas.DrawText(text, cx, cy + 12, SKTextAlign.Center, ClockFont, paint);
                paint.Color = new SKColor(150, 167, 205, 200);
                canvas.DrawText(_date, cx, cy + 27, SKTextAlign.Center, ClockSmallFont, paint);
                break;
            }
        }
    }

    // ---- Analog family: one dial, six faces.
    private static void DrawAnalog(SKCanvas canvas, SKColor accent, int variant, DateTime now)
    {
        float cx = CenterX;
        float cy = CenterY;
        float sec = now.Second + now.Millisecond / 1000f;
        float min = now.Minute + sec / 60f;
        float hr = (now.Hour % 12) + min / 60f;

        switch (variant)
        {
            case 1:
            {
                const float r = 28.5f;
                DrawDialRing(canvas, cx, cy, r, accent.WithAlpha(170));
                using var numeral = new SKPaint { IsAntialias = true, Color = new SKColor(226, 234, 250, 215) };
                for (int i = 1; i <= 12; i++)
                {
                    float a = i / 12f * MathF.PI * 2f - MathF.PI / 2f;
                    canvas.DrawText(RomanNumbers[i], cx + MathF.Cos(a) * 21f, cy + MathF.Sin(a) * 21f + 2.4f,
                        SKTextAlign.Center, RomanFaceFont, numeral);
                }
                DrawClockHands(canvas, cx, cy, r, accent, sec, min, hr);
                break;
            }
            case 2:
            {
                const float r = 29f;
                DrawDialRing(canvas, cx, cy, r, accent.WithAlpha(120));
                using var dot = new SKPaint { IsAntialias = true, Color = new SKColor(226, 234, 250, 200) };
                for (int i = 0; i < 4; i++)
                {
                    float a = i / 4f * MathF.PI * 2f - MathF.PI / 2f;
                    canvas.DrawCircle(cx + MathF.Cos(a) * (r - 4f), cy + MathF.Sin(a) * (r - 4f), 1.4f, dot);
                }
                DrawClockHands(canvas, cx, cy, r * 0.68f, accent, sec, min, hr);
                break;
            }
            case 3:
            {
                using var line = new SKPaint
                {
                    IsAntialias = true,
                    Style = SKPaintStyle.Stroke,
                    StrokeWidth = 0.8f,
                    Color = accent.WithAlpha(110),
                };
                canvas.DrawLine(cx - 30, cy, cx + 30, cy, line);
                canvas.DrawLine(cx, cy - 30, cx, cy + 30, line);
                using var tick = new SKPaint
                {
                    IsAntialias = true,
                    Style = SKPaintStyle.Stroke,
                    StrokeWidth = 1.4f,
                    StrokeCap = SKStrokeCap.Round,
                    Color = new SKColor(200, 210, 240, 190),
                };
                for (int i = 0; i < 12; i++)
                {
                    float a = i / 12f * MathF.PI * 2f - MathF.PI / 2f;
                    canvas.DrawLine(cx + MathF.Cos(a) * 28f, cy + MathF.Sin(a) * 28f,
                        cx + MathF.Cos(a) * 31f, cy + MathF.Sin(a) * 31f, tick);
                }
                DrawClockHands(canvas, cx, cy, 24f, accent, sec, min, hr);
                break;
            }
            case 4:
            {
                DrawDialRing(canvas, cx - 33f, cy, 17f, accent.WithAlpha(160));
                DrawDialRing(canvas, cx + 33f, cy, 17f, accent.WithAlpha(160));
                using var hands = new SKPaint
                {
                    IsAntialias = true,
                    Style = SKPaintStyle.Stroke,
                    StrokeCap = SKStrokeCap.Round,
                };
                float hAngle = hr / 12f * MathF.PI * 2f - MathF.PI / 2f;
                float mAngle = min / 60f * MathF.PI * 2f - MathF.PI / 2f;
                float sAngle = sec / 60f * MathF.PI * 2f - MathF.PI / 2f;
                hands.StrokeWidth = 2f;
                hands.Color = new SKColor(232, 240, 255, 220);
                canvas.DrawLine(cx - 33f, cy, cx - 33f + MathF.Cos(hAngle) * 9f, cy + MathF.Sin(hAngle) * 9f, hands);
                hands.StrokeWidth = 1.4f;
                hands.Color = accent.WithAlpha(220);
                canvas.DrawLine(cx - 33f, cy, cx - 33f + MathF.Cos(mAngle) * 13f, cy + MathF.Sin(mAngle) * 13f, hands);
                hands.StrokeWidth = 1f;
                hands.Color = new SKColor(255, 120, 140, 220);
                canvas.DrawLine(cx + 33f, cy, cx + 33f + MathF.Cos(sAngle) * 15f, cy + MathF.Sin(sAngle) * 15f, hands);
                using var label = new SKPaint { IsAntialias = true, Color = new SKColor(150, 167, 205, 190) };
                canvas.DrawText("H M", cx - 33f, cy + 25f, SKTextAlign.Center, ClockLabelFont, label);
                canvas.DrawText("SS", cx + 33f, cy + 25f, SKTextAlign.Center, ClockLabelFont, label);
                break;
            }
            case 5:
            {
                const float r = 29f;
                DrawDialRing(canvas, cx, cy, r, accent.WithAlpha(150));
                using var point = new SKPaint
                {
                    IsAntialias = true,
                    Style = SKPaintStyle.Stroke,
                    StrokeWidth = 1.2f,
                    StrokeCap = SKStrokeCap.Round,
                    Color = new SKColor(214, 224, 248, 200),
                };
                for (int i = 0; i < 8; i++)
                {
                    float a = i / 8f * MathF.PI * 2f - MathF.PI / 2f;
                    float inner = i % 2 == 0 ? r - 7f : r - 4f;
                    canvas.DrawLine(cx + MathF.Cos(a) * inner, cy + MathF.Sin(a) * inner,
                        cx + MathF.Cos(a) * r, cy + MathF.Sin(a) * r, point);
                }
                using var letter = new SKPaint { IsAntialias = true, Color = accent.WithAlpha(215) };
                canvas.DrawText("N", cx, cy - r + 12f, SKTextAlign.Center, RomanFaceFont, letter);
                canvas.DrawText("S", cx, cy + r + 2f, SKTextAlign.Center, RomanFaceFont, letter);
                canvas.DrawText("W", cx - r + 4f, cy + 2.5f, SKTextAlign.Center, RomanFaceFont, letter);
                canvas.DrawText("E", cx + r - 4f, cy + 2.5f, SKTextAlign.Center, RomanFaceFont, letter);
                DrawClockHands(canvas, cx, cy, r * 0.7f, accent, sec, min, hr);
                break;
            }
            default:
            {
                const float r = 29f;
                DrawDialRing(canvas, cx, cy, r, accent.WithAlpha(180));
                using (var fill = new SKPaint { IsAntialias = true, Color = new SKColor(3, 4, 10, 180) })
                    canvas.DrawCircle(cx, cy, r - 1.6f, fill);
                using (var tick = new SKPaint
                       {
                           IsAntialias = true,
                           Style = SKPaintStyle.Stroke,
                           StrokeWidth = 1.2f,
                           Color = new SKColor(200, 210, 240, 180),
                           StrokeCap = SKStrokeCap.Round,
                       })
                {
                    for (int i = 0; i < 12; i++)
                    {
                        float a = i / 12f * MathF.PI * 2f - MathF.PI / 2f;
                        float inner = i % 3 == 0 ? r - 5f : r - 3f;
                        canvas.DrawLine(cx + MathF.Cos(a) * inner, cy + MathF.Sin(a) * inner,
                            cx + MathF.Cos(a) * (r - 1f), cy + MathF.Sin(a) * (r - 1f), tick);
                    }
                }
                DrawClockHands(canvas, cx, cy, r, accent, sec, min, hr);
                break;
            }
        }
    }

    private static void DrawDialRing(SKCanvas canvas, float cx, float cy, float r, SKColor color)
    {
        using var ring = new SKPaint
        {
            IsAntialias = true,
            Style = SKPaintStyle.Stroke,
            StrokeWidth = 1.4f,
            Color = color,
        };
        canvas.DrawCircle(cx, cy, r, ring);
    }

    private static void DrawClockHands(SKCanvas canvas, float cx, float cy, float length, SKColor accent, float sec, float min, float hr)
    {
        float aHr = hr / 12f * MathF.PI * 2f - MathF.PI / 2f;
        float aMin = min / 60f * MathF.PI * 2f - MathF.PI / 2f;
        float aSec = sec / 60f * MathF.PI * 2f - MathF.PI / 2f;
        using var paint = new SKPaint
        {
            IsAntialias = true,
            Style = SKPaintStyle.Stroke,
            StrokeCap = SKStrokeCap.Round,
        };
        paint.StrokeWidth = 2.3f;
        paint.Color = new SKColor(238, 244, 255, 230);
        canvas.DrawLine(cx, cy, cx + MathF.Cos(aHr) * length * 0.55f, cy + MathF.Sin(aHr) * length * 0.55f, paint);
        paint.StrokeWidth = 1.5f;
        paint.Color = accent.WithAlpha(225);
        canvas.DrawLine(cx, cy, cx + MathF.Cos(aMin) * length * 0.8f, cy + MathF.Sin(aMin) * length * 0.8f, paint);
        paint.StrokeWidth = 0.9f;
        paint.Color = new SKColor(255, 120, 140, 215);
        canvas.DrawLine(cx, cy, cx + MathF.Cos(aSec) * length, cy + MathF.Sin(aSec) * length, paint);
        paint.Style = SKPaintStyle.Fill;
        paint.Color = accent.WithAlpha(230);
        canvas.DrawCircle(cx, cy, 2f, paint);
    }

    /// <summary>Roman numerals for the analog faces and the Roman styles, built once for 0 to 59.</summary>
    private static readonly string[] RomanNumbers = BuildRomanNumbers();

    private static string[] BuildRomanNumbers()
    {
        string[] ones = { "", "I", "II", "III", "IV", "V", "VI", "VII", "VIII", "IX" };
        string[] tens = { "", "X", "XX", "XXX", "XL", "L" };
        var all = new string[60];
        for (int n = 0; n < 60; n++)
        {
            int t = n / 10;
            all[n] = tens[t] + ones[n % 10];
        }
        return all;
    }

    // ---- Nixie family: glowing glass tubes, one gas per style.
    private static readonly (SKColor Digit, SKColor Glow, SKColor Back)[] NixiePalettes =
    {
        (new SKColor(255, 170, 70, 245), new SKColor(255, 150, 60, 255), new SKColor(40, 22, 10, 200)),
        (new SKColor(120, 230, 255, 245), new SKColor(90, 200, 255, 255), new SKColor(10, 26, 36, 200)),
        (new SKColor(255, 150, 185, 245), new SKColor(255, 110, 160, 255), new SKColor(38, 14, 24, 200)),
        (new SKColor(150, 255, 200, 245), new SKColor(90, 245, 165, 255), new SKColor(10, 30, 22, 200)),
        (new SKColor(200, 170, 255, 245), new SKColor(170, 130, 255, 255), new SKColor(22, 16, 40, 200)),
        (new SKColor(225, 242, 255, 245), new SKColor(180, 220, 255, 255), new SKColor(16, 24, 34, 200)),
    };

    private static void DrawNixie(SKCanvas canvas, SKColor accent, int variant)
    {
        string text = _time;
        float cx = CenterX;
        float cy = CenterY;
        var (digitColor, glowColor, backColor) = NixiePalettes[variant];
        float x = cx - 6 * 9f;
        using var glowPaint = new SKPaint
        {
            IsAntialias = true,
            Color = glowColor.WithAlpha(90),
            MaskFilter = SKMaskFilter.CreateBlur(SKBlurStyle.Normal, 6f),
        };
        using var digitPaint = new SKPaint { IsAntialias = true, Color = digitColor };
        using var backPaint = new SKPaint { IsAntialias = true, Style = SKPaintStyle.Fill, Color = backColor };
        using var dotPaint = new SKPaint { IsAntialias = true, Color = glowColor.WithAlpha(220) };
        for (int i = 0; i < text.Length; i++)
        {
            char c = text[i];
            if (c == ':')
            {
                canvas.DrawCircle(x + 3f, cy - 4f, 1.5f, dotPaint);
                canvas.DrawCircle(x + 3f, cy + 6f, 1.5f, dotPaint);
                x += 6f;
                continue;
            }
            // tube backing
            canvas.DrawRoundRect(SKRect.Create(x, cy - 16, 16, 24), 3, 3, backPaint);
            canvas.DrawText(c.ToString(), x + 8, cy + 2, SKTextAlign.Center, ClockFont, glowPaint);
            canvas.DrawText(c.ToString(), x + 8, cy + 2, SKTextAlign.Center, ClockFont, digitPaint);
            x += 16f;
        }
        using var small = new SKPaint { IsAntialias = true, Color = glowColor.WithAlpha(160) };
        canvas.DrawText("NIXIE", cx, cy + 26, SKTextAlign.Center, ClockSmallFont, small);
    }

    // ---- Sci-Fi family: the HUD readout, six instruments.
    private static void DrawSciFi(SKCanvas canvas, SKColor accent, int variant, DateTime now)
    {
        string text = _time;
        float cx = CenterX;
        float cy = CenterY;
        float width = ClockFont.MeasureText(text) + 24f;
        var rect = SKRect.Create(cx - width * 0.5f, cy - 20, width, 34);
        switch (variant)
        {
            case 1:
            {
                using var grid = new SKPaint
                {
                    IsAntialias = true,
                    Style = SKPaintStyle.Stroke,
                    StrokeWidth = 0.7f,
                    Color = accent.WithAlpha(26),
                };
                canvas.Save();
                canvas.ClipRect(SKRect.Create(CenterX - HalfWidth, PlateTop, HalfWidth * 2f, PlateHeight));
                for (float gx = CenterX - HalfWidth + 18f; gx < CenterX + HalfWidth; gx += 18f)
                    canvas.DrawLine(gx, PlateTop, gx, PlateTop + PlateHeight, grid);
                for (float gy = PlateTop + 12f; gy < PlateTop + PlateHeight; gy += 12f)
                    canvas.DrawLine(CenterX - HalfWidth, gy, CenterX + HalfWidth, gy, grid);
                canvas.Restore();
                using var paint = new SKPaint { IsAntialias = true, Color = accent.WithAlpha(240) };
                canvas.DrawText(text, cx, cy + 4, SKTextAlign.Center, ClockFont, paint);
                paint.Color = new SKColor(130, 200, 245, 195);
                canvas.DrawText(_dateShort, cx, cy + 22, SKTextAlign.Center, ClockSmallFont, paint);
                break;
            }
            case 2:
            {
                float beamY = PlateTop + (float)(now.Second + now.Millisecond / 1000.0) / 60f * PlateHeight;
                using (var beam = new SKPaint
                       {
                           IsAntialias = true,
                           Style = SKPaintStyle.Stroke,
                           StrokeWidth = 1.6f,
                           Color = accent.WithAlpha(150),
                       })
                    canvas.DrawLine(CenterX - HalfWidth, beamY, CenterX + HalfWidth, beamY, beam);
                using var back = new SKPaint { IsAntialias = true, Color = new SKColor(8, 14, 30, 200) };
                canvas.DrawRoundRect(rect, 4, 4, back);
                using var border = new SKPaint
                {
                    IsAntialias = true,
                    Style = SKPaintStyle.Stroke,
                    StrokeWidth = 1.2f,
                    Color = accent.WithAlpha(220),
                };
                canvas.DrawRoundRect(rect, 4, 4, border);
                using var paint = new SKPaint { IsAntialias = true, Color = accent.WithAlpha(245) };
                canvas.DrawText(text, cx, cy + 4, SKTextAlign.Center, ClockFont, paint);
                break;
            }
            case 3:
            {
                using var cyan = new SKPaint { IsAntialias = true, Color = new SKColor(70, 220, 245, 120) };
                using var magenta = new SKPaint { IsAntialias = true, Color = new SKColor(255, 90, 210, 120) };
                using var core = new SKPaint { IsAntialias = true, Color = new SKColor(238, 248, 255, 235) };
                canvas.DrawText(text, cx - 1.6f, cy + 4, SKTextAlign.Center, ClockFont, cyan);
                canvas.DrawText(text, cx + 1.6f, cy + 4, SKTextAlign.Center, ClockFont, magenta);
                canvas.DrawText(text, cx, cy + 4, SKTextAlign.Center, ClockFont, core);
                break;
            }
            case 4:
            {
                using var bracket = new SKPaint
                {
                    IsAntialias = true,
                    Style = SKPaintStyle.Stroke,
                    StrokeWidth = 1.4f,
                    StrokeCap = SKStrokeCap.Round,
                    Color = accent.WithAlpha(210),
                };
                float left = rect.Left - 4f;
                float right = rect.Right + 4f;
                float top = rect.Top - 5f;
                float bottom = rect.Bottom + 5f;
                const float arm = 9f;
                canvas.DrawLine(left, top, left + arm, top, bracket);
                canvas.DrawLine(left, top, left, top + arm, bracket);
                canvas.DrawLine(right, top, right - arm, top, bracket);
                canvas.DrawLine(right, top, right, top + arm, bracket);
                canvas.DrawLine(left, bottom, left + arm, bottom, bracket);
                canvas.DrawLine(left, bottom, left, bottom - arm, bracket);
                canvas.DrawLine(right, bottom, right - arm, bottom, bracket);
                canvas.DrawLine(right, bottom, right, bottom - arm, bracket);
                using var paint = new SKPaint { IsAntialias = true, Color = accent.WithAlpha(245) };
                canvas.DrawText(text, cx, cy + 4, SKTextAlign.Center, ClockFont, paint);
                paint.Color = new SKColor(120, 200, 255, 185);
                canvas.DrawText(_dateShort, cx, cy + 22, SKTextAlign.Center, ClockSmallFont, paint);
                break;
            }
            case 5:
            {
                using var tick = new SKPaint
                {
                    IsAntialias = true,
                    Style = SKPaintStyle.Stroke,
                    StrokeWidth = 1.1f,
                    Color = accent.WithAlpha(120),
                };
                canvas.DrawLine(rect.Left - 10f, rect.Top - 8f, rect.Left - 2f, rect.Top, tick);
                canvas.DrawLine(rect.Left - 10f, rect.Bottom + 8f, rect.Left - 2f, rect.Bottom, tick);
                canvas.DrawLine(rect.Right + 10f, rect.Top - 8f, rect.Right + 2f, rect.Top, tick);
                canvas.DrawLine(rect.Right + 10f, rect.Bottom + 8f, rect.Right + 2f, rect.Bottom, tick);
                using var paint = new SKPaint { IsAntialias = true, Color = new SKColor(236, 246, 255, 240) };
                canvas.DrawText(text, cx, cy + 4, SKTextAlign.Center, ClockFont, paint);
                paint.Color = accent.WithAlpha(190);
                canvas.DrawText(_dateShort, cx, cy + 22, SKTextAlign.Center, ClockSmallFont, paint);
                break;
            }
            default:
            {
                using var back = new SKPaint { IsAntialias = true, Style = SKPaintStyle.Fill, Color = new SKColor(8, 14, 30, 200) };
                canvas.DrawRoundRect(rect, 4, 4, back);
                using var border = new SKPaint
                {
                    IsAntialias = true,
                    Style = SKPaintStyle.Stroke,
                    StrokeWidth = 1.2f,
                    Color = accent.WithAlpha(200),
                };
                canvas.DrawRoundRect(rect, 4, 4, border);
                using var glow = new SKPaint
                {
                    IsAntialias = true,
                    Color = accent.WithAlpha(70),
                    MaskFilter = SKMaskFilter.CreateBlur(SKBlurStyle.Normal, 4f),
                };
                canvas.DrawText(text, cx, cy + 4, SKTextAlign.Center, ClockFont, glow);
                using var paint = new SKPaint { IsAntialias = true, Color = accent.WithAlpha(245) };
                canvas.DrawText(text, cx, cy + 4, SKTextAlign.Center, ClockFont, paint);
                paint.Color = new SKColor(120, 200, 255, 180);
                canvas.DrawText("SCI-FI  ·  " + _dateShort, cx, cy + 26, SKTextAlign.Center, ClockSmallFont, paint);
                break;
            }
        }
    }

    // ---- Steampunk family: brass, copper, patina and iron plates.
    private static readonly (SKColor Metal, SKColor Dark, SKColor Plate)[] BrassPalettes =
    {
        (new SKColor(216, 168, 96, 236), new SKColor(70, 42, 16, 210), new SKColor(34, 22, 12, 226)),
        (new SKColor(224, 146, 92, 236), new SKColor(84, 40, 20, 210), new SKColor(40, 22, 14, 226)),
        (new SKColor(126, 196, 168, 230), new SKColor(28, 66, 54, 210), new SKColor(16, 34, 28, 226)),
        (new SKColor(196, 214, 230, 230), new SKColor(46, 56, 70, 210), new SKColor(20, 26, 34, 226)),
    };

    private static void DrawSteampunk(SKCanvas canvas, SKColor accent, int variant, DateTime now)
    {
        string text = _time;
        float cx = CenterX;
        float cy = CenterY;
        int palette = variant switch { 2 => 1, 3 => 2, 5 => 3, _ => 0 };
        var (metal, dark, plateColor) = BrassPalettes[palette];
        const float height = 36f;
        float width = ClockFont.MeasureText(text) + 44f;
        var frame = SKRect.Create(cx - width * 0.5f, cy - height * 0.5f + 2f, width, height);

        if (variant == 0 || variant == 4)
        {
            using var teeth = new SKPaint
            {
                IsAntialias = true,
                Style = SKPaintStyle.Stroke,
                StrokeWidth = 2.2f,
                StrokeCap = SKStrokeCap.Round,
                Color = metal.WithAlpha(190),
            };
            float rx = width * 0.5f - 2f;
            float ry = height * 0.5f - 2f;
            float spin = now.Second / 60f * 0.10f;
            for (int i = 0; i < 40; i++)
            {
                float a = i / 40f * MathF.PI * 2f + spin;
                canvas.DrawLine(
                    frame.MidX + MathF.Cos(a) * rx, frame.MidY + MathF.Sin(a) * ry,
                    frame.MidX + MathF.Cos(a) * (rx + 3.4f), frame.MidY + MathF.Sin(a) * (ry + 3.4f), teeth);
            }
        }

        using (var plate = new SKPaint { IsAntialias = true, Color = plateColor })
            canvas.DrawRoundRect(frame, 8f, 8f, plate);
        using (var rim = new SKPaint { IsAntialias = true, Style = SKPaintStyle.Stroke, StrokeWidth = 1.6f, Color = metal })
            canvas.DrawRoundRect(frame, 8f, 8f, rim);
        using (var inner = new SKPaint { IsAntialias = true, Style = SKPaintStyle.Stroke, StrokeWidth = 0.9f, Color = dark })
            canvas.DrawRoundRect(
                SKRect.Create(frame.Left + 3.6f, frame.Top + 3.6f, frame.Width - 7.2f, frame.Height - 7.2f),
                6f, 6f, inner);

        switch (variant)
        {
            case 1:
            {
                using var arc = new SKPaint
                {
                    IsAntialias = true,
                    Style = SKPaintStyle.Stroke,
                    StrokeWidth = 2f,
                    StrokeCap = SKStrokeCap.Round,
                    Color = metal.WithAlpha(220),
                };
                float hourFill = now.Hour / 24f * 300f;
                float minuteFill = now.Minute / 60f * 300f;
                var left = SKRect.Create(cx - width * 0.5f + 9f, cy - 9f, 18f, 18f);
                var right = SKRect.Create(cx + width * 0.5f - 27f, cy - 9f, 18f, 18f);
                canvas.DrawArc(left, 120f, hourFill, false, arc);
                canvas.DrawArc(right, 120f, minuteFill, false, arc);
                break;
            }
            case 2:
            {
                using var rivet = new SKPaint { IsAntialias = true, Color = metal.WithAlpha(200) };
                for (int i = 0; i < 7; i++)
                {
                    canvas.DrawCircle(frame.Left + 7f + i * (frame.Width - 14f) / 6f, frame.Top + 4f, 1.1f, rivet);
                    canvas.DrawCircle(frame.Left + 7f + i * (frame.Width - 14f) / 6f, frame.Bottom - 4f, 1.1f, rivet);
                }
                break;
            }
            case 3:
            {
                using var gear = new SKPaint
                {
                    IsAntialias = true,
                    Style = SKPaintStyle.Stroke,
                    StrokeWidth = 0.9f,
                    Color = metal.WithAlpha(150),
                };
                canvas.DrawCircle(cx, cy, 21f, gear);
                canvas.DrawCircle(cx, cy, 16f, gear);
                break;
            }
            case 4:
            {
                DrawGear(canvas, cx - width * 0.5f + 9f, cy + 1f, 6.4f, 10, now.Minute * 0.6f, metal);
                DrawGear(canvas, cx + width * 0.5f - 9f, cy + 1f, 5.2f, 8, -now.Second * 3.0f, metal);
                DrawGear(canvas, cx, cy + 13f, 3.8f, 7, now.Second * 4.0f, metal);
                break;
            }
            default:
            {
                DrawGear(canvas, cx - width * 0.5f + 9f, cy + 1f, 6.4f, 10, now.Minute * 0.6f, metal);
                DrawGear(canvas, cx + width * 0.5f - 9f, cy + 1f, 5.2f, 8, -now.Second * 3.0f, metal);
                break;
            }
        }

        using (var engrave = new SKPaint { IsAntialias = true, Color = dark })
            canvas.DrawText(text, cx + 1.1f, cy + 13.1f, SKTextAlign.Center, ClockFont, engrave);
        using (var paint = new SKPaint { IsAntialias = true, Color = variant == 5 ? new SKColor(238, 244, 255, 240) : metal })
            canvas.DrawText(text, cx, cy + 12f, SKTextAlign.Center, ClockFont, paint);
    }

    private static void DrawGear(SKCanvas canvas, float x, float y, float radius, int teeth, float degrees, SKColor metal)
    {
        using var paint = new SKPaint { IsAntialias = true, Color = metal.WithAlpha(225) };
        canvas.Save();
        canvas.RotateDegrees(degrees, x, y);
        for (int i = 0; i < teeth; i++)
        {
            float a = i / (float)teeth * MathF.PI * 2f;
            canvas.DrawRect(x + MathF.Cos(a) * radius - 1.1f, y + MathF.Sin(a) * radius - 1.1f, 2.2f, 2.2f, paint);
        }
        paint.Style = SKPaintStyle.Stroke;
        paint.StrokeWidth = 1.2f;
        paint.Color = metal.WithAlpha(150);
        canvas.DrawCircle(x, y, radius * 0.62f, paint);
        canvas.Restore();
    }

    // ---- Flip family: split-flap cards in six builds.
    private static void DrawFlip(SKCanvas canvas, SKColor accent, int variant, DateTime now)
    {
        string text = _time;
        float cx = CenterX;
        float cy = CenterY;
        float cardWidth = variant switch { 1 => 16f, 2 => 24f, _ => 20f };
        float cardHeight = variant switch { 1 => 25f, 2 => 32f, _ => 30f };
        float gap = variant == 3 ? 1.2f : 3f;
        const float colonGap = 7f;
        float total = 6 * cardWidth + 4 * gap + 2 * colonGap;
        float x = cx - total * 0.5f;
        float top = cy - cardHeight * 0.5f + 4f;
        float fold = now.Millisecond < 140 && variant != 3 ? 1f - now.Millisecond / 140f : 0f;
        SKFont digitFont = cardWidth < 18f ? FlipCompactFont : variant == 5 ? MonoFlipFont : FlipFont;

        if (variant == 3)
        {
            using var board = new SKPaint { IsAntialias = true, Color = new SKColor(10, 14, 22, 210) };
            canvas.DrawRoundRect(SKRect.Create(x - 6f, top - 5f, total + 12f, cardHeight + 10f), 5f, 5f, board);
        }

        using var card = new SKPaint { IsAntialias = true, Color = variant == 3 ? new SKColor(25, 30, 42, 220) : new SKColor(18, 22, 34, 214) };
        using var edge = new SKPaint
        {
            IsAntialias = true,
            Style = SKPaintStyle.Stroke,
            StrokeWidth = 0.9f,
            Color = new SKColor(120, 132, 168, 150),
        };
        using var digit = new SKPaint { IsAntialias = true, Color = new SKColor(236, 242, 255, 236) };
        using var split = new SKPaint { IsAntialias = true, Color = new SKColor(6, 8, 14, 220) };
        using var dot = new SKPaint { IsAntialias = true, Color = accent.WithAlpha(200) };
        using var strip = new SKPaint { IsAntialias = true, Color = accent.WithAlpha(190) };

        for (int i = 0; i < text.Length; i++)
        {
            char c = text[i];
            if (c == ':')
            {
                canvas.DrawCircle(x + colonGap * 0.5f, top + cardHeight * 0.33f, 1.6f, dot);
                canvas.DrawCircle(x + colonGap * 0.5f, top + cardHeight * 0.67f, 1.6f, dot);
                x += colonGap;
                continue;
            }

            var rect = SKRect.Create(x, top, cardWidth, cardHeight);
            canvas.DrawRoundRect(rect, 2.6f, 2.6f, card);
            canvas.DrawRoundRect(rect, 2.6f, 2.6f, edge);
            if (variant == 4) canvas.DrawRect(x, top, cardWidth, 2.4f, strip);
            bool folding = fold > 0f && i >= text.Length - 2;
            canvas.Save();
            if (folding) canvas.Scale(1f, 1f - fold * 0.45f, x + cardWidth * 0.5f, top + cardHeight * 0.5f);
            canvas.DrawText(c.ToString(), x + cardWidth * 0.5f, top + cardHeight * 0.5f + 7f,
                SKTextAlign.Center, digitFont, digit);
            canvas.Restore();
            canvas.DrawRect(x, top + cardHeight * 0.5f - 0.6f, cardWidth, 1.2f, split);
            x += cardWidth + gap;
        }

        if (variant == 5)
        {
            using var rail = new SKPaint
            {
                IsAntialias = true,
                Style = SKPaintStyle.Stroke,
                StrokeWidth = 1f,
                Color = accent.WithAlpha(110),
            };
            canvas.DrawLine(x - total + 4f, top + cardHeight + 3.5f, x - 4f, top + cardHeight + 3.5f, rail);
        }
        else
        {
            using var small = new SKPaint { IsAntialias = true, Color = new SKColor(150, 167, 205, 200) };
            canvas.DrawText(_date, cx, cy + 28, SKTextAlign.Center, ClockSmallFont, small);
        }
    }

    // ---- Binary family: the time as bits, four readings.
    private static void DrawBinary(SKCanvas canvas, SKColor accent, int variant, DateTime now)
    {
        float cx = CenterX;
        float cy = CenterY;
        Span<int> digits = stackalloc int[6];
        digits[0] = now.Hour / 10;
        digits[1] = now.Hour % 10;
        digits[2] = now.Minute / 10;
        digits[3] = now.Minute % 10;
        digits[4] = now.Second / 10;
        digits[5] = now.Second % 10;
        using var bit = new SKPaint { IsAntialias = true };

        switch (variant)
        {
            case 1:
            {
                const float pitchX = 10f;
                const float pitchY = 7.5f;
                float x0 = cx - 3f * pitchX + pitchX * 0.5f;
                float y0 = cy - 2f * pitchY;
                for (int d = 0; d < digits.Length; d++)
                {
                    for (int b = 0; b < 4; b++)
                    {
                        bool lit = (digits[d] & (8 >> b)) != 0;
                        bit.Color = lit ? accent.WithAlpha(235) : new SKColor(255, 255, 255, 32);
                        canvas.DrawCircle(x0 + d * pitchX, y0 + b * pitchY, 2.4f, bit);
                    }
                }
                using var paint = new SKPaint { IsAntialias = true, Color = new SKColor(160, 200, 235, 215) };
                canvas.DrawText(_time, cx, cy + 26f, SKTextAlign.Center, ClockSmallFont, paint);
                break;
            }
            case 2:
            {
                const float r = 27f;
                for (int i = 0; i < 24; i++)
                {
                    int d = i / 4;
                    int b = i % 4;
                    bool lit = (digits[d] & (8 >> b)) != 0;
                    float a = i / 24f * MathF.PI * 2f - MathF.PI / 2f;
                    bit.Color = lit ? accent.WithAlpha(235) : new SKColor(255, 255, 255, 34);
                    canvas.DrawCircle(cx + MathF.Cos(a) * r, cy + MathF.Sin(a) * r, 1.9f, bit);
                }
                using var paint = new SKPaint { IsAntialias = true, Color = new SKColor(170, 205, 240, 225) };
                canvas.DrawText(_time, cx, cy + 4f, SKTextAlign.Center, ClockSmallFont, paint);
                break;
            }
            case 3:
            {
                using var paint = new SKPaint { IsAntialias = true, Color = accent.WithAlpha(240) };
                canvas.DrawText(Hex2(now.Hour), cx - 74f, cy - 2f, SKTextAlign.Center, HexFont, paint);
                canvas.DrawText(Hex2(now.Minute), cx, cy - 2f, SKTextAlign.Center, HexFont, paint);
                canvas.DrawText(Hex2(now.Second), cx + 74f, cy - 2f, SKTextAlign.Center, HexFont, paint);
                paint.Color = new SKColor(150, 175, 210, 195);
                canvas.DrawText("BITS  ·  " + _dateShort, cx, cy + 22f, SKTextAlign.Center, ClockSmallFont, paint);
                break;
            }
            default:
            {
                const float pitch = 6.8f;
                const float groupGap = 5f;
                float total = 24 * pitch + 2 * groupGap;
                float x = cx - total * 0.5f;
                float y = cy - 8f;
                using (var row = new SKPaint { IsAntialias = true })
                {
                    for (int d = 0; d < digits.Length; d++)
                    {
                        for (int b = 0; b < 4; b++)
                        {
                            bool lit = (digits[d] & (8 >> b)) != 0;
                            row.Color = lit ? accent.WithAlpha(240) : new SKColor(255, 255, 255, 34);
                            canvas.DrawCircle(x + pitch * 0.5f, y, 2.5f, row);
                            x += pitch;
                        }
                        if (d is 1 or 3) x += groupGap;
                    }
                }
                using var paint = new SKPaint { IsAntialias = true, Color = new SKColor(160, 200, 235, 215) };
                canvas.DrawText(_time, cx, cy + 14f, SKTextAlign.Center, ClockSmallFont, paint);
                break;
            }
        }
    }

    // ---- Matrix family: green rain behind the readout.
    private static void DrawMatrix(SKCanvas canvas, SKColor accent, int variant, DateTime now)
    {
        float cx = CenterX;
        float cy = CenterY;
        uint seed = ((uint)now.Second + 1u) * 2654435761u;
        switch (variant)
        {
            case 1:
            {
                using var rain = new SKPaint { IsAntialias = true, Color = new SKColor(56, 205, 118, 90) };
                Span<char> glyphs = stackalloc char[13];
                for (int row = 0; row < 2; row++)
                {
                    for (int i = 0; i < glyphs.Length; i++)
                    {
                        seed = seed * 1664525u + 1013904223u;
                        glyphs[i] = (char)('0' + (int)((seed >> 24) % 10u));
                    }
                    rain.Color = new SKColor(56, 205, 118, (byte)(row == 0 ? 110 : 68));
                    canvas.DrawText(new string(glyphs), cx, row == 0 ? cy - 18f : cy + 34f, SKTextAlign.Center, GlyphFont, rain);
                }
                using var paint = new SKPaint { IsAntialias = true, Color = new SKColor(178, 255, 205, 245) };
                canvas.DrawText(_time, cx, cy + 12f, SKTextAlign.Center, ClockFont, paint);
                break;
            }
            case 2:
            {
                using var rain = new SKPaint { IsAntialias = true };
                Span<char> glyphs = stackalloc char[5];
                for (int column = 0; column < 2; column++)
                {
                    float x = cx + (column * 2 - 1) * 88f;
                    for (int row = 0; row < 3; row++)
                    {
                        for (int i = 0; i < glyphs.Length; i++)
                        {
                            seed = seed * 1664525u + 1013904223u;
                            glyphs[i] = (char)('0' + (int)((seed >> 24) % 10u));
                        }
                        rain.Color = new SKColor(56, 205, 118, (byte)(34 + row * 20));
                        canvas.DrawText(new string(glyphs), x, cy - 12f + row * 13f, SKTextAlign.Center, MonoTinyFont, rain);
                    }
                }
                using var paint = new SKPaint { IsAntialias = true, Color = new SKColor(178, 255, 205, 245) };
                canvas.DrawText(_time, cx, cy + 12f, SKTextAlign.Center, ClockFont, paint);
                break;
            }
            case 3:
            {
                using var staticPaint = new SKPaint { IsAntialias = true };
                Span<char> glyphs = stackalloc char[11];
                for (int row = 0; row < 2; row++)
                {
                    for (int i = 0; i < glyphs.Length; i++)
                    {
                        seed = seed * 1103515245u + 12345u;
                        glyphs[i] = (char)('0' + (int)((seed >> 20) % 10u));
                    }
                    staticPaint.Color = new SKColor(70, 210, 130, (byte)(row == 0 ? 52 : 34));
                    canvas.DrawText(new string(glyphs), cx, row == 0 ? cy - 16f : cy + 34f, SKTextAlign.Center, GlyphFont, staticPaint);
                }
                using var paint = new SKPaint { IsAntialias = true, Color = new SKColor(190, 255, 215, 240) };
                canvas.DrawText(_time, cx, cy + 12f, SKTextAlign.Center, ClockFont, paint);
                break;
            }
            case 4:
            {
                using var glow = new SKPaint
                {
                    IsAntialias = true,
                    Style = SKPaintStyle.Stroke,
                    StrokeWidth = 3.4f,
                    Color = new SKColor(80, 255, 150, 70),
                    MaskFilter = SKMaskFilter.CreateBlur(SKBlurStyle.Normal, 6f),
                };
                canvas.DrawText(_time, cx, cy + 12f, SKTextAlign.Center, ClockFont, glow);
                using var wire = new SKPaint
                {
                    IsAntialias = true,
                    Style = SKPaintStyle.Stroke,
                    StrokeWidth = 1.2f,
                    Color = new SKColor(190, 255, 215, 240),
                };
                canvas.DrawText(_time, cx, cy + 12f, SKTextAlign.Center, ClockFont, wire);
                break;
            }
            default:
            {
                using var rain = new SKPaint { IsAntialias = true };
                Span<char> glyphs = stackalloc char[11];
                for (int row = 0; row < 2; row++)
                {
                    for (int i = 0; i < glyphs.Length; i++)
                    {
                        seed = seed * 1664525u + 1013904223u;
                        glyphs[i] = (char)('0' + (int)((seed >> 24) % 10u));
                    }
                    rain.Color = new SKColor(56, 205, 118, (byte)(row == 0 ? 96 : 62));
                    canvas.DrawText(new string(glyphs), cx, row == 0 ? cy - 20f : cy + 32f, SKTextAlign.Center, GlyphFont, rain);
                }
                using var glow = new SKPaint
                {
                    IsAntialias = true,
                    Color = new SKColor(110, 255, 160, 70),
                    MaskFilter = SKMaskFilter.CreateBlur(SKBlurStyle.Normal, 5f),
                };
                canvas.DrawText(_time, cx, cy + 12f, SKTextAlign.Center, ClockFont, glow);
                using var paint = new SKPaint { IsAntialias = true, Color = new SKColor(178, 255, 205, 245) };
                canvas.DrawText(_time, cx, cy + 12f, SKTextAlign.Center, ClockFont, paint);
                break;
            }
        }
    }

    private static string Hex2(int value)
    {
        const string digits = "0123456789ABCDEF";
        Span<char> chars = stackalloc char[2];
        chars[0] = digits[(value >> 4) & 0xF];
        chars[1] = digits[value & 0xF];
        return new string(chars);
    }

    // ---- Segment family: seven-segment numerals over dim off-segments.
    private static readonly int[] SegmentMasks = { 0x3F, 0x06, 0x5B, 0x4F, 0x66, 0x6D, 0x7D, 0x07, 0x7F, 0x6F };

    private static readonly (SKColor On, SKColor Off, float Thickness, float Pitch, float Height)[] SegmentSkins =
    {
        (new SKColor(255, 178, 72, 245), new SKColor(255, 178, 72, 40), 1.7f, 10.2f, 22f),
        (new SKColor(140, 255, 200, 240), new SKColor(140, 255, 200, 38), 1.4f, 10.2f, 22f),
        (new SKColor(196, 236, 255, 240), new SKColor(196, 236, 255, 36), 1.9f, 11.4f, 25f),
        (new SKColor(255, 150, 190, 240), new SKColor(255, 150, 190, 38), 1.6f, 10.2f, 22f),
    };

    private static void DrawSegmentClock(SKCanvas canvas, SKColor accent, int variant, DateTime now)
    {
        var (on, off, thickness, pitch, height) = SegmentSkins[variant];
        float total = 6 * pitch + 2 * 5f;
        float x = CenterX - total * 0.5f;
        float top = CenterY - height * 0.5f + 2f;
        Span<int> digits = stackalloc int[6];
        digits[0] = now.Hour / 10;
        digits[1] = now.Hour % 10;
        digits[2] = now.Minute / 10;
        digits[3] = now.Minute % 10;
        digits[4] = now.Second / 10;
        digits[5] = now.Second % 10;
        float digitWidth = pitch - 3.2f;
        using var dot = new SKPaint { IsAntialias = true, Color = on };
        for (int i = 0; i < digits.Length; i++)
        {
            DrawSegmentDigit(canvas, x, top, digits[i], digitWidth, height, thickness, on, off);
            x += pitch;
            if (i is 1 or 3)
            {
                canvas.DrawCircle(x + 2.2f, CenterY - 3.4f, 1.4f, dot);
                canvas.DrawCircle(x + 2.2f, CenterY + 3.6f, 1.4f, dot);
                x += 5f;
            }
        }
        using var label = new SKPaint { IsAntialias = true, Color = accent.WithAlpha(180) };
        canvas.DrawText("SEVEN-SEG", CenterX, CenterY + 29f, SKTextAlign.Center, ClockLabelFont, label);
    }

    private static void DrawSegmentDigit(
        SKCanvas canvas, float x, float y, int digit, float width, float height, float thickness, SKColor on, SKColor off)
    {
        int mask = SegmentMasks[digit];
        using var paint = new SKPaint
        {
            IsAntialias = true,
            Style = SKPaintStyle.Stroke,
            StrokeWidth = thickness,
            StrokeCap = SKStrokeCap.Round,
        };
        for (int i = 0; i < 7; i++)
        {
            bool lit = (mask & (1 << i)) != 0;
            paint.Color = lit ? on : off;
            var (x1, y1, x2, y2) = SegmentLine(i, x, y, width, height, thickness);
            canvas.DrawLine(x1, y1, x2, y2, paint);
        }
    }

    private static (float X1, float Y1, float X2, float Y2) SegmentLine(
        int index, float x, float y, float width, float height, float thickness)
    {
        float half = thickness * 0.5f;
        float right = x + width;
        float mid = y + height * 0.5f;
        float bottom = y + height;
        return index switch
        {
            0 => (x + half, y, right - half, y),
            1 => (right, y + half, right, mid - half),
            2 => (right, mid + half, right, bottom - half),
            3 => (x + half, bottom, right - half, bottom),
            4 => (x, mid + half, x, bottom - half),
            5 => (x, y + half, x, mid - half),
            _ => (x + half, mid, right - half, mid),
        };
    }

    // ---- Dot family: 5 x 7 dot-matrix numerals, four inks.
    private static readonly byte[][] DotColumns =
    {
        new byte[] { 0x3E, 0x51, 0x49, 0x45, 0x3E },
        new byte[] { 0x00, 0x42, 0x7F, 0x40, 0x00 },
        new byte[] { 0x42, 0x61, 0x51, 0x49, 0x46 },
        new byte[] { 0x21, 0x41, 0x45, 0x4B, 0x31 },
        new byte[] { 0x18, 0x14, 0x12, 0x7F, 0x10 },
        new byte[] { 0x27, 0x45, 0x45, 0x45, 0x39 },
        new byte[] { 0x3C, 0x4A, 0x49, 0x49, 0x30 },
        new byte[] { 0x01, 0x71, 0x09, 0x05, 0x03 },
        new byte[] { 0x36, 0x49, 0x49, 0x49, 0x36 },
        new byte[] { 0x06, 0x49, 0x49, 0x29, 0x1E },
    };

    private static readonly SKColor[] DotInks =
    {
        new SKColor(120, 245, 165, 235),
        new SKColor(255, 190, 90, 235),
        new SKColor(110, 225, 250, 235),
        new SKColor(205, 165, 255, 235),
    };

    private static void DrawDotClock(SKCanvas canvas, int variant)
    {
        var ink = DotInks[variant];
        const float pitch = 3.5f;
        const float radius = 1.1f;
        const float gap = 5f;
        float digitWidth = 5 * pitch;
        float total = 6 * digitWidth + 4 * gap + 2 * 10f;
        float x = CenterX - total * 0.5f + 1.75f;
        float top = CenterY - 7 * pitch * 0.5f + 1f;
        Span<int> digits = stackalloc int[6];
        digits[0] = _time[0] - '0';
        digits[1] = _time[1] - '0';
        digits[2] = _time[3] - '0';
        digits[3] = _time[4] - '0';
        digits[4] = _time[6] - '0';
        digits[5] = _time[7] - '0';
        using var dot = new SKPaint { IsAntialias = true, Color = ink };
        for (int i = 0; i < digits.Length; i++)
        {
            var columns = DotColumns[digits[i]];
            for (int c = 0; c < 5; c++)
            {
                byte bits = columns[c];
                for (int r = 0; r < 7; r++)
                {
                    if ((bits & (0x40 >> r)) == 0) continue;
                    canvas.DrawCircle(x + c * pitch + pitch * 0.5f, top + r * pitch, radius, dot);
                }
            }
            x += digitWidth + gap;
            if (i is 1 or 3)
            {
                canvas.DrawCircle(x - gap * 0.5f, top + pitch * 2f, 1.5f, dot);
                canvas.DrawCircle(x - gap * 0.5f, top + pitch * 5f, 1.5f, dot);
            }
        }
    }

    // ---- Roman family: the time spelled in Roman numerals.
    private static string RomanText(int value) => value == 0 ? "N" : RomanNumbers[value];

    private static void DrawRomanClock(SKCanvas canvas, SKColor accent, int variant, DateTime now)
    {
        int h12 = now.Hour % 12;
        if (h12 == 0) h12 = 12;
        string text = RomanText(h12) + "  ·  " + RomanText(now.Minute) + "  ·  " + RomanText(now.Second);
        float cx = CenterX;
        float cy = CenterY;
        switch (variant)
        {
            case 1:
            {
                using var paint = new SKPaint { IsAntialias = true, Color = new SKColor(240, 206, 140, 240) };
                canvas.DrawText(text, cx, cy + 6, SKTextAlign.Center, RomanFont, paint);
                paint.Color = new SKColor(190, 160, 100, 170);
                canvas.DrawText(_dateShort, cx, cy + 24, SKTextAlign.Center, ClockLabelFont, paint);
                break;
            }
            case 2:
            {
                using var paint = new SKPaint { IsAntialias = true, Color = new SKColor(226, 234, 250, 220) };
                canvas.DrawText(text, cx, cy + 4, SKTextAlign.Center, RomanFont, paint);
                using var rule = new SKPaint
                {
                    IsAntialias = true,
                    Style = SKPaintStyle.Stroke,
                    StrokeWidth = 0.9f,
                    Color = accent.WithAlpha(150),
                };
                canvas.DrawLine(cx - 62f, cy + 13f, cx + 62f, cy + 13f, rule);
                break;
            }
            case 3:
            {
                using var paint = new SKPaint { IsAntialias = true, Color = new SKColor(232, 240, 255, 232) };
                float width = RomanFont.MeasureText(text) + text.Length * 2.4f;
                float x = cx - width * 0.5f;
                for (int i = 0; i < text.Length; i++)
                {
                    float advance = RomanFont.MeasureText(text[i].ToString()) + 2.4f;
                    canvas.DrawText(text[i].ToString(), x + advance * 0.5f, cy + 6, SKTextAlign.Center, RomanFont, paint);
                    x += advance;
                }
                break;
            }
            default:
            {
                using var paint = new SKPaint { IsAntialias = true, Color = new SKColor(232, 238, 252, 232) };
                canvas.DrawText(text, cx, cy + 6, SKTextAlign.Center, RomanFont, paint);
                paint.Color = new SKColor(166, 176, 205, 180);
                canvas.DrawText(_date, cx, cy + 24, SKTextAlign.Center, ClockLabelFont, paint);
                break;
            }
        }
    }

    // ---- Orbit family: rings turning around the readout.
    private static void DrawOrbit(SKCanvas canvas, SKColor accent, int variant, DateTime now)
    {
        float cx = CenterX;
        float cy = CenterY;
        float sec = now.Second + now.Millisecond / 1000f;
        float min = now.Minute + sec / 60f;
        float hr = (now.Hour % 12) + min / 60f;
        SKColor ringColor = variant == 3 ? new SKColor(170, 185, 205, 150) : accent.WithAlpha(130);
        using var ring = new SKPaint
        {
            IsAntialias = true,
            Style = SKPaintStyle.Stroke,
            StrokeWidth = 1.2f,
            Color = ringColor,
        };

        switch (variant)
        {
            case 1:
            {
                using (var arc = new SKPaint
                       {
                           IsAntialias = true,
                           Style = SKPaintStyle.Stroke,
                           StrokeWidth = 2.2f,
                           StrokeCap = SKStrokeCap.Round,
                           Color = accent.WithAlpha(220),
                       })
                {
                    canvas.DrawArc(SKRect.Create(cx - 26f, cy - 26f, 52f, 52f), -90f, min / 60f * 360f, false, arc);
                }
                canvas.DrawCircle(cx + MathF.Cos((sec / 60f * 360f - 90f) * MathF.PI / 180f) * 26f,
                    cy + MathF.Sin((sec / 60f * 360f - 90f) * MathF.PI / 180f) * 26f, 2.2f, ring);
                break;
            }
            case 2:
            {
                using var tail = new SKPaint
                {
                    IsAntialias = true,
                    Style = SKPaintStyle.Stroke,
                    StrokeWidth = 1.6f,
                    StrokeCap = SKStrokeCap.Round,
                };
                for (int i = 0; i < 8; i++)
                {
                    float a = (sec / 60f * 360f - 90f - i * 4f) * MathF.PI / 180f;
                    tail.Color = accent.WithAlpha((byte)(210 - i * 24));
                    canvas.DrawCircle(cx + MathF.Cos(a) * 26f, cy + MathF.Sin(a) * 26f, 2.4f, tail);
                }
                canvas.DrawCircle(cx, cy, 26f, ring);
                break;
            }
            case 3:
            {
                canvas.DrawCircle(cx, cy, 27f, ring);
                canvas.DrawCircle(cx, cy, 20f, ring);
                using var hand = new SKPaint
                {
                    IsAntialias = true,
                    Style = SKPaintStyle.Stroke,
                    StrokeWidth = 1f,
                    StrokeCap = SKStrokeCap.Round,
                    Color = accent.WithAlpha(170),
                };
                for (int i = 0; i < 3; i++)
                {
                    float a = ((i == 0 ? hr / 12f : i == 1 ? min / 60f : sec / 60f) * 360f - 90f) * MathF.PI / 180f;
                    float r0 = i == 0 ? 10f : i == 1 ? 13f : 16f;
                    float r1 = i == 0 ? 18f : i == 1 ? 19f : 20f;
                    canvas.DrawLine(cx + MathF.Cos(a) * r0, cy + MathF.Sin(a) * r0,
                        cx + MathF.Cos(a) * r1, cy + MathF.Sin(a) * r1, hand);
                }
                break;
            }
            default:
            {
                canvas.DrawCircle(cx, cy, 27f, ring);
                canvas.DrawCircle(cx, cy, 19f, ring);
                using var arc = new SKPaint
                {
                    IsAntialias = true,
                    Style = SKPaintStyle.Stroke,
                    StrokeWidth = 2f,
                    StrokeCap = SKStrokeCap.Round,
                    Color = accent.WithAlpha(200),
                };
                canvas.DrawArc(SKRect.Create(cx - 23f, cy - 23f, 46f, 46f), -90f, hr / 12f * 360f, false, arc);
                break;
            }
        }

        using var label = new SKPaint { IsAntialias = true, Color = new SKColor(220, 232, 250, 220) };
        canvas.DrawText(_time, cx, cy + 4f, SKTextAlign.Center, ClockSmallFont, label);
    }

    // ---- Bars family: the time as binary-coded bars.
    private static void DrawBars(SKCanvas canvas, SKColor accent, int variant, DateTime now)
    {
        Span<int> digits = stackalloc int[6];
        digits[0] = now.Hour / 10;
        digits[1] = now.Hour % 10;
        digits[2] = now.Minute / 10;
        digits[3] = now.Minute % 10;
        digits[4] = now.Second / 10;
        digits[5] = now.Second % 10;
        using var bar = new SKPaint { IsAntialias = true };

        if (variant == 2)
        {
            const float barWidth = 3.2f;
            const float barGap = 1.6f;
            const float groupGap = 6f;
            float groupWidth = 4 * barWidth + 3 * barGap;
            float rowWidth = 3 * groupWidth + 2 * groupGap;
            for (int row = 0; row < 2; row++)
            {
                float x = CenterX - rowWidth * 0.5f;
                float baseY = row == 0 ? CenterY - 4f : CenterY + 22f;
                for (int g = 0; g < 3; g++)
                {
                    int digit = digits[row * 3 + g];
                    for (int b = 0; b < 4; b++)
                    {
                        bool lit = (digit & (8 >> b)) != 0;
                        float h = lit ? 4.4f + b * 3.8f : 1.8f;
                        bar.Color = lit ? accent.WithAlpha(235) : new SKColor(255, 255, 255, 44);
                        canvas.DrawRect(x + b * (barWidth + barGap), baseY - h, barWidth, h, bar);
                    }
                    x += groupWidth + groupGap;
                }
            }
            using var splitLabel = new SKPaint { IsAntialias = true, Color = accent.WithAlpha(170) };
            canvas.DrawText("BCD  ·  " + _time, CenterX, CenterY + 33f, SKTextAlign.Center, ClockLabelFont, splitLabel);
            return;
        }

        const float width = 3.2f;
        const float gap = 1.6f;
        const float band = 6f;
        float groupWide = 4 * width + 3 * gap;
        float total = 6 * groupWide + 5 * band;
        float left = CenterX - total * 0.5f;
        float top = CenterY - 15f;
        for (int d = 0; d < digits.Length; d++)
        {
            int digit = digits[d];
            for (int b = 0; b < 4; b++)
            {
                bool lit = (digit & (8 >> b)) != 0;
                float h = lit ? 3f + b * 5.4f : 1.6f;
                if (variant == 1)
                {
                    float wobble = MathF.Sin((float)(now.Second + now.Millisecond / 1000.0) * 2f + d + b) * 1.6f;
                    h = Math.Clamp(h + wobble, 1.6f, 24f);
                }
                bar.Color = lit ? accent.WithAlpha(variant == 3 ? (byte)245 : (byte)225) : new SKColor(255, 255, 255, 38);
                if (variant == 3)
                {
                    using var glow = new SKPaint
                    {
                        IsAntialias = true,
                        Color = accent.WithAlpha(70),
                        MaskFilter = SKMaskFilter.CreateBlur(SKBlurStyle.Normal, 3f),
                    };
                    canvas.DrawRect(left + d * (groupWide + band) + b * (width + gap), top - h, width, h + 15f, glow);
                }
                canvas.DrawRect(left + d * (groupWide + band) + b * (width + gap), top - h, width, h + 15f, bar);
            }
        }
        using var label = new SKPaint { IsAntialias = true, Color = new SKColor(150, 170, 205, 190) };
        canvas.DrawText("BCD", CenterX, CenterY + 30f, SKTextAlign.Center, ClockLabelFont, label);
    }

    // ---- Word family: the time spelled out.
    private static readonly string[] NumberWords = BuildNumberWords();

    private static string[] BuildNumberWords()
    {
        string[] ones =
        {
            "ZERO", "ONE", "TWO", "THREE", "FOUR", "FIVE", "SIX", "SEVEN", "EIGHT", "NINE",
            "TEN", "ELEVEN", "TWELVE", "THIRTEEN", "FOURTEEN", "FIFTEEN", "SIXTEEN", "SEVENTEEN",
            "EIGHTEEN", "NINETEEN",
        };
        string[] tens = { "", "", "TWENTY", "THIRTY", "FORTY", "FIFTY" };
        var words = new string[60];
        for (int n = 0; n < 60; n++)
            words[n] = n < 20 ? ones[n] : tens[n / 10] + (n % 10 == 0 ? "" : "-" + ones[n % 10]);
        return words;
    }

    private static void DrawWordClock(SKCanvas canvas, SKColor accent, int variant, DateTime now)
    {
        string hour = NumberWords[now.Hour];
        string minute = NumberWords[now.Minute];
        float cx = CenterX;
        float cy = CenterY;
        switch (variant)
        {
            case 1:
            {
                string text = hour + "  " + minute;
                float width = WordFont.MeasureText(text) + 26f;
                using var box = new SKPaint
                {
                    IsAntialias = true,
                    Style = SKPaintStyle.Stroke,
                    StrokeWidth = 1f,
                    Color = accent.WithAlpha(140),
                };
                canvas.DrawRoundRect(SKRect.Create(cx - width * 0.5f, cy - 16f, width, 34f), 6f, 6f, box);
                using var paint = new SKPaint { IsAntialias = true, Color = new SKColor(236, 242, 255, 235) };
                canvas.DrawText(text, cx, cy + 6f, SKTextAlign.Center, WordFont, paint);
                break;
            }
            case 2:
            {
                using var paint = new SKPaint { IsAntialias = true, Color = new SKColor(255, 198, 110, 238) };
                canvas.DrawText(hour, cx, cy - 1f, SKTextAlign.Center, WordFont, paint);
                paint.Color = new SKColor(255, 222, 160, 215);
                canvas.DrawText(minute, cx, cy + 16f, SKTextAlign.Center, WordFont, paint);
                break;
            }
            case 3:
            {
                using var paint = new SKPaint { IsAntialias = true, Color = accent.WithAlpha(230) };
                canvas.DrawText(hour, cx, cy - 3f, SKTextAlign.Center, WordFont, paint);
                paint.Color = new SKColor(232, 240, 255, 230);
                canvas.DrawText(minute, cx, cy + 14f, SKTextAlign.Center, WordFont, paint);
                paint.Color = new SKColor(150, 170, 205, 185);
                canvas.DrawText(_time[6..] + " seconds", cx, cy + 28f, SKTextAlign.Center, ClockLabelFont, paint);
                break;
            }
            default:
            {
                using var paint = new SKPaint { IsAntialias = true, Color = accent.WithAlpha(225) };
                canvas.DrawText(hour + "  " + minute, cx, cy + 2f, SKTextAlign.Center, WordFont, paint);
                paint.Color = new SKColor(160, 176, 208, 185);
                canvas.DrawText(_dateShort.ToUpperInvariant(), cx, cy + 22f, SKTextAlign.Center, ClockLabelFont, paint);
                break;
            }
        }
    }

    // ---- Morse family: the digits as dots and dashes.
    private static readonly string[] MorseDigits =
    {
        "-----", ".----", "..---", "...--", "....-", ".....",
        "-....", "--...", "---..", "----.",
    };

    private static void DrawMorse(SKCanvas canvas, SKColor accent, int variant, DateTime now)
    {
        Span<int> digits = stackalloc int[6];
        digits[0] = now.Hour / 10;
        digits[1] = now.Hour % 10;
        digits[2] = now.Minute / 10;
        digits[3] = now.Minute % 10;
        digits[4] = now.Second / 10;
        digits[5] = now.Second % 10;
        SKColor baseColor = variant switch
        {
            2 => new SKColor(255, 190, 95),
            3 => new SKColor(130, 245, 175),
            _ => accent,
        };
        float x = CenterX - 95f;
        float y = CenterY;
        using var symbol = new SKPaint
        {
            IsAntialias = true,
            Style = SKPaintStyle.Stroke,
            StrokeCap = SKStrokeCap.Round,
            StrokeWidth = 2.1f,
            Color = baseColor.WithAlpha(230),
        };
        for (int d = 0; d < digits.Length; d++)
        {
            bool flash = variant == 1 && d >= 4;
            symbol.Color = baseColor.WithAlpha(flash ? (byte)255 : (byte)205);
            symbol.StrokeWidth = flash ? 2.6f : 2.1f;
            string code = MorseDigits[digits[d]];
            for (int i = 0; i < code.Length; i++)
            {
                if (code[i] == '.')
                {
                    canvas.DrawCircle(x + 1.2f, y, 1.2f, symbol);
                    x += 3.6f;
                }
                else
                {
                    canvas.DrawLine(x, y, x + 4.4f, y, symbol);
                    x += 5.8f;
                }
            }
            x += 3.4f;
        }
        using var label = new SKPaint { IsAntialias = true, Color = baseColor.WithAlpha(170) };
        canvas.DrawText("MORSE  ·  " + _time, CenterX, CenterY + 28f, SKTextAlign.Center, ClockLabelFont, label);
    }

    // ---- Hex family: the time in hexadecimal.
    private static void DrawHexClock(SKCanvas canvas, SKColor accent, int variant, DateTime now)
    {
        string text = "0x" + Hex2(now.Hour) + ":" + Hex2(now.Minute) + ":" + Hex2(now.Second);
        float cx = CenterX;
        float cy = CenterY;
        switch (variant)
        {
            case 1:
            {
                using var label = new SKPaint { IsAntialias = true, Color = accent.WithAlpha(180) };
                canvas.DrawText("HEX", cx, cy - 12f, SKTextAlign.Center, ClockLabelFont, label);
                using var paint = new SKPaint { IsAntialias = true, Color = accent.WithAlpha(240) };
                canvas.DrawText(text, cx, cy + 11f, SKTextAlign.Center, HexFont, paint);
                paint.Color = new SKColor(150, 170, 205, 185);
                canvas.DrawText(_dateShort, cx, cy + 27f, SKTextAlign.Center, ClockLabelFont, paint);
                break;
            }
            case 2:
            {
                using var paint = new SKPaint { IsAntialias = true, Color = new SKColor(255, 196, 100, 240) };
                canvas.DrawText(text, cx, cy + 6f, SKTextAlign.Center, HexFont, paint);
                paint.Color = new SKColor(190, 158, 96, 170);
                canvas.DrawText("HEX  ·  " + _dateShort, cx, cy + 24f, SKTextAlign.Center, ClockLabelFont, paint);
                break;
            }
            case 3:
            {
                using var paint = new SKPaint { IsAntialias = true, Color = new SKColor(232, 240, 255, 235) };
                canvas.DrawText(text, cx, cy + 6f, SKTextAlign.Center, HexFont, paint);
                break;
            }
            default:
            {
                using var paint = new SKPaint { IsAntialias = true, Color = accent.WithAlpha(240) };
                canvas.DrawText(text, cx, cy + 6f, SKTextAlign.Center, HexFont, paint);
                paint.Color = new SKColor(150, 170, 205, 185);
                canvas.DrawText("HEX  ·  " + _dateShort, cx, cy + 24f, SKTextAlign.Center, ClockLabelFont, paint);
                break;
            }
        }
    }

    // ---- Sundial family: an arc dial with a gnomon and a cast shadow.
    private static void DrawSundial(SKCanvas canvas, SKColor accent, int variant, DateTime now)
    {
        float cx = CenterX;
        float cy = CenterY + 4f;
        SKColor metal = variant switch
        {
            1 => new SKColor(216, 168, 96, 225),
            2 => new SKColor(150, 170, 200, 175),
            3 => new SKColor(255, 150, 190, 220),
            _ => accent.WithAlpha(200),
        };
        var dial = SKRect.Create(cx - 30f, cy - 30f, 60f, 60f);
        using var arc = new SKPaint
        {
            IsAntialias = true,
            Style = SKPaintStyle.Stroke,
            StrokeWidth = 1.6f,
            Color = metal,
        };
        canvas.DrawArc(dial, 200f, 140f, false, arc);
        using var tick = new SKPaint
        {
            IsAntialias = true,
            Style = SKPaintStyle.Stroke,
            StrokeWidth = 1f,
            StrokeCap = SKStrokeCap.Round,
            Color = metal.WithAlpha(170),
        };
        for (int i = 0; i <= 12; i++)
        {
            float a = (200f + i / 12f * 140f) * MathF.PI / 180f;
            float inner = i % 3 == 0 ? 26f : 28f;
            canvas.DrawLine(cx + MathF.Cos(a) * inner, cy + MathF.Sin(a) * inner,
                cx + MathF.Cos(a) * 30f, cy + MathF.Sin(a) * 30f, tick);
        }
        float frac = (now.Hour % 12 + now.Minute / 60f) / 12f;
        float angle = (200f + frac * 140f) * MathF.PI / 180f;
        using var shadow = new SKPaint
        {
            IsAntialias = true,
            Style = SKPaintStyle.Stroke,
            StrokeWidth = variant == 2 ? 7f : 5f,
            StrokeCap = SKStrokeCap.Round,
            Color = new SKColor(0, 0, 0, variant == 2 ? (byte)78 : (byte)54),
        };
        canvas.DrawLine(cx, cy, cx - MathF.Cos(angle) * 21f, cy - MathF.Sin(angle) * 21f, shadow);
        using var gnomon = new SKPaint
        {
            IsAntialias = true,
            Style = SKPaintStyle.Stroke,
            StrokeWidth = 2f,
            StrokeCap = SKStrokeCap.Round,
            Color = metal.WithAlpha(240),
        };
        canvas.DrawLine(cx, cy, cx + MathF.Cos(angle) * 28f, cy + MathF.Sin(angle) * 28f, gnomon);
        gnomon.Style = SKPaintStyle.Fill;
        canvas.DrawCircle(cx, cy, 2f, gnomon);
        using var label = new SKPaint { IsAntialias = true, Color = metal.WithAlpha(180) };
        canvas.DrawText(_time, cx, cy + 24f, SKTextAlign.Center, ClockSmallFont, label);
    }

    // ---- Gauges family: one dial per hand, plus a bar reading.
    private static void DrawGauges(SKCanvas canvas, SKColor accent, int variant, DateTime now)
    {
        float cx = CenterX;
        float cy = CenterY;
        float hourFill = (now.Hour + now.Minute / 60f) / 24f;
        float minFill = (now.Minute + now.Second / 60f) / 60f;
        float secFill = now.Second / 60f;
        using var paint = new SKPaint { IsAntialias = true };

        if (variant == 2)
        {
            Span<float> fills = stackalloc float[3];
            fills[0] = hourFill;
            fills[1] = minFill;
            fills[2] = secFill;
            for (int i = 0; i < 3; i++)
            {
                float y = cy - 16f + i * 15f;
                paint.Color = new SKColor(255, 255, 255, 26);
                canvas.DrawRect(cx - 70f, y, 140f, 7f, paint);
                paint.Color = accent.WithAlpha(230);
                canvas.DrawRect(cx - 70f, y, 140f * Math.Clamp(fills[i], 0f, 1f), 7f, paint);
            }
            return;
        }

        float radius = 15f;
        for (int i = 0; i < 3; i++)
        {
            float dx = cx + (i - 1) * 58f;
            float fill = i == 0 ? hourFill : i == 1 ? minFill : secFill;
            using var ring = new SKPaint
            {
                IsAntialias = true,
                Style = SKPaintStyle.Stroke,
                StrokeWidth = variant == 3 ? 2f : 1.2f,
                Color = new SKColor(255, 255, 255, variant == 1 ? (byte)60 : (byte)40),
            };
            canvas.DrawCircle(dx, cy, radius, ring);
            using var arc = new SKPaint
            {
                IsAntialias = true,
                Style = SKPaintStyle.Stroke,
                StrokeWidth = variant == 3 ? 3.4f : 2.2f,
                StrokeCap = SKStrokeCap.Round,
                Color = accent.WithAlpha(230),
            };
            canvas.DrawArc(SKRect.Create(dx - radius, cy - radius, radius * 2f, radius * 2f),
                -90f, Math.Clamp(fill, 0f, 1f) * 360f, false, arc);
        }
        using var label = new SKPaint { IsAntialias = true, Color = new SKColor(150, 168, 202, 190) };
        canvas.DrawText(variant == 3 ? "HRS         MIN         SEC" : "H          M          S",
            cx, cy + 27f, SKTextAlign.Center, ClockLabelFont, label);
    }

    // ---- Compass family: a compass rose with clock hands.
    private static void DrawCompassClock(SKCanvas canvas, SKColor accent, int variant, DateTime now)
    {
        float cx = CenterX;
        float cy = CenterY;
        float sec = now.Second + now.Millisecond / 1000f;
        float min = now.Minute + sec / 60f;
        float hr = (now.Hour % 12) + min / 60f;
        SKColor metal = variant == 2 ? new SKColor(230, 196, 120, 225) : accent;
        const float r = 27f;

        if (variant == 3)
        {
            using var half = new SKPaint
            {
                IsAntialias = true,
                Style = SKPaintStyle.Stroke,
                StrokeWidth = 2f,
                StrokeCap = SKStrokeCap.Round,
                Color = metal.WithAlpha(220),
            };
            canvas.DrawArc(SKRect.Create(cx - r, cy - r, r * 2f, r * 2f), 90f, hr / 12f * 180f, false, half);
            half.Color = new SKColor(255, 130, 150, 220);
            canvas.DrawArc(SKRect.Create(cx - r, cy - r, r * 2f, r * 2f), -90f, min / 60f * 180f, false, half);
            using var hand = new SKPaint
            {
                IsAntialias = true,
                Style = SKPaintStyle.Stroke,
                StrokeWidth = 1f,
                StrokeCap = SKStrokeCap.Round,
                Color = new SKColor(255, 130, 150, 200),
            };
            float sAngle = sec / 60f * MathF.PI * 2f - MathF.PI / 2f;
            canvas.DrawLine(cx, cy, cx + MathF.Cos(sAngle) * r, cy + MathF.Sin(sAngle) * r, hand);
            return;
        }

        using var ring = new SKPaint
        {
            IsAntialias = true,
            Style = SKPaintStyle.Stroke,
            StrokeWidth = 1.3f,
            Color = metal.WithAlpha(variant == 1 ? (byte)170 : (byte)190),
        };
        canvas.DrawCircle(cx, cy, r, ring);
        if (variant == 1)
        {
            using var diamond = new SKPaint { IsAntialias = true, Color = metal.WithAlpha(140) };
            for (int i = 0; i < 4; i++)
            {
                float a = (i * 90f + 45f) * MathF.PI / 180f;
                float px = cx + MathF.Cos(a) * (r - 5f);
                float py = cy + MathF.Sin(a) * (r - 5f);
                using var path = new SKPath();
                path.MoveTo(px, py - 2.4f);
                path.LineTo(px + 2.4f, py);
                path.LineTo(px, py + 2.4f);
                path.LineTo(px - 2.4f, py);
                path.Close();
                canvas.DrawPath(path, diamond);
            }
        }
        using var letter = new SKPaint { IsAntialias = true, Color = metal.WithAlpha(215) };
        canvas.DrawText("N", cx, cy - r + 11f, SKTextAlign.Center, RomanFaceFont, letter);
        canvas.DrawText("S", cx, cy + r - 1f, SKTextAlign.Center, RomanFaceFont, letter);
        canvas.DrawText("W", cx - r + 4f, cy + 2.5f, SKTextAlign.Center, RomanFaceFont, letter);
        canvas.DrawText("E", cx + r - 4f, cy + 2.5f, SKTextAlign.Center, RomanFaceFont, letter);
        DrawClockHands(canvas, cx, cy, r * 0.72f, metal, sec, min, hr);
    }

    // ---- Ring family: progress rings around the readout.
    private static void DrawRing(SKCanvas canvas, SKColor accent, int variant, DateTime now)
    {
        float cx = CenterX;
        float cy = CenterY;
        float sec = now.Second + now.Millisecond / 1000f;
        float min = now.Minute + sec / 60f;
        float hr = (now.Hour % 12) + min / 60f;
        using var arc = new SKPaint
        {
            IsAntialias = true,
            Style = SKPaintStyle.Stroke,
            StrokeWidth = variant == 3 ? 1.4f : 2.2f,
            StrokeCap = SKStrokeCap.Round,
        };

        switch (variant)
        {
            case 1:
            {
                arc.StrokeWidth = 1.8f;
                arc.Color = accent.WithAlpha(210);
                canvas.DrawArc(SKRect.Create(cx - 27f, cy - 27f, 54f, 54f), -90f, min / 60f * 360f, false, arc);
                arc.StrokeWidth = 1.2f;
                arc.Color = new SKColor(255, 130, 150, 200);
                canvas.DrawArc(SKRect.Create(cx - 21f, cy - 21f, 42f, 42f), -90f, sec / 60f * 360f, false, arc);
                break;
            }
            case 2:
            {
                using var track = new SKPaint
                {
                    IsAntialias = true,
                    Style = SKPaintStyle.Stroke,
                    StrokeWidth = 0.8f,
                    Color = new SKColor(255, 255, 255, 34),
                };
                float[] radii = { 28f, 23f, 18f };
                float[] fills = { hr / 12f, min / 60f, sec / 60f };
                SKColor[] colors =
                {
                    new SKColor(150, 200, 255, 200),
                    accent.WithAlpha(215),
                    new SKColor(255, 130, 150, 210),
                };
                for (int i = 0; i < 3; i++)
                {
                    float r = radii[i];
                    var rect = SKRect.Create(cx - r, cy - r, r * 2f, r * 2f);
                    canvas.DrawCircle(cx, cy, r, track);
                    arc.StrokeWidth = 1.4f;
                    arc.Color = colors[i];
                    canvas.DrawArc(rect, -90f + i * 6f, Math.Clamp(fills[i], 0f, 1f) * 344f, false, arc);
                }
                break;
            }
            case 3:
            {
                arc.Color = accent.WithAlpha(190);
                canvas.DrawArc(SKRect.Create(cx - 28f, cy - 28f, 56f, 56f), -90f, sec / 60f * 360f, false, arc);
                break;
            }
            default:
            {
                var rect = SKRect.Create(cx - 28f, cy - 28f, 56f, 56f);
                arc.Color = new SKColor(150, 200, 255, 200);
                canvas.DrawArc(rect, -90f, hr / 12f * 360f, false, arc);
                arc.Color = accent.WithAlpha(215);
                canvas.DrawArc(SKRect.Create(cx - 23f, cy - 23f, 46f, 46f), -90f, min / 60f * 360f, false, arc);
                arc.Color = new SKColor(255, 130, 150, 210);
                canvas.DrawArc(SKRect.Create(cx - 18f, cy - 18f, 36f, 36f), -90f, sec / 60f * 360f, false, arc);
                break;
            }
        }

        using var label = new SKPaint { IsAntialias = true, Color = new SKColor(224, 234, 252, 225) };
        canvas.DrawText(_time, cx, cy + 4f, SKTextAlign.Center, ClockSmallFont, label);
    }

    // ---- Stack family: the time stacked on separate lines.
    private static void DrawStack(SKCanvas canvas, SKColor accent, int variant)
    {
        float cx = CenterX;
        float cy = CenterY;
        if (variant == 0)
        {
            using var paint = new SKPaint { IsAntialias = true, Color = new SKColor(238, 244, 255, 240) };
            canvas.DrawText(_time[..2], cx, cy - 5f, SKTextAlign.Center, StackFont, paint);
            paint.Color = accent.WithAlpha(235);
            canvas.DrawText(_time[3..5], cx, cy + 12f, SKTextAlign.Center, StackFont, paint);
            paint.Color = new SKColor(160, 178, 214, 205);
            canvas.DrawText(_time[6..], cx, cy + 27f, SKTextAlign.Center, ClockSmallFont, paint);
            return;
        }

        using var wide = new SKPaint { IsAntialias = true, Color = new SKColor(238, 244, 255, 240) };
        canvas.DrawText(_time[..5], cx, cy + 3f, SKTextAlign.Center, StackFont, wide);
        wide.Color = accent.WithAlpha(230);
        canvas.DrawText(_time[6..], cx, cy + 22f, SKTextAlign.Center, ClockSmallFont, wide);
    }

    // ---- Neon family: gas-tube lettering, one flickering.
    private static void DrawNeon(SKCanvas canvas, SKColor accent, int variant, DateTime now)
    {
        string text = _time;
        float cx = CenterX;
        float cy = CenterY;
        SKColor tint = variant switch
        {
            1 => new SKColor(120, 235, 255),
            2 => new SKColor(255, 130, 200),
            _ => accent,
        };

        using var glow = new SKPaint
        {
            IsAntialias = true,
            Style = SKPaintStyle.Stroke,
            StrokeWidth = 4.5f,
            Color = tint.WithAlpha(70),
            MaskFilter = SKMaskFilter.CreateBlur(SKBlurStyle.Normal, 8f),
        };
        canvas.DrawText(text, cx, cy + 12f, SKTextAlign.Center, ClockFont, glow);

        if (variant == 3)
        {
            using var broken = new SKPaint
            {
                IsAntialias = true,
                Style = SKPaintStyle.Stroke,
                StrokeWidth = 1.2f,
                Color = tint,
            };
            float width = ClockFont.MeasureText(text);
            float x = cx - width * 0.5f;
            for (int i = 0; i < text.Length; i++)
            {
                bool dark = (now.Second * 7 + i * 31) % 5 == 0;
                broken.Color = tint.WithAlpha(dark ? (byte)60 : (byte)235);
                string glyph = text[i].ToString();
                float advance = ClockFont.MeasureText(glyph);
                canvas.DrawText(glyph, x + advance * 0.5f, cy + 12f, SKTextAlign.Center, ClockFont, broken);
                x += advance;
            }
            return;
        }

        using var core = new SKPaint
        {
            IsAntialias = true,
            Style = SKPaintStyle.Stroke,
            StrokeWidth = 1.1f,
            Color = new SKColor(244, 250, 255, 235),
        };
        canvas.DrawText(text, cx, cy + 12f, SKTextAlign.Center, ClockFont, core);
        using var fill = new SKPaint { IsAntialias = true, Color = tint.WithAlpha(185) };
        canvas.DrawText(text, cx, cy + 12f, SKTextAlign.Center, ClockFont, fill);
    }
}
