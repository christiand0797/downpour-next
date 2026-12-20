using SkiaSharp;

namespace Downpour_Desktop.Visuals;

/// <summary>Shared helpers for the expansion pack of themes (all in design space, additive glow by default).</summary>
internal abstract class PackTheme : VisualTheme
{
    /// <summary>One shared small monospace face; themes never rebuild a font per frame.</summary>
    protected static readonly SKFont Micro7 = Mono(7f);

    protected static SKColor Hue(float hue, byte alpha = 255) => Rgb(hue, 0.72f, 1f, alpha);

    protected static SKPoint Polar(SKPoint centre, float angle, float radius) =>
        new(centre.X + MathF.Cos(angle) * radius, centre.Y + MathF.Sin(angle) * radius);

    protected static void GlowDot(SKCanvas canvas, float x, float y, float radius, SKColor colour)
    {
        Glow(canvas, new SKPoint(x, y), radius, colour);
        using var core = new SKPaint
        {
            IsAntialias = true,
            Color = colour.WithAlpha((byte)Math.Min(255, colour.Alpha + 120)),
        };
        canvas.DrawCircle(x, y, MathF.Max(0.6f, radius * 0.11f), core);
    }

    protected void WobblyRing(
        SKCanvas canvas, SKPoint centre, float radius, int lobes, float phase, float wobble, SKColor colour, float width)
    {
        using var path = new SKPath();
        const int segments = 150;
        for (int i = 0; i <= segments; i++)
        {
            float a = i / (float)segments * MathF.PI * 2f;
            float r = radius + MathF.Sin(a * lobes + phase) * wobble
                + MathF.Sin(a * (lobes + 4) - phase * 1.6f) * wobble * 0.34f;
            float x = centre.X + MathF.Cos(a) * r;
            float y = centre.Y + MathF.Sin(a) * r;
            if (i == 0) path.MoveTo(x, y);
            else path.LineTo(x, y);
        }
        path.Close();
        canvas.DrawPath(path, Stroke(colour.WithAlpha((byte)(colour.Alpha / 3)), width * 4.2f));
        canvas.DrawPath(path, Stroke(colour, width));
    }

    /// <summary>
    /// A real six-sided ring: six straight edges between six distorted vertices, so the corners stay sharp. The
    /// vertex radii carry the spectrum and a slow wobble, which bends the edges without turning the shape into a blob.
    /// </summary>
    protected void HexRing(
        SKCanvas canvas, SKPoint centre, float radius, float rotation, VisualFrame frame,
        float amplitude, SKColor colour, float width)
    {
        Span<SKPoint> corners = stackalloc SKPoint[6];
        float t = (float)frame.Clock;
        for (int i = 0; i < 6; i++)
        {
            float a = rotation + i / 6f * MathF.PI * 2f;
            float wobble = MathF.Sin(a * 2f + t * 0.35f) * amplitude * 0.45f
                + frame.Bands[(i * 10) % VisualFrame.BandCount] * amplitude * 0.85f;
            corners[i] = Polar(centre, a, radius + wobble);
        }
        using var path = new SKPath();
        path.MoveTo(corners[0]);
        for (int i = 1; i < 6; i++) path.LineTo(corners[i]);
        path.Close();
        canvas.DrawPath(path, Stroke(colour.WithAlpha((byte)(colour.Alpha / 3)), width * 4f));
        canvas.DrawPath(path, Stroke(colour, width));
    }
}

// --------------------------------------------------------------------------- wiggle ring

internal sealed class WiggleRingVisual : PackTheme
{
    private readonly struct Shock
    {
        public readonly float Start;
        public readonly float Strength;
        public Shock(float start, float strength) { Start = start; Strength = strength; }
    }

    private readonly Shock[] _shocks = new Shock[6];
    private int _shockCursor;
    private double _lastShock = -10;

    public override string Name => "wiggle-ring";
    public override string Title => "WIGGLE RING";
    public override SKColor Accent => new(92, 238, 255);

    public override void Draw(SKCanvas canvas, VisualFrame frame, float width, float height)
    {
        canvas.Clear(new SKColor(2, 4, 11));
        float t = (float)frame.Clock;
        var centre = new SKPoint(width * 0.5f, height * 0.5f);
        float unit = MathF.Min(width, height);
        float baseR = unit * 0.19f;
        float bass = Math.Clamp(frame.Bass, 0f, 1f);
        float kick = Math.Clamp(frame.KickEnv, 0f, 1f);
        float pulse = Math.Clamp(frame.Pulse, 0f, 1f);
        float energy = Math.Clamp(bass * 0.55f + pulse * 0.25f + frame.Level * 0.2f, 0f, 1f);

        // Deep field: a blue reactor wash and drifting dust, always behind the instrument.
        Glow(canvas, centre, unit * 0.62f, new SKColor(18, 62, 120, 34));
        for (int i = 0; i < 72; i++)
        {
            float x = Hash(i, 2, 3.1f) * width;
            float y = Hash(i, 7, 8.4f) * height;
            byte alpha = (byte)(32 + Hash(i, 11, 1.3f) * 55);
            canvas.DrawCircle(x, y, 0.5f + Hash(i, 13, 5.2f) * 1.3f,
                Fill(new SKColor(130, 180, 240, alpha)));
        }

        // Three counter-rotating gyro rings. The ellipses are deliberately flattened and tilted so the
        // instrument reads as a machine in orbit instead of flat concentric circles.
        for (int ring = 0; ring < 3; ring++)
        {
            float radius = baseR * (1.12f + ring * 0.28f) + bass * baseR * (0.06f + ring * 0.035f);
            var rect = SKRect.Create(centre.X - radius, centre.Y - radius * 0.46f, radius * 2f, radius * 0.92f);
            var glowColour = ring == 1 ? new SKColor(255, 92, 214, 34) : new SKColor(70, 220, 255, 30);
            var lineColour = ring == 1 ? new SKColor(255, 104, 222, 205) : new SKColor(86, 232, 255, 210);
            canvas.Save();
            canvas.RotateDegrees(MathF.Sin(t * (0.15f + ring * 0.04f) + ring * 1.6f) * 20f, centre.X, centre.Y);
            canvas.RotateDegrees(t * (ring == 1 ? -12f : 9f) + ring * 61f, centre.X, centre.Y);
            for (int segment = 0; segment < 3; segment++)
            {
                float start = segment * 120f + t * (ring == 1 ? -39f : 32f) + ring * 17f;
                float sweep = 72f - ring * 7f + bass * 12f;
                canvas.DrawArc(rect, start, sweep, false, Stroke(glowColour, 8f + ring * 2f));
                canvas.DrawArc(rect, start, sweep, false,
                    Stroke(lineColour.WithAlpha((byte)(135 + energy * 95)), 1.5f + ring * 0.35f));
            }
            canvas.Restore();
        }

        // Bass shockwaves: hexagonal rings thrown out on a kick, so the low end has a physical hit.
        if (frame.Kick && t - _lastShock >= 0.22)
        {
            _lastShock = t;
            _shocks[_shockCursor] = new Shock(t, Math.Clamp(0.45f + bass * 0.55f, 0f, 1f));
            _shockCursor = (_shockCursor + 1) % _shocks.Length;
        }
        for (int i = 0; i < _shocks.Length; i++)
        {
            ref readonly var shock = ref _shocks[i];
            if (shock.Strength <= 0f) continue;
            float age = t - shock.Start;
            if (age < 0f || age > 1.2f) continue;
            float u = age / 1.2f;
            float radius = baseR * (0.82f + u * (2.5f + shock.Strength * 1.1f));
            byte alpha = (byte)((1f - u) * (1f - u) * (70 + shock.Strength * 60));
            ShockHex(canvas, centre, radius, t * 0.25f + i * 0.3f,
                new SKColor(86, 226, 255, alpha), 1.4f + shock.Strength * 1.4f);
        }

        // Filaments tie the live spectrum to the core without filling the frame.
        for (int i = 0; i < VisualFrame.BandCount; i += 8)
        {
            float a = i / (float)VisualFrame.BandCount * MathF.PI * 2f - MathF.PI / 2f;
            float band = frame.Bands[i];
            if (band < 0.12f) continue;
            var edge = Polar(centre, a, baseR * 1.74f);
            var bend = Polar(centre, a + 0.08f, baseR * (0.62f + band * 0.22f));
            using var path = new SKPath();
            path.MoveTo(edge);
            path.QuadTo(bend, centre);
            canvas.DrawPath(path, Stroke(new SKColor(80, 220, 255, (byte)(18 + band * 42)), 1f));
        }

        // Hex containment frame and its star braces.
        Span<SKPoint> hex = stackalloc SKPoint[6];
        for (int i = 0; i < 6; i++)
            hex[i] = Polar(centre, -MathF.PI / 2f + i * MathF.PI / 3f + t * 0.035f, baseR * 1.88f);
        for (int i = 0; i < 6; i++)
        {
            canvas.DrawLine(hex[i], hex[(i + 1) % 6], Stroke(new SKColor(100, 210, 255, 58), 1f));
            canvas.DrawLine(hex[i], hex[(i + 2) % 6], Stroke(new SKColor(190, 100, 240, 26), 0.8f));
            GlowDot(canvas, hex[i].X, hex[i].Y, 4.2f, new SKColor(150, 242, 255, 115));
        }

        // Spectrum spikes with a cooled inner echo and a bright tip per significant band.
        for (int i = 0; i < VisualFrame.BandCount; i++)
        {
            float a = i / (float)VisualFrame.BandCount * MathF.PI * 2f - MathF.PI / 2f;
            float band = frame.Bands[i];
            float r0 = baseR * 1.72f;
            float r1 = r0 + 4f + band * 38f + bass * 6f;
            var start = Polar(centre, a, r0);
            var end = Polar(centre, a, r1);
            var colour = Rgb(0.50f + i / (float)VisualFrame.BandCount * 0.34f, 0.78f, 0.98f,
                (byte)(90 + band * 140));
            canvas.DrawLine(start, end, Stroke(colour.WithAlpha((byte)(colour.Alpha / 4)), 4.4f));
            canvas.DrawLine(start, end, Stroke(colour, 1.5f));
            var echo = Polar(centre, a + 0.025f, r0 - 8f - band * 12f);
            canvas.DrawLine(Polar(centre, a, r0 - 2f), echo,
                Stroke(new SKColor(90, 140, 220, 55), 0.8f));
            if (band > 0.55f) GlowDot(canvas, end.X, end.Y, 4.5f + band * 3f, colour);
        }

        // Sweep line and four orbital sentinels.
        float sweepAngle = t * 0.72f;
        canvas.DrawLine(centre, Polar(centre, sweepAngle, baseR * 1.96f),
            Stroke(new SKColor(120, 240, 255, 40), 1f));
        GlowDot(canvas, Polar(centre, sweepAngle, baseR * 1.96f).X,
            Polar(centre, sweepAngle, baseR * 1.96f).Y, 5f, new SKColor(120, 240, 255, 140));
        for (int i = 0; i < 4; i++)
        {
            float a = t * (0.44f + i * 0.06f) + i * MathF.PI * 0.5f;
            float r = baseR * (1.32f + 0.12f * MathF.Sin(t * 0.23f + i));
            var p = Polar(centre, a, r);
            GlowDot(canvas, p.X, p.Y, 5f + pulse * 4f,
                new SKColor(255, 110, 220, (byte)(100 + pulse * 110)));
        }

        // Core: a hot plasma iris with a rotating tri-blade aperture. It grows and whitens on bass,
        // but stays an element-level pulse rather than a frame flash.
        float coreR = baseR * (0.33f + bass * 0.10f + kick * 0.12f);
        using (var shader = SKShader.CreateRadialGradient(
                   centre, coreR * 1.8f,
                   [new SKColor(210, 255, 255, 235), new SKColor(58, 205, 255, 160), new SKColor(20, 70, 150, 0)],
                   [0f, 0.38f, 1f], SKShaderTileMode.Clamp))
        using (var paint = new SKPaint { Shader = shader, BlendMode = SKBlendMode.Plus, IsAntialias = true })
            canvas.DrawCircle(centre, coreR * 1.8f, paint);
        for (int i = 0; i < 3; i++)
        {
            var iris = SKRect.Create(centre.X - coreR, centre.Y - coreR, coreR * 2f, coreR * 2f);
            float start = t * 46f + i * 120f;
            canvas.DrawArc(iris, start, 74f, false,
                Stroke(new SKColor(210, 255, 255, 190), 2.4f + kick * 1.2f));
            var end = Polar(centre, (start + 74f) * MathF.PI / 180f, coreR);
            GlowDot(canvas, end.X, end.Y, 3.5f, new SKColor(120, 245, 255, 160));
        }
        canvas.DrawCircle(centre, coreR * 0.40f, Fill(new SKColor(240, 255, 255, (byte)(215 + kick * 40))));

        // Kick sparks: short radial streaks, only while the transient is alive.
        if (kick > 0.25f)
        {
            for (int i = 0; i < 12; i++)
            {
                float a = Hash(i, 3, 1.7f) * MathF.PI * 2f + t * 0.35f;
                float r0 = baseR * (0.75f + Hash(i, 7, 2.1f) * 1.2f);
                float r1 = r0 + 16f + kick * 48f;
                canvas.DrawLine(Polar(centre, a, r0), Polar(centre, a, r1),
                    Stroke(new SKColor(130, 245, 255, (byte)(kick * 130)), 1.2f));
            }
        }
    }

    private void ShockHex(SKCanvas canvas, SKPoint centre, float radius, float rotation, SKColor colour, float width)
    {
        using var path = new SKPath();
        for (int i = 0; i <= 6; i++)
        {
            var p = Polar(centre, rotation + i / 6f * MathF.PI * 2f, radius);
            if (i == 0) path.MoveTo(p);
            else path.LineTo(p);
        }
        canvas.DrawPath(path, Stroke(colour.WithAlpha((byte)(colour.Alpha / 4)), width * 4f));
        canvas.DrawPath(path, Stroke(colour, width));
    }
}

// --------------------------------------------------------------------------- hex rings

internal sealed class HexRingsVisual : PackTheme
{
    public override string Name => "hex-rings";
    public override string Title => "HEX RINGS";
    public override SKColor Accent => new(168, 112, 255);

    public override void Draw(SKCanvas canvas, VisualFrame frame, float width, float height)
    {
        canvas.Clear(new SKColor(2, 3, 9));
        float t = (float)frame.Clock;
        var centre = new SKPoint(width * 0.5f, height * 0.5f);
        float unit = MathF.Min(width, height) * 0.5f;

        // Faint orbital guides and tick marks, like the reference's gyroscope.
        for (int i = 1; i <= 5; i++)
            canvas.DrawCircle(centre, unit * i * 0.19f, Stroke(new SKColor(90, 140, 190, 34), 1f));
        for (int i = 0; i < 96; i++)
        {
            float a = i / 96f * MathF.PI * 2f;
            float r0 = unit * 0.86f;
            float r1 = r0 + (i % 8 == 0 ? 7f : 3f);
            canvas.DrawLine(Polar(centre, a, r0).X, Polar(centre, a, r0).Y,
                Polar(centre, a, r1).X, Polar(centre, a, r1).Y, Stroke(new SKColor(150, 190, 230, 60), 1.1f));
        }
        for (int i = 0; i < 120; i++)
        {
            float x = Hash(i, 3, 5.1f) * width;
            float y = Hash(i, 8, 2.7f) * height;
            canvas.DrawCircle(x, y, 0.6f + Hash(i, 1, 9.4f) * 1.3f, Fill(new SKColor(200, 220, 255, 90)));
        }

        // Inner vortex: a spiral of short arcs around the core.
        for (int i = 0; i < 110; i++)
        {
            float a = i * 0.29f + t * 0.55f;
            float r0 = 10f + i * 0.72f;
            var p0 = Polar(centre, a, r0);
            var p1 = Polar(centre, a + 0.28f, r0 * 1.18f);
            var mid = Polar(centre, a + 0.14f, r0 * 1.32f);
            using var path = new SKPath();
            path.MoveTo(p0);
            path.QuadTo(mid, p1);
            canvas.DrawPath(path, Stroke(new SKColor(60, 220, 220, 42), 1.1f));
        }
        Glow(canvas, centre, unit * 0.22f, new SKColor(40, 230, 220, 40));

        float wobble = 4f + frame.Bass * 9f + frame.Level * 5f;
        HexRing(canvas, centre, unit * 0.62f, t * 0.16f, frame, wobble, new SKColor(176, 92, 255, 235), 3.3f);
        HexRing(canvas, centre, unit * 0.50f, -t * 0.22f + 0.2f, frame, wobble * 0.8f, new SKColor(255, 90, 190, 230), 2.6f);
        HexRing(canvas, centre, unit * 0.40f, t * 0.3f + 0.5f, frame, wobble * 0.6f, new SKColor(72, 240, 220, 225), 2.1f);
    }
}

// --------------------------------------------------------------------------- spectrum hud

internal sealed class SpectrumHudVisual : PackTheme
{
    private readonly SKFont _tiny = Mono(8f);
    private readonly SKFont _micro = Mono(6.5f);

    public override string Name => "spectrum-hud";
    public override string Title => "SPECTRUM HUD";
    public override SKColor Accent => new(110, 232, 255);

    public override void Draw(SKCanvas canvas, VisualFrame frame, float width, float height)
    {
        canvas.Clear(new SKColor(2, 4, 9));
        float t = (float)frame.Clock;
        for (int i = 0; i < 200; i++)
        {
            float x = Hash(i, 4, 1.3f) * width;
            float y = Hash(i, 9, 6.2f) * height;
            canvas.DrawCircle(x, y, 0.4f + Hash(i, 2, 8.8f) * 1.5f, Fill(new SKColor(150, 190, 255, 70)));
        }
        Glow(canvas, new SKPoint(width * 0.22f, height * 0.45f), 210, new SKColor(70, 90, 200, 26));

        var border = new SKRect(56, 30, width - 56, height - 58);
        canvas.DrawRoundRect(border, 10, 10, Stroke(new SKColor(120, 215, 255, 120), 1.4f));
        canvas.DrawRoundRect(new SKRect(border.Left + 7, border.Top + 7, border.Right - 7, border.Bottom - 7), 7, 7,
            Stroke(new SKColor(120, 215, 255, 40), 0.9f));

        float baseline = height * 0.56f;
        float barW = width * 0.64f / VisualFrame.BandCount;
        for (int i = 0; i < VisualFrame.BandCount; i++)
        {
            int band = Math.Min(i, VisualFrame.BandCount - 1 - i) * 2;
            float energy = frame.Bands[Math.Min(VisualFrame.BandCount - 1, band)];
            float h = 6f + energy * height * 0.24f;
            float x = width * 0.5f + (i - VisualFrame.BandCount * 0.5f) * barW;
            var colour = Rgb(0.5f + i / (float)VisualFrame.BandCount * 0.52f, 0.72f, 1f, (byte)(150 + energy * 90));
            canvas.DrawRoundRect(new SKRect(x, baseline - h, x + barW * 0.62f, baseline), 1.2f, 1.2f, Fill(colour));
            canvas.DrawRect(x, baseline + 3f, barW * 0.62f, 1.4f, Fill(new SKColor(255, 120, 220, 110)));
        }

        // Oscilloscope line under the bars.
        using (var wave = new SKPath())
        {
            for (int i = 0; i < VisualFrame.WaveformPoints; i++)
            {
                float x = width * 0.18f + i / (float)(VisualFrame.WaveformPoints - 1) * width * 0.64f;
                float y = height * 0.72f + frame.Waveform[i] * height * 0.07f
                    + MathF.Sin(i * 0.2f + t * 1.2f) * 1.4f;
                if (i == 0) wave.MoveTo(x, y);
                else wave.LineTo(x, y);
            }
            canvas.DrawPath(wave, Stroke(new SKColor(235, 245, 255, 220), 1.8f));
        }

        using var label = new SKPaint { IsAntialias = true, Color = new SKColor(210, 228, 255, 225) };
        canvas.DrawText("FFT AUDIO VISUALISER", 74, 58, SKTextAlign.Left, _tiny, label);
        string tempo = frame.Tempo > 1f ? $"{MathF.Round(frame.Tempo):0}" : "---";
        canvas.DrawText($"BPM: {tempo} / KEY: AMIN", width - 74, 58, SKTextAlign.Right, _tiny, label);
        canvas.DrawText("TRACK: LIVE INPUT", width * 0.5f, height * 0.90f, SKTextAlign.Center, _micro,
            new SKPaint { IsAntialias = true, Color = new SKColor(170, 190, 225, 170) });

        for (int i = 0; i < 22; i++)
        {
            bool lit = i < 22 * Math.Clamp(frame.Level * 1.4f, 0f, 1f);
            var c = lit ? new SKColor(120, 235, 255, 170) : new SKColor(120, 235, 255, 35);
            canvas.DrawRect(74 + i * 12f, height - 78, 6f, 1.6f, Fill(c));
        }
    }
}

// --------------------------------------------------------------------------- neural storm

internal sealed class NeuralStormVisual : PackTheme
{
    public override string Name => "neural-storm";
    public override string Title => "NEURAL STORM";
    public override SKColor Accent => new(255, 140, 210);

    public override void Draw(SKCanvas canvas, VisualFrame frame, float width, float height)
    {
        canvas.Clear(new SKColor(2, 2, 6));
        float t = (float)frame.Clock;
        var centre = new SKPoint(width * 0.5f, height * 0.52f);
        float energy = Math.Clamp(frame.Level * 0.7f + frame.Bass * 0.5f, 0f, 1f);

        for (int i = 0; i < 160; i++)
        {
            float x = Hash(i, 5, 3.7f) * width;
            float y = Hash(i, 1, 9.3f) * height;
            float a = 40f + Hash(i, 9, 2.2f) * 90f;
            canvas.DrawCircle(x, y, 0.5f + Hash(i, 7, 4.1f) * 1.4f, Fill(new SKColor(200, 210, 255, (byte)a)));
        }

        int trunks = 7;
        for (int i = 0; i < trunks; i++)
        {
            float angle = i / (float)trunks * MathF.PI * 2f + MathF.Sin(t * 0.21f + i) * 0.18f;
            Branch(canvas, centre.X, centre.Y, angle, (MathF.Min(width, height) * 0.30f) * (0.8f + energy * 0.4f),
                3, i * 13.7f + 2.1f, t, energy);
        }
        Glow(canvas, centre, 46f + frame.Bass * 18f, new SKColor(90, 240, 255, 90));
        canvas.DrawCircle(centre, 3.4f, Fill(new SKColor(230, 255, 255, 240)));
    }

    private void Branch(
        SKCanvas canvas, float x, float y, float angle, float length, int depth, float seed, float t, float energy)
    {
        if (depth <= 0 || length < 5f) return;
        using var path = new SKPath();
        path.MoveTo(x, y);
        const int steps = 8;
        float endX = x;
        float endY = y;
        for (int i = 1; i <= steps; i++)
        {
            float f = i / (float)steps;
            float jitter = (Hash(seed + depth * 7.3f, i, 2.3f) - 0.5f) * length * 0.30f;
            float a = angle + jitter / MathF.Max(length * f, 1f)
                + MathF.Sin(t * 1.1f + seed + i * 0.7f) * 0.055f;
            endX = x + MathF.Cos(a) * length * f;
            endY = y + MathF.Sin(a) * length * f;
            path.LineTo(endX, endY);
        }
        var colour = Rgb(depth >= 3 ? 0.52f : 0.90f, 0.62f, 1f, (byte)(80 + depth * 26));
        canvas.DrawPath(path, Stroke(colour.WithAlpha((byte)(colour.Alpha / 3)), 9f + depth * 4f));
        canvas.DrawPath(path, Stroke(colour, 0.9f + depth * 0.4f));
        if (depth >= 2 || energy > 0.2f)
            GlowDot(canvas, endX, endY, 10f + depth * 5f + energy * 6f, Rgb(depth >= 3 ? 0.52f : 0.88f, 0.5f, 1f, 95));

        if (depth <= 1) return;
        int children = 2 + (int)(Hash(seed, depth, 1.9f) * 2f);
        for (int c = 0; c < children; c++)
        {
            float spread = 0.48f + Hash(seed + c * 3.1f, depth, 4.4f) * 0.72f;
            float next = angle + (c - (children - 1) * 0.5f) * spread;
            Branch(canvas, endX, endY, next, length * (0.56f + Hash(seed, c, 7.1f) * 0.22f),
                depth - 1, seed + c * 5.7f + 1.3f, t, energy);
        }
    }
}

// --------------------------------------------------------------------------- bass reactor

internal sealed class BassReactorVisual : PackTheme
{
    private readonly SKFont _micro = Mono(6.5f);

    private readonly struct Shock
    {
        public readonly float Start;
        public readonly float Strength;
        public Shock(float start, float strength) { Start = start; Strength = strength; }
    }

    private readonly Shock[] _shocks = new Shock[5];
    private int _shockCursor;
    private double _lastShock = -10;

    public override string Name => "bass-reactor";
    public override string Title => "BASS REACTOR";
    public override SKColor Accent => new(120, 240, 255);

    public override void Draw(SKCanvas canvas, VisualFrame frame, float width, float height)
    {
        canvas.Clear(new SKColor(1, 5, 10));
        float t = (float)frame.Clock;
        var centre = new SKPoint(width * 0.5f, height * 0.52f);
        float bass = Math.Clamp(frame.Bass, 0f, 1f);
        float energy = Math.Clamp(frame.Level, 0f, 1f);
        float kick = Math.Clamp(frame.KickEnv, 0f, 1f);

        Glow(canvas, centre, 330f, new SKColor(14, 86, 130, 30));

        // Radial HUD grid.
        for (int i = 0; i < 24; i++)
        {
            float a = i / 24f * MathF.PI * 2f;
            canvas.DrawLine(centre, Polar(centre, a, 300f),
                Stroke(new SKColor(60, 200, 230, 16), 0.8f));
        }

        // Containment is now a set of segmented, counter-rotating arcs instead of four closed circles.
        for (int i = 0; i < 4; i++)
        {
            float radius = 74f + i * 30f + bass * (10f + i * 7f);
            var rect = SKRect.Create(centre.X - radius, centre.Y - radius, radius * 2f, radius * 2f);
            for (int segment = 0; segment < 3; segment++)
            {
                float start = segment * 120f + t * (i % 2 == 0 ? 18f : -14f) + i * 19f;
                float sweep = 68f + bass * 12f;
                var colour = i % 2 == 0 ? new SKColor(70, 220, 255, 190) : new SKColor(255, 145, 90, 175);
                canvas.DrawArc(rect, start, sweep, false, Stroke(colour.WithAlpha(28), 8f));
                canvas.DrawArc(rect, start, sweep, false, Stroke(colour, 1.5f));
            }
        }

        // Side vents lengthen with bass and brighten at their tips on a kick.
        for (int i = 0; i < 6; i++)
        {
            float a = i / 6f * MathF.PI * 2f + t * 0.22f;
            float near = 96f + bass * 15f;
            float far = near + 72f + bass * 95f + frame.Bands[(i * 9) % VisualFrame.BandCount] * 26f;
            var p0 = Polar(centre, a - 0.035f, near);
            var p1 = Polar(centre, a + 0.035f, near);
            var p2 = Polar(centre, a + 0.010f, far);
            var p3 = Polar(centre, a - 0.010f, far);
            using var path = new SKPath();
            path.MoveTo(p0);
            path.LineTo(p1);
            path.LineTo(p2);
            path.LineTo(p3);
            path.Close();
            canvas.DrawPath(path, Fill(new SKColor(90, 240, 255, (byte)(18 + bass * 34 + kick * 20))));
            if (kick > 0.2f) GlowDot(canvas, Polar(centre, a, far).X, Polar(centre, a, far).Y,
                4f + kick * 4f, new SKColor(120, 245, 255, 150));
        }

        // Kick shockwaves propagate through the containment field.
        if (frame.Kick && t - _lastShock >= 0.24)
        {
            _lastShock = t;
            _shocks[_shockCursor] = new Shock(t, Math.Clamp(0.5f + bass * 0.5f, 0f, 1f));
            _shockCursor = (_shockCursor + 1) % _shocks.Length;
        }
        for (int i = 0; i < _shocks.Length; i++)
        {
            ref readonly var shock = ref _shocks[i];
            if (shock.Strength <= 0f) continue;
            float age = t - shock.Start;
            if (age < 0f || age > 1.3f) continue;
            float u = age / 1.3f;
            float radius = 78f + u * (250f + shock.Strength * 90f);
            byte alpha = (byte)((1f - u) * (1f - u) * (55 + shock.Strength * 55));
            canvas.DrawCircle(centre, radius, Stroke(new SKColor(90, 235, 255, alpha), 1.6f + u * 2f));
            canvas.DrawCircle(centre, radius * 0.96f, Stroke(new SKColor(255, 155, 90, (byte)(alpha * 0.55f)), 1f));
        }

        // Plasma core with a live scale and a rotating tri-blade aperture.
        float coreR = 66f + bass * 32f + kick * 24f;
        using (var shader = SKShader.CreateRadialGradient(
                   centre, coreR,
                   [new SKColor(220, 255, 255, 235), new SKColor(60, 220, 255, 180), new SKColor(10, 90, 160, 0)],
                   [0f, 0.42f, 1f], SKShaderTileMode.Clamp))
        using (var core = new SKPaint { Shader = shader, IsAntialias = true, BlendMode = SKBlendMode.Plus })
            canvas.DrawCircle(centre, coreR, core);
        for (int i = 0; i < 3; i++)
        {
            var iris = SKRect.Create(centre.X - 34f, centre.Y - 34f, 68f, 68f);
            float start = t * 40f + i * 120f;
            canvas.DrawArc(iris, start, 78f, false, Stroke(new SKColor(210, 255, 255, 180), 2f));
        }
        canvas.DrawCircle(centre, 20f + kick * 6f, Fill(new SKColor(235, 255, 255, 235)));

        // Band ticks around the outer ring, mirrored inward.
        for (int i = 0; i < VisualFrame.BandCount; i++)
        {
            float a = i / (float)VisualFrame.BandCount * MathF.PI * 2f - MathF.PI / 2f;
            float r0 = 208f + bass * 24f;
            float r1 = r0 + 4f + frame.Bands[i] * 36f;
            var start = Polar(centre, a, r0);
            var end = Polar(centre, a, r1);
            var colour = i % 3 == 0 ? new SKColor(255, 150, 90, 195) : new SKColor(110, 238, 255, 180);
            canvas.DrawLine(start, end, Stroke(colour.WithAlpha(45), 4f));
            canvas.DrawLine(start, end, Stroke(colour, 1.4f));
            if (frame.Bands[i] > 0.6f) GlowDot(canvas, end.X, end.Y, 4f, colour);
        }

        // Orbiting sentinels.
        for (int i = 0; i < 3; i++)
        {
            float a = t * (0.52f + i * 0.08f) + i * 2.1f;
            float r = 140f + bass * 24f + MathF.Sin(t * 0.3f + i) * 16f;
            var p = Polar(centre, a, r);
            GlowDot(canvas, p.X, p.Y, 4.5f + kick * 3f, new SKColor(255, 130, 220, 120));
        }

        using var label = new SKPaint { IsAntialias = true, Color = new SKColor(150, 235, 255, 215) };
        canvas.DrawText("CONTAINMENT  ACTIVE", 40, height - 44, SKTextAlign.Left, _micro, label);
        canvas.DrawText($"CORE  {MathF.Round(60 + bass * 38):0}%   FLUX  {MathF.Round(energy * 100):0}%",
            width - 40, height - 44, SKTextAlign.Right, _micro, label);
        canvas.DrawText("BASS REACTOR  /  MK-III", 40, 46, SKTextAlign.Left, _micro, label);
    }
}

// --------------------------------------------------------------------------- glitch core

internal sealed class GlitchCoreVisual : PackTheme
{
    private readonly SKFont _micro = Mono(7f);

    public override string Name => "glitch-core";
    public override string Title => "GLITCH CORE";
    public override SKColor Accent => new(255, 80, 180);

    public override void Draw(SKCanvas canvas, VisualFrame frame, float width, float height)
    {
        canvas.Clear(new SKColor(7, 2, 12));
        float t = (float)frame.Clock;
        float hit = Math.Clamp(frame.Pulse * 0.75f + frame.Treble * 0.45f, 0f, 1f);
        int frameSeed = (int)(t * 14f);

        // Block field built from the spectrum, each cell offset by its own hash.
        int cols = 16, rows = 9;
        float cw = width / cols, ch = height / rows;
        for (int y = 0; y < rows; y++)
        for (int x = 0; x < cols; x++)
        {
            float h = Hash(x, y, frameSeed * 0.37f + 1.1f);
            if (h < 0.42f) continue;
            float energy = frame.Bands[(x + y * cols) % VisualFrame.BandCount];
            float dx = (Hash(x, y, frameSeed * 0.11f) - 0.5f) * 30f * hit;
            var colour = Rgb(0.86f + h * 0.14f, 0.55f + h * 0.3f, 0.5f + energy * 0.5f, (byte)(30 + energy * 90));
            canvas.DrawRect(x * cw + dx, y * ch, cw * (0.4f + h * 0.5f), ch * 0.32f, Fill(colour));
        }

        // RGB-split core panels.
        var core = new SKRect(width * 0.30f, height * 0.30f, width * 0.70f, height * 0.70f);
        for (int i = 0; i < 3; i++)
        {
            float dx = (i - 1) * (6f + hit * 22f);
            var tint = i switch
            {
                0 => new SKColor(255, 40, 90, 150),
                1 => new SKColor(40, 255, 190, 150),
                _ => new SKColor(80, 120, 255, 150),
            };
            canvas.DrawRect(core.Left + dx, core.Top, core.Width, core.Height, Stroke(tint, 2.4f));
            canvas.DrawRect(core.Left + dx * 0.5f, core.Top + 14, core.Width, core.Height - 28, Stroke(tint.WithAlpha(70), 1f));
        }
        for (int i = 0; i < 9; i++)
        {
            float y = core.Top + i / 9f * core.Height;
            float h = 2f + Hash(i, frameSeed, 3.2f) * 12f;
            float dx = (Hash(i, frameSeed, 7.7f) - 0.5f) * (10f + hit * 60f);
            canvas.DrawRect(core.Left + dx, y, core.Width, h, Fill(new SKColor(190, 220, 255, 30)));
        }

        // Corrupted caption.
        using var paint = new SKPaint { IsAntialias = true, Color = new SKColor(255, 120, 200, 210) };
        float jitter = (Hash(frameSeed, 3, 8.1f) - 0.5f) * 6f;
        canvas.DrawText("SIGNAL  INTEGRITY  ##  LOST", 30 + jitter, height - 34, SKTextAlign.Left, _micro, paint);
        canvas.DrawText("RECONSTRUCTING", width - 30 - jitter, height - 34, SKTextAlign.Right, _micro, paint);
        for (int i = 0; i < 12; i++)
        {
            float y = 20 + i * 44f;
            canvas.DrawRect(0, y, width, 1.4f, Fill(new SKColor(120, 200, 255, 22)));
        }
        canvas.DrawRect(0, (t * 90f) % height, width, 3f, Fill(new SKColor(255, 255, 255, 26)));
    }
}

// --------------------------------------------------------------------------- signal loss

internal sealed class SignalLossVisual : PackTheme
{
    private readonly SKFont _font = Mono(20f);
    private readonly SKFont _micro = Mono(7f);

    public override string Name => "signal-loss";
    public override string Title => "SIGNAL LOSS";
    public override SKColor Accent => new(220, 240, 255);

    public override void Draw(SKCanvas canvas, VisualFrame frame, float width, float height)
    {
        canvas.Clear(new SKColor(6, 6, 8));
        float t = (float)frame.Clock;
        int seed = (int)(t * 24f);

        // Static: short bright dashes, deterministic per 1/24 s so it crawls rather than strobes.
        for (int i = 0; i < 900; i++)
        {
            float x = Hash(i, seed, 1.7f) * width;
            float y = Hash(i + 3000, seed, 4.9f) * height;
            float w = 1f + Hash(i, seed, 8.2f) * 9f;
            byte a = (byte)(18 + Hash(i, seed, 2.6f) * 120);
            canvas.DrawRect(x, y, w, 1.4f, Fill(new SKColor(220, 230, 245, a)));
        }

        // Horizontal tears.
        for (int i = 0; i < 6; i++)
        {
            float y = Hash(i, seed, 5.5f) * height;
            float h = 4f + Hash(i, seed, 9.1f) * 22f;
            float dx = (Hash(i, seed, 3.3f) - 0.5f) * 120f;
            canvas.DrawRect(dx, y, width, h, Fill(new SKColor(160, 180, 210, 20)));
            canvas.DrawRect(dx, y + h - 1, width, 1, Fill(new SKColor(255, 255, 255, 40)));
        }

        // Colour bars, dim enough to be a station ident rather than a flash.
        var bars = new[]
        {
            new SKColor(190, 190, 60, 70), new SKColor(60, 190, 190, 70), new SKColor(60, 190, 60, 70),
            new SKColor(190, 60, 190, 70), new SKColor(190, 60, 60, 70), new SKColor(60, 60, 190, 70),
        };
        float bw = width / bars.Length;
        for (int i = 0; i < bars.Length; i++)
            canvas.DrawRect(i * bw, 0, bw, 26, Fill(bars[i]));

        using var paint = new SKPaint { IsAntialias = true, Color = new SKColor(235, 240, 255, 210) };
        float jitter = (Hash(seed, 1, 2.2f) - 0.5f) * 5f;
        canvas.DrawText("NO SIGNAL", width * 0.5f + jitter, height * 0.5f, SKTextAlign.Center, _font, paint);
        paint.Color = new SKColor(160, 180, 210, 170);
        canvas.DrawText("CHECK INPUT  /  DOWNPOUR VISUALS", width * 0.5f, height * 0.5f + 24, SKTextAlign.Center,
            _micro, paint);
        canvas.DrawText($"CH 03   {DateTime.Now:HH:mm:ss}", 30, height - 28, SKTextAlign.Left, _micro, paint);
    }
}

// --------------------------------------------------------------------------- VHS dream

internal sealed class VhsDreamVisual : PackTheme
{
    private readonly SKFont _micro = Mono(7f);

    public override string Name => "vhs-dream";
    public override string Title => "VHS DREAM";
    public override SKColor Accent => new(255, 170, 210);

    public override void Draw(SKCanvas canvas, VisualFrame frame, float width, float height)
    {
        canvas.Clear(new SKColor(8, 4, 14));
        float t = (float)frame.Clock;

        // Soft pastel blobs.
        Glow(canvas, new SKPoint(width * 0.30f, height * 0.35f), 260f, new SKColor(255, 110, 190, 34));
        Glow(canvas, new SKPoint(width * 0.72f, height * 0.56f), 300f, new SKColor(90, 190, 255, 30));
        Glow(canvas, new SKPoint(width * 0.55f, height * 0.28f), 180f, new SKColor(255, 210, 140, 22));

        // Horizon band and reflected sun.
        canvas.DrawRect(0, height * 0.62f, width, height * 0.38f, Fill(new SKColor(20, 8, 34, 160)));
        for (int i = 0; i < 14; i++)
        {
            float y = height * 0.62f + i * 12f;
            canvas.DrawRect(0, y, width, 1f, Fill(new SKColor(255, 140, 210, (byte)(40 - i * 2))));
        }
        for (int i = 0; i < VisualFrame.BandCount; i += 2)
        {
            float x = width * 0.12f + i / (float)VisualFrame.BandCount * width * 0.76f;
            float h = 10f + frame.Bands[i] * 30f;
            canvas.DrawRect(x, height * 0.62f - h, 8f, h, Fill(new SKColor(255, 160, 220, 60)));
        }

        // Scanlines and a rolling tracking band.
        for (int i = 0; i < 140; i++)
            canvas.DrawRect(0, i * 4f, width, 1f, Fill(new SKColor(0, 0, 0, 28)));
        float bandY = (float)(t * 60 % (height + 80)) - 40;
        canvas.DrawRect(0, bandY, width, 26, Fill(new SKColor(255, 255, 255, 14)));
        canvas.DrawRect(0, bandY + 26, width, 2, Fill(new SKColor(255, 255, 255, 30)));

        using var paint = new SKPaint { IsAntialias = true, Color = new SKColor(240, 240, 255, 220) };
        canvas.DrawText("PLAY  SP", 30, 34, SKTextAlign.Left, _micro, paint);
        canvas.DrawCircle(150, 30, 4, Fill(new SKColor(255, 70, 90, 220)));
        canvas.DrawText("00:" + ((int)t / 60 % 60).ToString("00") + ":" + ((int)t % 60).ToString("00"),
            30, height - 24, SKTextAlign.Left, _micro, paint);
        canvas.DrawText("DOWNPOUR  VIDEO", width - 30, height - 24, SKTextAlign.Right, _micro, paint);
        for (int i = 0; i < 7; i++)
        {
            float x = width - 140 + i * 16f;
            var c = i % 2 == 0 ? new SKColor(230, 230, 230, 90) : new SKColor(120, 120, 120, 90);
            canvas.DrawRect(x, height - 40, 14f, 8f, Fill(c));
        }
    }
}

// --------------------------------------------------------------------------- mycelium

internal sealed class MyceliumVisual : PackTheme
{
    public override string Name => "mycelium";
    public override string Title => "MYCELIUM";
    public override SKColor Accent => new(120, 255, 190);

    public override void Draw(SKCanvas canvas, VisualFrame frame, float width, float height)
    {
        canvas.Clear(new SKColor(2, 7, 6));
        float t = (float)frame.Clock;
        float energy = Math.Clamp(frame.Level * 0.7f + frame.Bass * 0.4f, 0f, 1f);

        Glow(canvas, new SKPoint(width * 0.5f, height * 1.05f), width * 0.6f, new SKColor(30, 140, 100, 40));
        for (int i = 0; i < 90; i++)
        {
            float x = Hash(i, 3, 7.1f) * width;
            float y = Hash(i + 500, 2, 4.8f) * height;
            float drift = MathF.Sin(t * 0.4f + i) * 6f;
            canvas.DrawCircle(x + drift, y - (t * 8f + i * 3f) % height, 0.7f + Hash(i, 1, 2.3f) * 1.6f,
                Fill(new SKColor(150, 255, 210, 55)));
        }

        int roots = 9;
        for (int i = 0; i < roots; i++)
        {
            float x = width * (0.08f + i / (float)(roots - 1) * 0.84f);
            Grow(canvas, x, height + 6f, -MathF.PI / 2f + (Hash(i, 2, 5.1f) - 0.5f) * 0.5f,
                52f + Hash(i, 4, 6.2f) * 40f, 4, i * 9.7f + 1.4f, t, energy);
        }
        canvas.DrawRect(0, height - 3, width, 3, Fill(new SKColor(90, 220, 160, 70)));
    }

    private void Grow(
        SKCanvas canvas, float x, float y, float angle, float length, int depth, float seed, float t, float energy)
    {
        if (depth <= 0 || length < 5f) return;
        float sway = MathF.Sin(t * 0.5f + seed) * 0.10f + (Hash(seed, 1, 3.3f) - 0.5f) * 0.4f;
        float endX = x + MathF.Cos(angle + sway) * length;
        float endY = y + MathF.Sin(angle + sway) * length;
        using var path = new SKPath();
        path.MoveTo(x, y);
        path.QuadTo((x + endX) * 0.5f + MathF.Sin(seed + t) * 6f, (y + endY) * 0.5f, endX, endY);
        var colour = Rgb(0.42f - depth * 0.02f, 0.55f, 0.9f, (byte)(70 + depth * 32));
        canvas.DrawPath(path, Stroke(colour.WithAlpha((byte)(colour.Alpha / 3)), 4f + depth * 2.4f));
        canvas.DrawPath(path, Stroke(colour, 0.8f + depth * 0.35f));
        if (depth <= 1)
            GlowDot(canvas, endX, endY, 9f + energy * 10f, Rgb(0.4f, 0.4f, 1f, 120));

        int children = 2 + (int)(Hash(seed, depth, 8.8f) * 2f);
        for (int c = 0; c < children; c++)
            Grow(canvas, endX, endY,
                angle + (c - (children - 1) * 0.5f) * (0.5f + Hash(seed, c, 4.4f) * 0.5f),
                length * (0.62f + Hash(seed, c, 2.9f) * 0.16f), depth - 1, seed + c * 3.3f + 0.7f, t, energy);
    }
}

// --------------------------------------------------------------------------- synapse

internal sealed class SynapseVisual : PackTheme
{
    public override string Name => "synapse";
    public override string Title => "SYNAPSE";
    public override SKColor Accent => new(140, 200, 255);

    public override void Draw(SKCanvas canvas, VisualFrame frame, float width, float height)
    {
        canvas.Clear(new SKColor(2, 3, 10));
        float t = (float)frame.Clock;
        int cols = 8, rows = 5;
        var xs = new float[cols * rows];
        var ys = new float[cols * rows];
        for (int i = 0; i < xs.Length; i++)
        {
            int cx = i % cols, cy = i / cols;
            xs[i] = width * (0.10f + cx / (float)(cols - 1) * 0.80f) + (Hash(i, 2, 4.1f) - 0.5f) * 26f;
            ys[i] = height * (0.16f + cy / (float)(rows - 1) * 0.70f) + (Hash(i, 6, 1.9f) - 0.5f) * 26f;
        }

        for (int i = 0; i < xs.Length; i++)
        {
            int cx = i % cols, cy = i / cols;
            if (cx + 1 < cols) Edge(canvas, i, i + 1, xs, ys, frame, t, i);
            if (cy + 1 < rows) Edge(canvas, i, i + cols, xs, ys, frame, t, i + 40);
        }

        for (int i = 0; i < xs.Length; i++)
        {
            float energy = frame.Bands[i % VisualFrame.BandCount];
            GlowDot(canvas, xs[i], ys[i], 10f + energy * 10f, Rgb(0.58f, 0.5f, 1f, 90));
            canvas.DrawCircle(xs[i], ys[i], 2.6f + energy * 2.4f, Fill(new SKColor(210, 232, 255, 220)));
        }
    }

    private void Edge(
        SKCanvas canvas, int a, int b, float[] xs, float[] ys, VisualFrame frame, float t, float seed)
    {
        canvas.DrawLine(xs[a], ys[a], xs[b], ys[b], Stroke(new SKColor(90, 160, 255, 40), 1f));
        float phase = (t * 0.6f + Hash(seed, 3, 2.2f)) % 1f;
        float x = xs[a] + (xs[b] - xs[a]) * phase;
        float y = ys[a] + (ys[b] - ys[a]) * phase;
        float energy = frame.Bands[(a + b) % VisualFrame.BandCount];
        if (energy > 0.12f)
            GlowDot(canvas, x, y, 6f + energy * 8f, new SKColor(160, 220, 255, (byte)(60 + energy * 120)));
    }
}

// --------------------------------------------------------------------------- coral reef

internal sealed class CoralReefVisual : PackTheme
{
    public override string Name => "coral-reef";
    public override string Title => "CORAL REEF";
    public override SKColor Accent => new(255, 150, 190);

    public override void Draw(SKCanvas canvas, VisualFrame frame, float width, float height)
    {
        canvas.Clear(new SKColor(2, 12, 24));
        float t = (float)frame.Clock;
        float floor = height * 0.78f;
        Glow(canvas, new SKPoint(width * 0.5f, -height * 0.2f), width * 0.7f, new SKColor(60, 190, 230, 40));
        for (int i = 0; i < 7; i++)
        {
            float y = height * 0.12f + i * 30f;
            using var caustic = new SKPath();
            for (int x = 0; x <= 40; x++)
            {
                float px = x / 40f * width;
                float py = y + MathF.Sin(px * 0.012f + t * 0.7f + i) * 10f;
                if (x == 0) caustic.MoveTo(px, py);
                else caustic.LineTo(px, py);
            }
            canvas.DrawPath(caustic, Stroke(new SKColor(120, 230, 255, 26), 1.4f));
        }

        var corals = new[]
        {
            (x: 0.14f, hue: 0.93f, size: 66f), (x: 0.30f, hue: 0.05f, size: 52f),
            (x: 0.54f, hue: 0.86f, size: 74f), (x: 0.70f, hue: 0.12f, size: 48f),
            (x: 0.86f, hue: 0.55f, size: 60f),
        };
        foreach (var coral in corals)
            Fan(canvas, width * coral.x, floor + 8f, coral.size, 4, coral.hue, t, 1.4f);

        // Anemone tentacles.
        for (int i = 0; i < 28; i++)
        {
            float x = width * (0.40f + i / 28f * 0.20f);
            float sway = MathF.Sin(t * 1.1f + i * 0.5f) * 18f;
            using var path = new SKPath();
            path.MoveTo(x, floor + 4f);
            path.QuadTo(x + sway * 0.5f, floor - 28f, x + sway, floor - 52f - frame.Bass * 10f);
            canvas.DrawPath(path, Stroke(new SKColor(160, 255, 230, 80), 2f));
        }

        for (int i = 0; i < 30; i++)
        {
            float x = Hash(i, 4, 2.8f) * width;
            float y = floor - ((t * 22f + i * 40f) % (floor + 40f));
            canvas.DrawCircle(x + MathF.Sin(t + i) * 8f, y, 1.5f + Hash(i, 2, 6.1f) * 3f,
                Stroke(new SKColor(180, 240, 255, 110), 1.1f));
        }
        canvas.DrawRect(0, floor + 6, width, height - floor, Fill(new SKColor(6, 26, 40, 220)));
    }

    private void Fan(SKCanvas canvas, float x, float y, float length, int depth, float hue, float t, float energy)
    {
        if (depth <= 0) return;
        float sway = MathF.Sin(t * 0.8f + hue * 9f) * 0.06f;
        for (int i = -1; i <= 1; i++)
        {
            float angle = -MathF.PI / 2f + i * 0.42f + sway;
            float ex = x + MathF.Cos(angle) * length;
            float ey = y + MathF.Sin(angle) * length;
            canvas.DrawLine(x, y, ex, ey, Stroke(Rgb(hue, 0.6f, 0.95f, (byte)(70 + depth * 26)), 1.4f + depth));
            if (depth > 1) Fan(canvas, ex, ey, length * 0.62f, depth - 1, hue + 0.02f, t, energy);
        }
    }
}

// --------------------------------------------------------------------------- zen garden

internal sealed class ZenGardenVisual : PackTheme
{
    public override string Name => "zen-garden";
    public override string Title => "ZEN GARDEN";
    public override SKColor Accent => new(255, 220, 160);

    public override void Draw(SKCanvas canvas, VisualFrame frame, float width, float height)
    {
        using (var sand = SKShader.CreateLinearGradient(
                   new SKPoint(0, 0), new SKPoint(0, height),
                   [new SKColor(30, 28, 34), new SKColor(58, 50, 46), new SKColor(24, 22, 26)],
                   [0f, 0.6f, 1f], SKShaderTileMode.Clamp))
        using (var paint = new SKPaint { Shader = sand })
            canvas.DrawRect(0, 0, width, height, paint);
        float t = (float)frame.Clock;

        Glow(canvas, new SKPoint(width * 0.80f, height * 0.20f), 90f, new SKColor(255, 235, 190, 40));
        canvas.DrawCircle(width * 0.80f, height * 0.20f, 26f, Fill(new SKColor(255, 240, 205, 200)));

        // Raked arcs around each stone.
        var stones = new[] { (x: 0.34f, y: 0.62f, r: 40f), (x: 0.55f, y: 0.70f, r: 30f), (x: 0.24f, y: 0.76f, r: 22f) };
        foreach (var stone in stones)
        {
            var c = new SKPoint(width * stone.x, height * stone.y);
            for (int i = 1; i <= 9; i++)
                canvas.DrawOval(new SKRect(c.X - stone.r - i * 16f, c.Y - stone.r * 0.7f - i * 10f,
                    c.X + stone.r + i * 16f, c.Y + stone.r * 0.7f + i * 10f),
                    Stroke(new SKColor(170, 150, 130, 30), 1f));
            using (var shade = SKShader.CreateRadialGradient(c, stone.r * 1.3f,
                       [new SKColor(96, 90, 86), new SKColor(44, 42, 40)], [0f, 1f], SKShaderTileMode.Clamp))
            using (var paint = new SKPaint { Shader = shade, IsAntialias = true })
                canvas.DrawOval(new SKRect(c.X - stone.r, c.Y - stone.r * 0.62f, c.X + stone.r, c.Y + stone.r * 0.62f), paint);
            canvas.DrawOval(new SKRect(c.X - stone.r, c.Y - stone.r * 0.62f, c.X + stone.r, c.Y + stone.r * 0.62f),
                Stroke(new SKColor(200, 190, 170, 60), 1.2f));
        }

        // Bamboo on the right.
        for (int i = 0; i < 3; i++)
        {
            float x = width * (0.88f + i * 0.035f);
            for (int seg = 0; seg < 8; seg++)
            {
                float y0 = height * 0.10f + seg * height * 0.085f;
                float sway = MathF.Sin(t * 0.5f + i + seg * 0.2f) * 3f;
                canvas.DrawLine(x + sway, y0, x + sway, y0 + height * 0.075f,
                    Stroke(new SKColor(120, 160, 90, 130), 3f));
                canvas.DrawLine(x + sway - 8f, y0 + height * 0.075f, x + sway + 8f, y0 + height * 0.075f,
                    Stroke(new SKColor(150, 190, 110, 110), 1.4f));
            }
        }

        for (int i = 0; i < 18; i++)
        {
            float x = Hash(i, 3, 5.5f) * width + MathF.Sin(t * 0.5f + i) * 14f;
            float y = (Hash(i, 9, 1.1f) * height + t * 10f) % height;
            canvas.DrawOval(new SKRect(x, y, x + 5f, y + 2.4f), Fill(new SKColor(255, 190, 210, 150)));
        }
    }
}

// --------------------------------------------------------------------------- ink flow

internal sealed class InkFlowVisual : PackTheme
{
    public override string Name => "ink-flow";
    public override string Title => "INK FLOW";
    public override SKColor Accent => new(190, 240, 255);

    public override void Draw(SKCanvas canvas, VisualFrame frame, float width, float height)
    {
        canvas.Clear(new SKColor(3, 9, 12));
        float t = (float)frame.Clock;
        float energy = Math.Clamp(frame.Level * 0.6f + frame.Bass * 0.5f, 0f, 1f);

        for (int plume = 0; plume < 7; plume++)
        {
            float baseX = width * (0.16f + plume * 0.115f) + MathF.Sin(t * 0.2f + plume) * 20f;
            float hue = plume % 3 == 0 ? 0.93f : plume % 3 == 1 ? 0.52f : 0.12f;
            for (int wisp = 0; wisp < 26; wisp++)
            {
                float f = wisp / 26f;
                float rise = height * (0.22f + f * 0.62f);
                float spread = 20f + f * (60f + energy * 70f);
                float wobble = MathF.Sin(t * 0.8f + wisp * 0.6f + plume) * (10f + f * 22f);
                float x = baseX + (Hash(wisp, plume, 3.3f) - 0.5f) * spread * 2f + wobble;
                float y = height - rise;
                using var path = new SKPath();
                path.MoveTo(baseX, height + 10f);
                path.CubicTo(baseX + wobble * 0.4f, height - rise * 0.4f, x - wobble, y + 40f, x, y);
                var colour = Rgb(hue, 0.55f, 1f, (byte)(26 + f * 50));
                canvas.DrawPath(path, Stroke(colour, 1f + f * 2.4f));
            }
        }

        Glow(canvas, new SKPoint(width * 0.5f, height * 0.16f), 180f, new SKColor(80, 200, 230, 22));
        for (int i = 0; i < 50; i++)
        {
            float x = Hash(i, 7, 2.5f) * width;
            float y = height - ((t * 16f + i * 26f) % height);
            canvas.DrawCircle(x, y, 0.8f + Hash(i, 5, 9.9f) * 2f, Fill(new SKColor(200, 245, 255, 60)));
        }
    }
}
