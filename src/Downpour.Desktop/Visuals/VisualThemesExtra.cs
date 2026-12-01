using SkiaSharp;

namespace Downpour_Desktop.Visuals;

// --------------------------------------------------------------------------- hyperspace

internal sealed class StarfieldVisual : VisualTheme
{
    private const int Count = 430;
    private readonly float[] _x = new float[Count];
    private readonly float[] _y = new float[Count];
    private readonly float[] _z = new float[Count];
    private double _last;
    private float _warp = 1f;

    public override string Name => "hyperspace";
    public override string Title => "HYPERSPACE";

    protected override void Build()
    {
        for (int i = 0; i < Count; i++)
        {
            _x[i] = Hash(i * 3.1f, 1.7f, 11f) * 2f - 1f;
            _y[i] = Hash(i * 1.7f, 5.3f, 23f) * 2f - 1f;
            _z[i] = 0.04f + Hash(i * 2.3f, 9.1f, 41f) * 0.96f;
        }
        _last = 0;
    }

    public override void Draw(SKCanvas canvas, VisualFrame frame, float width, float height)
    {
        canvas.Clear(new SKColor(1, 2, 7));
        float cx = width * 0.5f, cy = height * 0.5f;
        double now = frame.Clock;
        float dt = _last <= 0 ? 0.016f : Math.Clamp((float)(now - _last), 0f, 0.05f);
        _last = now;

        // A kick launches a short jump that eases back to cruise speed.
        _warp = MathF.Max(1f, _warp * (1f - dt * 1.9f));
        if (frame.Kick) _warp = MathF.Min(10f, _warp + 5.5f);
        float speed = (0.22f + frame.Level * 0.6f) * _warp;

        // Core bloom and jump streaks behind the field.
        Glow(canvas, new SKPoint(cx, cy), (70 + frame.Bass * 160) * MathF.Sqrt(_warp),
            Rgb(0.58f, 0.65f, 0.55f, (byte)Math.Clamp(24 + frame.Level * 46, 0f, 255f)));
        if (_warp > 1.8f)
        {
            byte streak = (byte)Math.Clamp((_warp - 1.8f) * 26f, 0f, 90f);
            for (int i = 0; i < 30; i++)
            {
                float a = i / 30f * MathF.PI * 2f + Hash(i, 3, 7);
                float inner = 40 + Hash(i, 8, 2) * 90;
                float outer = inner + (100 + Hash(i, 4, 6) * 320) * (_warp - 1f) * 0.5f;
                canvas.DrawLine(
                    cx + MathF.Cos(a) * inner, cy + MathF.Sin(a) * inner,
                    cx + MathF.Cos(a) * outer, cy + MathF.Sin(a) * outer,
                    Stroke(Rgb(0.55f + Hash(i, 1, 3) * 0.2f, 0.5f, 0.95f, streak), 1f + (_warp - 1f) * 0.2f));
            }
        }

        for (int i = 0; i < Count; i++)
        {
            float z = _z[i] - dt * speed * 0.55f;
            if (z <= 0.02f)
            {
                z += 1f;
                _x[i] = Hash(i * 2.7f, z * 97f, 3f) * 2f - 1f;
                _y[i] = Hash(i * 1.3f, z * 51f, 7f) * 2f - 1f;
            }
            _z[i] = z;

            float inv = 1f / z;
            float px = cx + _x[i] * inv * 250f;
            float py = cy + _y[i] * inv * 140f;
            if (px < -80 || px > width + 80 || py < -80 || py > height + 80) continue;

            float depth = 1f - z;
            float tail = (0.05f + depth * 0.22f) * (0.5f + speed * 0.4f);
            float nx = cx + _x[i] * (inv - tail) * 250f;
            float ny = cy + _y[i] * (inv - tail) * 140f;
            byte alpha = (byte)Math.Clamp(40 + depth * 215f, 0f, 255f);
            var colour = Rgb(0.54f + z * 0.14f, 0.5f, 0.85f + depth * 0.15f, alpha);
            canvas.DrawLine(px, py, nx, ny, Stroke(colour, Math.Clamp(inv * 1.8f, 0.8f, 3.6f)));
        }

        // Thin atmospheric vignette keeps the centre bright.
        using var vignette = SKShader.CreateRadialGradient(
            new SKPoint(cx, cy), width * 0.68f,
            new[] { new SKColor(0, 0, 0, 0), new SKColor(0, 0, 6, 170) }, null, SKShaderTileMode.Clamp);
        using var paint = new SKPaint { Shader = vignette };
        canvas.DrawRect(0, 0, width, height, paint);
    }
}

// --------------------------------------------------------------------------- synth grid

internal sealed class SynthGridVisual : VisualTheme
{
    public override string Name => "synth-grid";
    public override string Title => "SYNTH GRID";

    public override void Draw(SKCanvas canvas, VisualFrame frame, float width, float height)
    {
        float horizon = height * 0.54f;
        float t = (float)frame.Clock;
        FillVertical(canvas, width, height, new SKColor(12, 3, 30), new SKColor(2, 1, 9));

        for (int i = 0; i < 120; i++)
        {
            float sx = Hash(i, 3, 2) * width;
            float sy = Hash(i, 7, 5) * horizon * 0.9f;
            float tw = 0.4f + 0.6f * MathF.Abs(MathF.Sin(t * (0.5f + Hash(i, 2, 9)) + i));
            byte a = (byte)Math.Clamp(30 + tw * 150 * (0.35f + frame.Air), 0f, 255f);
            canvas.DrawCircle(sx, sy, 0.6f + Hash(i, 5, 1) * 1.3f, Fill(new SKColor(215, 225, 255, a)));
        }

        float sunR = height * 0.2f * (1f + frame.Bass * 0.05f);
        var sunCentre = new SKPoint(width * 0.5f, horizon - sunR * 1.05f);
        using (var sunShader = SKShader.CreateLinearGradient(
                   new SKPoint(0, sunCentre.Y - sunR), new SKPoint(0, sunCentre.Y + sunR),
                   new[] { new SKColor(255, 214, 130), new SKColor(255, 90, 128), new SKColor(160, 38, 190) },
                   new[] { 0f, 0.55f, 1f }, SKShaderTileMode.Clamp))
        using (var sunPaint = new SKPaint { Shader = sunShader, IsAntialias = true })
        using (var clip = new SKPath())
        {
            clip.AddCircle(sunCentre.X, sunCentre.Y, sunR);
            canvas.Save();
            canvas.ClipPath(clip);
            canvas.DrawRect(sunCentre.X - sunR, sunCentre.Y - sunR, sunR * 2, sunR * 2, sunPaint);
            float slitOffset = (t * 0.09f) % 1f;
            for (int i = 0; i < 9; i++)
            {
                float frac = (i + slitOffset) / 9f;
                float sy = sunCentre.Y - sunR * 0.2f + frac * sunR * 1.25f;
                canvas.DrawRect(sunCentre.X - sunR, sy, sunR * 2, 1.5f + frac * 8f,
                    Fill(new SKColor(6, 2, 18, 238)));
            }
            canvas.Restore();
        }
        Glow(canvas, sunCentre, sunR * 2.1f, new SKColor(255, 60, 130, (byte)Math.Clamp(22 + frame.Level * 44, 0f, 255f)));

        // Mountain silhouette along the horizon.
        using (var ridge = new SKPath())
        {
            ridge.MoveTo(0, horizon);
            for (int i = 0; i <= 24; i++)
            {
                float x = i / 24f * width;
                float peak = Hash(i, 13, 21) * height * 0.055f + frame.Bass * 4f;
                ridge.LineTo(x, horizon - peak);
            }
            ridge.LineTo(width, horizon);
            ridge.Close();
            canvas.DrawPath(ridge, Fill(new SKColor(8, 2, 20, 245)));
        }

        canvas.DrawLine(0, horizon, width, horizon,
            Stroke(new SKColor(255, 96, 190, (byte)Math.Clamp(80 + frame.Pulse * 150, 0f, 255f)), 1.8f));

        for (int i = -16; i <= 16; i++)
        {
            float bx = width * 0.5f + i * 76f;
            canvas.DrawLine(width * 0.5f, horizon, bx, height + 60,
                Stroke(new SKColor(120, 70, 235, 165), 1.2f));
        }

        float scroll = (t * 0.32f + frame.Bass * 0.7f) % 1f;
        for (int i = 0; i < 20; i++)
        {
            float k = (i + scroll) / 20f;
            float y = horizon + (height - horizon) * k * k;
            byte a = (byte)Math.Clamp(255 * (1f - k) + 45, 0f, 255f);
            canvas.DrawLine(0, y, width, y, Stroke(new SKColor(176, 92, 255, a), 1.1f + (1f - k) * 1.5f));
        }

        // Haze sitting on the horizon so the grid emerges out of fog.
        using var haze = SKShader.CreateLinearGradient(
            new SKPoint(0, horizon - 40), new SKPoint(0, horizon + 50),
            new[] { new SKColor(4, 1, 12, 0), new SKColor(24, 4, 44, 210), new SKColor(4, 1, 12, 0) },
            new[] { 0f, 0.5f, 1f }, SKShaderTileMode.Clamp);
        using var hazePaint = new SKPaint { Shader = haze };
        canvas.DrawRect(0, horizon - 40, width, 90, hazePaint);
    }
}

// --------------------------------------------------------------------------- vectorscope

internal sealed class VectorScopeVisual : VisualTheme
{
    public override string Name => "vectorscope";
    public override string Title => "VECTORSCOPE";

    public override void Draw(SKCanvas canvas, VisualFrame frame, float width, float height)
    {
        canvas.Clear(new SKColor(2, 6, 7));
        float cx = width * 0.5f, cy = height * 0.5f;
        float radius = MathF.Min(width, height) * 0.39f;
        float t = (float)frame.Clock;

        // Phosphor screen glow.
        Glow(canvas, new SKPoint(cx, cy), radius * 1.5f,
            new SKColor(30, 190, 150, (byte)Math.Clamp(12 + frame.Level * 26, 0f, 255f)));

        var grid = Stroke(new SKColor(70, 220, 190, 42), 1f, additive: false);
        for (int i = 1; i <= 4; i++) canvas.DrawCircle(cx, cy, radius * i / 4f, grid);
        canvas.DrawLine(cx - radius, cy, cx + radius, cy, grid);
        canvas.DrawLine(cx, cy - radius, cx, cy + radius, grid);
        float diag = radius * 0.7071f;
        canvas.DrawLine(cx - diag, cy - diag, cx + diag, cy + diag, grid);
        canvas.DrawLine(cx - diag, cy + diag, cx + diag, cy - diag, grid);

        // Correlation drives hue: cyan when mono, magenta when very wide.
        float wide = Math.Clamp(1f - (frame.Correlation + 1f) * 0.5f, 0f, 1f);
        var colour = Rgb(0.5f + wide * 0.4f, 0.75f, 0.95f, 230);

        using var path = new SKPath();
        for (int i = 0; i < VisualFrame.WaveformPoints; i++)
        {
            float px = cx + Math.Clamp(frame.Waveform[i], -1f, 1f) * radius * 1.35f;
            float py = cy - Math.Clamp(frame.WaveformRight[i], -1f, 1f) * radius * 1.35f;
            if (i == 0) path.MoveTo(px, py);
            else path.LineTo(px, py);
        }

        // Echoed copies read like slow phosphor decay.
        for (int echo = 3; echo >= 1; echo--)
        {
            canvas.Save();
            canvas.RotateRadians(echo * 0.02f * (1f + frame.Pulse), cx, cy);
            canvas.DrawPath(path, Stroke(colour.WithAlpha((byte)(26 + echo * 8)), 1f + frame.Level * 2f));
            canvas.Restore();
        }
        canvas.DrawPath(path, Stroke(colour.WithAlpha(70), 7f));
        canvas.DrawPath(path, Stroke(colour, 1.8f + frame.Level * 1.8f));

        // Bright spot where the beams cross, and a slow radar sweep.
        canvas.DrawCircle(cx, cy, 2.4f + frame.Level * 3f, FillPlus(new SKColor(220, 255, 240, 210)));
        float sweep = t * 0.9f;
        canvas.DrawLine(cx, cy, cx + MathF.Cos(sweep) * radius, cy + MathF.Sin(sweep) * radius,
            Stroke(new SKColor(90, 255, 210, 40), 1f));

        // Stereo rails at the bottom: left/right level bars.
        float barW = width * 0.2f, barH = 4f;
        float bx = cx - barW * 0.5f, by = height * 0.88f;
        canvas.DrawRect(bx, by, barW, barH, Fill(new SKColor(40, 90, 80, 120)));
        canvas.DrawRect(bx, by, barW * Math.Clamp(frame.LevelLeft, 0f, 1f), barH,
            Fill(Rgb(0.45f, 0.7f, 0.95f, 220)));
        canvas.DrawRect(bx, by + barH + 4, barW, barH, Fill(new SKColor(40, 90, 80, 120)));
        canvas.DrawRect(bx, by + barH + 4, barW * Math.Clamp(frame.LevelRight, 0f, 1f), barH,
            Fill(Rgb(0.52f, 0.7f, 0.95f, 220)));
    }
}

// --------------------------------------------------------------------------- ember field

internal sealed class EmberVisual : VisualTheme
{
    private const int Embers = 240;
    private const int Columns = 54;

    private readonly float[] _ex = new float[Embers];
    private readonly float[] _ey = new float[Embers];
    private readonly float[] _ev = new float[Embers];
    private readonly float[] _es = new float[Embers];
    private readonly float[] _eh = new float[Embers];
    private readonly float[] _columns = new float[Columns];

    public override string Name => "ember";
    public override string Title => "EMBER FIELD";

    protected override void Build()
    {
        for (int i = 0; i < Embers; i++) Respawn(i, Hash(i, 3, 9) * Height);
    }

    private void Respawn(int i, float y)
    {
        _ex[i] = Hash(i, 11, 3) * Width;
        _ey[i] = y;
        _ev[i] = 18 + Hash(i, 5, 7) * 70;
        _es[i] = 0.7f + Hash(i, 9, 2) * 2.4f;
        _eh[i] = 0.02f + Hash(i, 7, 13) * 0.1f;
    }

    public override void Draw(SKCanvas canvas, VisualFrame frame, float width, float height)
    {
        float t = (float)frame.Clock;
        float dt = 1f / 60f;
        FillVertical(canvas, width, height, new SKColor(14, 4, 6), new SKColor(4, 1, 3));

        // The fire floor brightens with the low end.
        Glow(canvas, new SKPoint(width * 0.5f, height * 1.02f), width * 0.6f,
            new SKColor(255, 96, 26, (byte)Math.Clamp(34 + frame.Bass * 70, 0f, 255f)));

        float colWidth = width / Columns;
        for (int c = 0; c < Columns; c++)
        {
            int band = (int)(c / (float)Columns * (VisualFrame.BandCount - 1));
            float target = frame.Bands[band] * 0.55f + frame.Sub * 0.3f + frame.Bass * 0.25f;
            _columns[c] += (target - _columns[c]) * (target > _columns[c] ? 0.5f : 0.08f);
            float sway = MathF.Sin(t * (2.1f + Hash(c, 1, 4) * 2f) + c * 0.7f) * colWidth * 0.35f;
            float h = MathF.Max(6f, _columns[c] * height * 0.8f);
            float x = c * colWidth + sway;
            float hue = 0.02f + Hash(c, 6, 8) * 0.09f;
            float top = height - h;

            using var flame = SKShader.CreateLinearGradient(
                new SKPoint(0, height), new SKPoint(0, top),
                new[]
                {
                    Rgb(hue, 0.9f, 0.85f, 70),
                    Rgb(hue + 0.03f, 0.95f, 0.95f, (byte)Math.Clamp(120 + frame.Level * 90, 0f, 255f)),
                    Rgb(0.14f, 0.8f, 0.6f, 0),
                },
                new[] { 0f, 0.35f, 1f }, SKShaderTileMode.Clamp);
            using var paint = new SKPaint { Shader = flame, BlendMode = SKBlendMode.Plus };
            canvas.DrawRect(x - colWidth * 0.65f, top, colWidth * 1.3f, h, paint);

            if (_columns[c] > 0.35f)
            {
                canvas.DrawCircle(x, top + 4, 2f + _columns[c] * 7f,
                    FillPlus(Rgb(0.1f, 0.75f, 1f, (byte)Math.Clamp(90 + _columns[c] * 140, 0f, 255f))));
            }
        }

        for (int i = 0; i < Embers; i++)
        {
            _ey[i] -= (_ev[i] + frame.Level * 60f) * dt;
            _ex[i] += MathF.Sin(t * 1.6f + i * 0.9f) * 14f * dt;
            if (_ey[i] < -10)
            {
                Respawn(i, height + 10);
                _ex[i] = Hash(i, (float)(t * 13.7f), 5) * width;
            }
            float life = Math.Clamp(_ey[i] / height, 0f, 1f);
            byte alpha = (byte)Math.Clamp(30 + life * 220f, 0f, 255f);
            float size = _es[i] * (0.6f + life * 0.8f) * (1f + frame.Pulse * 0.4f);
            canvas.DrawCircle(_ex[i], _ey[i], size, FillPlus(Rgb(_eh[i] + life * 0.06f, 0.85f, 0.95f, alpha)));
            if (life > 0.55f && (i & 3) == 0)
            {
                Glow(canvas, new SKPoint(_ex[i], _ey[i]), size * 6f, Rgb(_eh[i], 0.9f, 0.9f, (byte)(alpha / 3)));
            }
        }

        using var smoke = SKShader.CreateLinearGradient(
            new SKPoint(0, 0), new SKPoint(0, height * 0.5f),
            new[] { new SKColor(6, 2, 4, 210), new SKColor(6, 2, 4, 0) }, null, SKShaderTileMode.Clamp);
        using var smokePaint = new SKPaint { Shader = smoke };
        canvas.DrawRect(0, 0, width, height * 0.5f, smokePaint);
    }
}

// --------------------------------------------------------------------------- kaleidoscope

internal sealed class KaleidoscopeVisual : VisualTheme
{
    private const int Segments = 12;
    private const int Samples = 26;

    public override string Name => "kaleidoscope";
    public override string Title => "KALEIDOSCOPE";

    public override void Draw(SKCanvas canvas, VisualFrame frame, float width, float height)
    {
        canvas.Clear(new SKColor(4, 2, 10));
        float cx = width * 0.5f, cy = height * 0.5f;
        float t = (float)frame.Clock;
        float r0 = MathF.Min(width, height) * 0.1f;
        float maxR = MathF.Min(width, height) * 0.46f;
        float zoom = 1f + frame.Pulse * 0.1f + frame.Bass * 0.05f;
        float arc = MathF.PI * 2f / Segments;

        using var wedge = new SKPath();
        for (int i = 0; i <= Samples; i++)
        {
            int band = (int)(i / (float)Samples * (VisualFrame.BandCount - 1));
            float v = frame.Bands[band];
            float rr = (r0 + v * (maxR - r0) * 0.92f) * zoom;
            float a = -MathF.PI / 2f + i / (float)Samples * arc;
            float px = cx + MathF.Cos(a) * rr;
            float py = cy + MathF.Sin(a) * rr;
            if (i == 0) wedge.MoveTo(px, py);
            else wedge.LineTo(px, py);
        }

        Glow(canvas, new SKPoint(cx, cy), maxR * (0.5f + frame.Bass * 0.4f),
            Rgb(0.78f, 0.6f, 0.5f, (byte)Math.Clamp(18 + frame.Level * 40, 0f, 255f)));

        for (int seg = 0; seg < Segments; seg++)
        {
            float hue = 0.62f + Hash(seg, 2, 5) * 0.35f + frame.Bass * 0.05f;
            var colour = Rgb(hue, 0.7f, 0.95f, 200);
            canvas.Save();
            canvas.RotateRadians(seg * arc + t * 0.06f, cx, cy);
            canvas.DrawPath(wedge, Stroke(colour.WithAlpha(46), 5f));
            canvas.DrawPath(wedge, Stroke(colour, 1.4f));
            // Mirrored half completes the mandala.
            canvas.Scale(1f, -1f, cx, cy);
            canvas.DrawPath(wedge, Stroke(colour.WithAlpha(40), 3.4f));
            canvas.DrawPath(wedge, Stroke(colour.WithAlpha(180), 1f));
            canvas.Restore();
        }

        // Inner rings breathe with the mid band.
        for (int i = 1; i <= 4; i++)
        {
            float rr = r0 * (0.28f * i) + frame.Mid * 14f * i;
            canvas.DrawCircle(cx, cy, rr, Stroke(Rgb(0.6f + i * 0.05f, 0.5f, 0.9f, 70), 1f));
        }

        canvas.DrawCircle(cx, cy, 2.5f + frame.Level * 4f, FillPlus(new SKColor(240, 235, 255, 220)));

        using var vignette = SKShader.CreateRadialGradient(
            new SKPoint(cx, cy), width * 0.65f,
            new[] { new SKColor(0, 0, 0, 0), new SKColor(2, 0, 8, 190) }, null, SKShaderTileMode.Clamp);
        using var paint = new SKPaint { Shader = vignette };
        canvas.DrawRect(0, 0, width, height, paint);
    }
}

// --------------------------------------------------------------------------- ripples

internal sealed class RippleVisual : VisualTheme
{
    private readonly List<(float Age, float Strength, float Hue)> _rings = new();
    private float _cooldown;

    public override string Name => "ripple";
    public override string Title => "RIPPLES";

    public override void Draw(SKCanvas canvas, VisualFrame frame, float width, float height)
    {
        float t = (float)frame.Clock;
        float dt = 1f / 60f;
        float water = height * 0.58f;
        FillVertical(canvas, width, height, new SKColor(4, 10, 26), new SKColor(1, 3, 10));

        // Moon and its reflection.
        var moon = new SKPoint(width * 0.74f, height * 0.15f);
        Glow(canvas, moon, 70 + frame.Bass * 20, new SKColor(150, 200, 255, 40));
        canvas.DrawCircle(moon.X, moon.Y, 16, Fill(new SKColor(206, 224, 255, 225)));
        canvas.DrawCircle(moon.X - 5, moon.Y - 3, 14, Fill(new SKColor(120, 155, 215, 90)));

        _cooldown = MathF.Max(0f, _cooldown - dt);
        if ((frame.Kick || frame.Snare) && _cooldown <= 0f)
        {
            _rings.Add((0f, frame.Kick ? 1f : 0.7f, frame.Kick ? 0.52f : 0.86f));
            if (frame.Kick) _rings.Add((0.18f, 0.45f, 0.62f));
            _cooldown = 0.12f;
        }

        // Drops fall into the water on transients.
        for (int i = _rings.Count - 1; i >= 0; i--)
        {
            var ring = _rings[i];
            float age = ring.Age + dt;
            if (age > 3.2f)
            {
                _rings.RemoveAt(i);
                continue;
            }
            _rings[i] = (age, ring.Strength, ring.Hue);
            float radius = age * (150 + ring.Strength * 110) * (0.7f + frame.Level * 0.6f);
            float fade = 1f - age / 3.2f;
            byte alpha = (byte)Math.Clamp(fade * fade * 255f * ring.Strength + 25, 0f, 255f);
            var colour = Rgb(ring.Hue, 0.5f, 0.95f, alpha);
            for (int e = 0; e < 3; e++)
            {
                float rr = radius * (1f - e * 0.1f);
                canvas.DrawOval(SKRect.Create(width * 0.5f - rr * 1.7f, water - rr * 0.4f, rr * 3.4f, rr * 0.8f),
                    Stroke(colour.WithAlpha((byte)(alpha / (e + 2))), 2.4f * (1f - e * 0.2f)));
            }
            canvas.DrawOval(SKRect.Create(width * 0.5f - radius * 1.7f, water - radius * 0.4f, radius * 3.4f, radius * 0.8f),
                Stroke(colour.WithAlpha((byte)(alpha / 4)), 9f));
        }

        // Water surface: spectrum ridges with a mirrored, dimmer reflection.
        for (int i = 0; i <= 96; i++)
        {
            float x = i / 96f * width;
            int band = (int)(i / 96f * (VisualFrame.BandCount - 1));
            float v = frame.Bands[band];
            float wobble = MathF.Sin(x * 0.02f + t * 1.4f) * 4f;
            float y = water + wobble - v * 34f;
            byte alpha = (byte)Math.Clamp(130 + v * 125, 0f, 255f);
            canvas.DrawCircle(x, y, 1.8f + v * 3.2f, FillPlus(Rgb(0.5f + v * 0.08f, 0.55f, 0.98f, alpha)));
            if ((i & 1) == 0)
            {
                canvas.DrawCircle(x, water + (water - y) * 0.34f, 1.4f + v * 2f,
                    FillPlus(Rgb(0.5f + v * 0.08f, 0.65f, 0.7f, (byte)(alpha / 2))));
            }
        }

        canvas.DrawLine(0, water, width, water,
            Stroke(new SKColor(140, 205, 255, (byte)Math.Clamp(80 + frame.Level * 120, 0f, 255f)), 1.6f));

        // Stars above the waterline.
        for (int i = 0; i < 70; i++)
        {
            float sx = Hash(i, 3, 7) * width;
            float sy = Hash(i, 9, 2) * water * 0.82f;
            byte a = (byte)Math.Clamp(45 + 150 * MathF.Abs(MathF.Sin(t * 0.7f + i)), 0f, 255f);
            canvas.DrawCircle(sx, sy, 0.8f + Hash(i, 4, 1) * 1.3f, Fill(new SKColor(205, 225, 255, a)));
        }
    }
}

// --------------------------------------------------------------------------- galaxy

internal sealed class GalaxyVisual : VisualTheme
{
    private const int Stars = 460;

    private readonly float[] _radius = new float[Stars];
    private readonly float[] _angle = new float[Stars];
    private readonly float[] _speed = new float[Stars];
    private readonly float[] _size = new float[Stars];
    private readonly float[] _hue = new float[Stars];
    private readonly float[] _arm = new float[Stars];

    public override string Name => "galaxy";
    public override string Title => "GALAXY";

    protected override void Build()
    {
        for (int i = 0; i < Stars; i++)
        {
            float r = 14 + MathF.Pow(Hash(i, 3, 1), 0.6f) * MathF.Min(Width, Height) * 0.5f;
            _radius[i] = r;
            _arm[i] = i % 3;
            _angle[i] = Hash(i, 7, 4) * MathF.PI * 2f + r * 0.014f + _arm[i] * MathF.PI * 2f / 3f;
            _speed[i] = 0.06f + 0.5f / (40f + r) * 8f;
            _size[i] = 1.1f + Hash(i, 1, 9) * 2.3f;
            _hue[i] = 0.52f + Hash(i, 5, 2) * 0.34f;
        }
    }

    public override void Draw(SKCanvas canvas, VisualFrame frame, float width, float height)
    {
        canvas.Clear(new SKColor(2, 2, 8));
        float cx = width * 0.5f, cy = height * 0.5f;
        float t = (float)frame.Clock;
        float spin = t * (0.12f + frame.Level * 0.1f);
        float squash = 0.42f;

        Glow(canvas, new SKPoint(cx, cy), 180 + frame.Bass * 110,
            new SKColor(255, 226, 185, (byte)Math.Clamp(46 + frame.Level * 60, 0f, 255f)));
        Glow(canvas, new SKPoint(cx, cy), 52 + frame.Sub * 34, new SKColor(255, 250, 235, 200));

        for (int i = 0; i < Stars; i++)
        {
            float a = _angle[i] + spin * (1f + 24f / (30f + _radius[i]));
            float r = _radius[i] * (1f + frame.Pulse * 0.04f);
            float px = cx + MathF.Cos(a) * r * 1.6f;
            float py = cy + MathF.Sin(a) * r * squash;
            float twinkle = 0.55f + 0.45f * MathF.Sin(t * 2.3f + i * 1.7f);
            byte alpha = (byte)Math.Clamp((110 + _radius[i] * 0.5f) * twinkle * (0.8f + frame.Treble * 0.9f), 0f, 255f);
            var colour = Rgb(_hue[i], 0.55f, 0.85f + twinkle * 0.15f, alpha);
            canvas.DrawCircle(px, py, _size[i] * (1f + frame.Pulse * 0.3f), FillPlus(colour));
        }

        // Dust lanes: soft broad dots between the arms.
        for (int i = 0; i < 90; i++)
        {
            float r = 30 + Hash(i, 4, 6) * MathF.Min(width, height) * 0.52f;
            float a = Hash(i, 8, 2) * MathF.PI * 2f + r * 0.012f + t * 0.03f;
            float px = cx + MathF.Cos(a) * r * 1.6f;
            float py = cy + MathF.Sin(a) * r * squash;
            canvas.DrawCircle(px, py, 2.6f + Hash(i, 2, 5) * 6f,
                FillPlus(new SKColor(78, 52, 140, (byte)Math.Clamp(32 + frame.Mid * 42, 0f, 255f))));
        }

        // Foreground stars with a cross sparkle.
        for (int i = 0; i < 16; i++)
        {
            float sx = Hash(i, 21, 4) * width;
            float sy = Hash(i, 17, 8) * height;
            float flare = 4f + MathF.Abs(MathF.Sin(t * 1.7f + i)) * 9f;
            byte a = (byte)Math.Clamp(120 + flare * 8, 0f, 255f);
            var c = Rgb(0.55f + Hash(i, 3, 6) * 0.15f, 0.25f, 1f, a);
            canvas.DrawLine(sx - flare, sy, sx + flare, sy, Stroke(c.WithAlpha(90), 1f));
            canvas.DrawLine(sx, sy - flare, sx, sy + flare, Stroke(c.WithAlpha(90), 1f));
            canvas.DrawCircle(sx, sy, 1.6f, FillPlus(c));
        }

        // Central bar.
        canvas.DrawOval(SKRect.Create(cx - 82, cy - 14, 164, 28),
            FillPlus(new SKColor(255, 232, 200, 120)));

        using var vignette = SKShader.CreateRadialGradient(
            new SKPoint(cx, cy), width * 0.72f,
            new[] { new SKColor(0, 0, 0, 0), new SKColor(0, 0, 4, 200) }, null, SKShaderTileMode.Clamp);
        using var paint = new SKPaint { Shader = vignette };
        canvas.DrawRect(0, 0, width, height, paint);
    }
}

// --------------------------------------------------------------------------- spectrogram

internal sealed class SpectrogramVisual : VisualTheme
{
    private const int Bins = 32;
    private const int Columns = 96;

    private readonly float[] _cells = new float[Columns * Bins];
    private int _head;
    private double _accum;

    public override string Name => "spectrogram";
    public override string Title => "SPECTROGRAM";

    protected override void Build()
    {
        Array.Clear(_cells);
        _head = 0;
        _accum = 0;
    }

    public override void Draw(SKCanvas canvas, VisualFrame frame, float width, float height)
    {
        FillVertical(canvas, width, height, new SKColor(2, 6, 10), new SKColor(1, 2, 5));

        _accum += 1.0 / 60.0;
        const double step = 1.0 / 30.0;
        while (_accum >= step)
        {
            _accum -= step;
            int slot = _head * Bins;
            for (int b = 0; b < Bins; b++)
            {
                float a = frame.Bands[b * 2];
                float c = frame.Bands[Math.Min(VisualFrame.BandCount - 1, b * 2 + 1)];
                _cells[slot + b] = MathF.Max(a, c);
            }
            _head = (_head + 1) % Columns;
        }

        float colWidth = width / Columns;
        float rowHeight = height / Bins;
        for (int c = 0; c < Columns; c++)
        {
            int column = (_head + c) % Columns;
            float x = c * colWidth;
            for (int b = 0; b < Bins; b++)
            {
                float v = _cells[column * Bins + b];
                if (v < 0.015f) continue;
                float y = height - (b + 1) * rowHeight;
                canvas.DrawRect(x, y, colWidth + 0.6f, rowHeight + 0.6f, Fill(Heat(v)));
            }
        }

        var line = Stroke(new SKColor(120, 200, 255, 26), 0.8f, additive: false);
        for (int b = 0; b <= Bins; b += 8)
        {
            float y = height - b * rowHeight;
            canvas.DrawLine(0, y, width, y, line);
        }
        for (int c = 0; c <= Columns; c += 12)
        {
            float x = c * colWidth;
            canvas.DrawLine(x, 0, x, height, line);
        }

        // Leading edge marker.
        canvas.DrawRect(width - colWidth, 0, colWidth, height,
            Fill(new SKColor(140, 255, 220, (byte)Math.Clamp(20 + frame.Level * 70, 0f, 255f))));
    }

    private static SKColor Heat(float v)
    {
        v = Math.Clamp(v, 0f, 1f);
        float hue = 0.6f - v * 0.62f;
        return Rgb(hue, 0.85f, 0.2f + v * 0.8f, (byte)Math.Clamp(70 + v * 185, 0f, 255f));
    }
}

// --------------------------------------------------------------------------- circuit board

internal sealed class CircuitVisual : VisualTheme
{
    private sealed class Trace
    {
        public SKPoint[] Points = Array.Empty<SKPoint>();
        public float[] Lengths = Array.Empty<float>();
        public float Total;
        public float Speed;
        public float Phase;
        public SKColor Colour;
    }

    private readonly List<Trace> _traces = new();
    private readonly List<SKPoint> _nodes = new();

    public override string Name => "circuit";
    public override string Title => "CIRCUIT BOARD";

    protected override void Build()
    {
        _traces.Clear();
        _nodes.Clear();
        var rng = new Random(7331);
        for (int i = 0; i < 48; i++)
        {
            var points = new List<SKPoint>();
            float x = MathF.Round(rng.NextSingle() * Width / 24f) * 24f;
            float y = MathF.Round(rng.NextSingle() * Height / 24f) * 24f;
            points.Add(new SKPoint(x, y));
            int steps = 4 + rng.Next(7);
            bool horizontal = rng.Next(2) == 0;
            for (int s = 0; s < steps; s++)
            {
                float run = 24f * (1 + rng.Next(4));
                if (horizontal) x = Math.Clamp(x + (rng.Next(2) == 0 ? run : -run), 12f, Width - 12f);
                else y = Math.Clamp(y + (rng.Next(2) == 0 ? run : -run), 12f, Height - 12f);
                points.Add(new SKPoint(x, y));
                horizontal = !horizontal;
            }
            var lengths = new float[points.Count - 1];
            float total = 0;
            for (int s = 1; s < points.Count; s++)
            {
                float len = MathF.Sqrt(
                    (points[s].X - points[s - 1].X) * (points[s].X - points[s - 1].X) +
                    (points[s].Y - points[s - 1].Y) * (points[s].Y - points[s - 1].Y));
                lengths[s - 1] = len;
                total += len;
            }
            _traces.Add(new Trace
            {
                Points = points.ToArray(),
                Lengths = lengths,
                Total = MathF.Max(1f, total),
                Speed = 90f + rng.NextSingle() * 150f,
                Phase = rng.NextSingle() * total,
                Colour = Rgb(0.42f + rng.NextSingle() * 0.35f, 0.7f, 0.95f, 220),
            });
            _nodes.Add(points[0]);
            _nodes.Add(points[^1]);
        }
    }

    public override void Draw(SKCanvas canvas, VisualFrame frame, float width, float height)
    {
        canvas.Clear(new SKColor(2, 8, 7));
        float t = (float)frame.Clock;

        var dot = Fill(new SKColor(24, 82, 64, 115));
        for (float x = 12; x < width; x += 24)
            for (float y = 12; y < height; y += 24)
                canvas.DrawCircle(x, y, 1.1f, dot);

        var glowBoard = Stroke(new SKColor(30, 150, 110, 40), 4.5f, additive: false);
        var board = Stroke(new SKColor(56, 190, 145, 150), 1.5f, additive: false);
        foreach (var trace in _traces)
        {
            canvas.DrawPoints(SKPointMode.Polygon, trace.Points, glowBoard);
            canvas.DrawPoints(SKPointMode.Polygon, trace.Points, board);
        }

        foreach (var node in _nodes)
        {
            canvas.DrawCircle(node.X, node.Y, 4.2f, Fill(new SKColor(34, 125, 96, 225)));
            canvas.DrawCircle(node.X, node.Y, 1.8f, FillPlus(new SKColor(150, 255, 210, 180)));
        }

        foreach (var trace in _traces)
        {
            DrawPulse(canvas, trace, t, frame, 0f);
            DrawPulse(canvas, trace, t, frame, 0.5f);
        }

        if (frame.Hat)
        {
            foreach (var node in _nodes)
                canvas.DrawCircle(node.X, node.Y, 3f + frame.HatEnv * 7f,
                    FillPlus(new SKColor(255, 230, 160, 170)));
        }

        // Processor block pulsing on the kick.
        float chipX = width * 0.5f, chipY = height * 0.5f;
        float chip = 34f + frame.KickEnv * 8f;
        canvas.DrawRect(chipX - chip, chipY - chip, chip * 2, chip * 2,
            Fill(new SKColor(10, 34, 30, 235)));
        canvas.DrawRect(chipX - chip, chipY - chip, chip * 2, chip * 2,
            Stroke(new SKColor(90, 230, 190, (byte)Math.Clamp(90 + frame.KickEnv * 150, 0f, 255f)), 1.4f));
        for (int i = 0; i < 7; i++)
        {
            float off = -chip + (i + 0.5f) * (chip * 2 / 7);
            var pin = Stroke(new SKColor(80, 200, 165, 120), 1f, additive: false);
            canvas.DrawLine(chipX + off, chipY - chip, chipX + off, chipY - chip - 8, pin);
            canvas.DrawLine(chipX + off, chipY + chip, chipX + off, chipY + chip + 8, pin);
            canvas.DrawLine(chipX - chip, chipY + off, chipX - chip - 8, chipY + off, pin);
            canvas.DrawLine(chipX + chip, chipY + off, chipX + chip + 8, chipY + off, pin);
        }
        Glow(canvas, new SKPoint(chipX, chipY), chip * 2.4f,
            new SKColor(70, 230, 180, (byte)Math.Clamp(18 + frame.Level * 40, 0f, 255f)));
    }

    private void DrawPulse(SKCanvas canvas, Trace trace, float t, VisualFrame frame, float offset)
    {
        int count = trace.Points.Length;
        if (count < 2 || trace.Total <= 0f) return;
        float distance = (trace.Phase + offset * trace.Total + t * trace.Speed * (1f + frame.Level * 0.8f)) % trace.Total;
        int segment = 0;
        while (segment < trace.Lengths.Length - 1 && distance > trace.Lengths[segment])
        {
            distance -= trace.Lengths[segment];
            segment++;
        }
        float frac = Math.Clamp(distance / MathF.Max(1f, trace.Lengths[segment]), 0f, 1f);
        var a = trace.Points[segment];
        var b = trace.Points[Math.Min(count - 1, segment + 1)];
        float px = a.X + (b.X - a.X) * frac;
        float py = a.Y + (b.Y - a.Y) * frac;

        // Short comet tail behind the pulse head.
        float tail = 30f + frame.Level * 34f;
        float dirX = b.X - a.X;
        float dirY = b.Y - a.Y;
        float len = MathF.Max(0.001f, MathF.Sqrt(dirX * dirX + dirY * dirY));
        float tx = px - dirX / len * tail;
        float ty = py - dirY / len * tail;
        canvas.DrawLine(tx, ty, px, py, Stroke(trace.Colour.WithAlpha(90), 6f));
        canvas.DrawLine(tx, ty, px, py, Stroke(trace.Colour, 2f));
        canvas.DrawCircle(px, py, 2.6f + frame.Pulse * 2.4f, FillPlus(new SKColor(220, 255, 240, 235)));
        Glow(canvas, new SKPoint(px, py), 16 + frame.Level * 20, trace.Colour.WithAlpha(110));
    }
}
