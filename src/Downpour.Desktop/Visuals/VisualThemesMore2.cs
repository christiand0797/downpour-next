using SkiaSharp;

namespace Downpour_Desktop.Visuals;

// --------------------------------------------------------------------------- bubbles

/// <summary>Glowing bubbles rising through deep water; kicks swell them and pop the nearest.</summary>
internal sealed class BubblesVisual : VisualTheme
{
    private const int Count = 78;
    private readonly float[] _x = new float[Count];
    private readonly float[] _y = new float[Count];
    private readonly float[] _speed = new float[Count];
    private readonly float[] _size = new float[Count];
    private readonly float[] _hue = new float[Count];
    private readonly float[] _phase = new float[Count];

    public override string Name => "bubbles";
    public override string Title => "BUBBLES";

    public override SKColor Accent => new(140, 220, 255);

    protected override void Build()
    {
        for (int i = 0; i < Count; i++)
        {
            _x[i] = Hash(i, 1.3f, 21f);
            _y[i] = Hash(i, 2.6f, 23f);
            _speed[i] = 0.02f + Hash(i, 3.9f, 27f) * 0.07f;
            _size[i] = 2.5f + Hash(i, 4.2f, 29f) * 12f;
            _hue[i] = 0.45f + Hash(i, 5.4f, 33f) * 0.18f;
            _phase[i] = Hash(i, 6.8f, 37f) * MathF.PI * 2f;
        }
    }

    public override void Draw(SKCanvas canvas, VisualFrame frame, float width, float height)
    {
        FillVertical(canvas, width, height, new SKColor(2, 14, 24), new SKColor(3, 30, 44));
        float t = (float)frame.Clock;

        // Surface light from above.
        using (var shaft = new SKPaint
               {
                   Shader = SKShader.CreateLinearGradient(
                       new SKPoint(0, 0), new SKPoint(0, height * 0.6f),
                       new[] { new SKColor(140, 230, 255, 40), new SKColor(140, 230, 255, 0) },
                       null, SKShaderTileMode.Clamp),
                   BlendMode = SKBlendMode.Plus,
               })
            canvas.DrawRect(0, 0, width, height * 0.6f, shaft);

        using var body = new SKPaint { IsAntialias = true, BlendMode = SKBlendMode.Plus };
        using var rim = new SKPaint
        {
            IsAntialias = true,
            Style = SKPaintStyle.Stroke,
            StrokeWidth = 1.1f,
            BlendMode = SKBlendMode.Plus,
        };
        using var glint = new SKPaint { IsAntialias = true, Color = new SKColor(230, 250, 255, 190) };
        float rise = 1f + frame.Bass * 2.4f;
        for (int i = 0; i < Count; i++)
        {
            float y = (_y[i] * height - t * _speed[i] * height * rise) % (height + 60f);
            if (y < 0) y += height + 60f;
            float x = _x[i] * width + MathF.Sin(t * 0.6f + _phase[i]) * (10f + frame.Treble * 26f);
            float pop = 1f + frame.KickEnv * 0.35f * MathF.Sin(_phase[i] * 3f);
            float size = _size[i] * pop;

            body.Color = Rgb(_hue[i], 0.6f, 0.9f, 26);
            canvas.DrawCircle(x, y, size, body);
            rim.Color = Rgb(_hue[i], 0.5f, 1f, 150);
            canvas.DrawCircle(x, y, size, rim);
            canvas.DrawCircle(x - size * 0.32f, y - size * 0.34f, Math.Max(0.8f, size * 0.22f), glint);
        }

        // Caustic shimmer along the top.
        using (var caustic = new SKPaint
               {
                   Shader = SKShader.CreateLinearGradient(
                       new SKPoint(0, 0), new SKPoint(0, 46),
                       new[] { new SKColor(170, 240, 255, 26), new SKColor(170, 240, 255, 0) },
                       null, SKShaderTileMode.Clamp),
               })
            canvas.DrawRect(0, 0, width, 46, caustic);
    }
}

// --------------------------------------------------------------------------- lissajous

/// <summary>Left/right waveforms folded into three glowing Lissajous figures.</summary>
internal sealed class LissajousVisual : VisualTheme
{
    private static readonly (int X, int Y, float Hue)[] Ratios =
    {
        (3, 2, 0.55f),
        (5, 4, 0.82f),
        (2, 3, 0.36f),
    };

    public override string Name => "lissajous";
    public override string Title => "LISSAJOUS";

    public override SKColor Accent => new(150, 255, 160);

    public override void Draw(SKCanvas canvas, VisualFrame frame, float width, float height)
    {
        canvas.Clear(new SKColor(2, 3, 9));
        float cx = width * 0.5f, cy = height * 0.5f;
        float scale = MathF.Min(width, height) * 0.34f;
        float t = (float)frame.Clock;
        float rotate = t * 4f + frame.KickEnv * 12f;

        Glow(canvas, new SKPoint(cx, cy), scale * 2f, Rgb(0.55f, 0.5f, 0.5f, (byte)Math.Clamp(18 + frame.Level * 40, 0f, 255f)));

        using var path = new SKPath();
        using var stroke = new SKPaint
        {
            IsAntialias = true,
            Style = SKPaintStyle.Stroke,
            StrokeCap = SKStrokeCap.Round,
            BlendMode = SKBlendMode.Plus,
        };
        for (int figure = 0; figure < Ratios.Length; figure++)
        {
            var (kx, ky, hue) = Ratios[figure];
            path.Reset();
            for (int i = 0; i <= VisualFrame.WaveformPoints; i++)
            {
                int sample = i % VisualFrame.WaveformPoints;
                float u = i / (float)VisualFrame.WaveformPoints;
                float angle = u * MathF.PI * 2f;
                float wobble = 1f + (frame.Waveform[sample] * 0.6f) + frame.Bass * 0.1f;
                float x = cx + MathF.Cos(angle * kx + rotate * 0.01f * (figure + 1)) * scale * wobble;
                float y = cy + MathF.Sin(angle * ky) * scale * wobble * 0.82f;
                if (i == 0) path.MoveTo(x, y);
                else path.LineTo(x, y);
            }
            stroke.StrokeWidth = 5.5f + frame.Pulse * 2f;
            stroke.Color = Rgb(hue, 0.6f, 0.9f, (byte)Math.Clamp(18 + frame.Level * 30, 0f, 255f));
            canvas.DrawPath(path, stroke);
            stroke.StrokeWidth = 1.4f;
            stroke.Color = Rgb(hue, 0.55f, 1f, (byte)Math.Clamp(120 + frame.Peak * 120, 0f, 255f));
            canvas.DrawPath(path, stroke);
        }

        // Beam traces the right channel as a moving comet.
        float head = (float)(frame.Clock * 0.35 % 1.0) * MathF.PI * 2f;
        using (var dot = new SKPaint { IsAntialias = true, BlendMode = SKBlendMode.Plus })
        {
            for (int trail = 0; trail < 26; trail++)
            {
                float a = head - trail * 0.045f;
                float r = scale * (1f + frame.Rms * 0.4f);
                dot.Color = new SKColor(220, 245, 255, (byte)Math.Clamp(200 - trail * 7, 0f, 255f));
                canvas.DrawCircle(cx + MathF.Cos(a * 3f) * r, cy + MathF.Sin(a * 2f) * r * 0.82f,
                    Math.Max(0.6f, 3.4f - trail * 0.1f), dot);
            }
        }
    }
}

// --------------------------------------------------------------------------- radial equalizer

/// <summary>The 64 bands wrapped into a full circle, with peak caps and a pulsing core.</summary>
internal sealed class RadialEqVisual : VisualTheme
{
    public override string Name => "radial-eq";
    public override string Title => "RADIAL EQ";

    public override SKColor Accent => new(120, 235, 255);

    public override void Draw(SKCanvas canvas, VisualFrame frame, float width, float height)
    {
        canvas.Clear(new SKColor(3, 4, 10));
        float cx = width * 0.5f, cy = height * 0.52f;
        float t = (float)frame.Clock;
        float inner = MathF.Min(width, height) * 0.16f;
        float reach = MathF.Min(width, height) * 0.3f;
        float spin = t * 6f + frame.KickEnv * 22f;

        Glow(canvas, new SKPoint(cx, cy), inner * 3.4f,
            Rgb(0.55f, 0.75f, 0.9f, (byte)Math.Clamp(40 + frame.Level * 90, 0f, 255f)));

        using var bar = new SKPaint
        {
            IsAntialias = true,
            Style = SKPaintStyle.Stroke,
            StrokeCap = SKStrokeCap.Round,
            BlendMode = SKBlendMode.Plus,
        };
        using var cap = new SKPaint { IsAntialias = true, BlendMode = SKBlendMode.Plus };
        for (int i = 0; i < VisualFrame.BandCount; i++)
        {
            float angle = i / (float)VisualFrame.BandCount * MathF.PI * 2f - MathF.PI * 0.5f + spin * MathF.PI / 180f;
            float cos = MathF.Cos(angle), sin = MathF.Sin(angle);
            float value = frame.Bands[i];
            float peak = frame.Peaks[i];
            float hue = 0.55f + i / (float)VisualFrame.BandCount * 0.3f;
            float length = reach * value;

            bar.StrokeWidth = MathF.Max(2.2f, (MathF.PI * 2f * inner / VisualFrame.BandCount) * 0.7f);
            bar.Color = Rgb(hue, 0.65f, 0.95f, (byte)Math.Clamp(90 + value * 165, 0f, 255f));
            canvas.DrawLine(cx + cos * inner, cy + sin * inner,
                cx + cos * (inner + length), cy + sin * (inner + length), bar);

            bar.StrokeWidth = 1.1f;
            bar.Color = Rgb(hue, 0.7f, 0.9f, 50);
            canvas.DrawLine(cx + cos * (inner - length * 0.32f), cy + sin * (inner - length * 0.32f),
                cx + cos * inner, cy + sin * inner, bar);

            cap.Color = Rgb(hue, 0.5f, 1f, (byte)Math.Clamp(190 - (1f - peak) * 120, 0f, 255f));
            canvas.DrawCircle(cx + cos * (inner + reach * peak), cy + sin * (inner + reach * peak), 1.7f, cap);
        }

        using (var core = new SKPaint
               {
                   IsAntialias = true,
                   Style = SKPaintStyle.Stroke,
                   StrokeWidth = 1.4f,
                   Color = new SKColor(170, 235, 255, (byte)Math.Clamp(120 + frame.Pulse * 120, 0f, 255f)),
                   BlendMode = SKBlendMode.Plus,
               })
            canvas.DrawCircle(cx, cy, inner * (0.72f + frame.Level * 0.12f), core);

        using (var disc = new SKPaint
               {
                   IsAntialias = true,
                   Shader = SKShader.CreateRadialGradient(
                       new SKPoint(cx, cy), inner * 0.6f,
                       new[] { new SKColor(220, 250, 255, (byte)Math.Clamp(200 + frame.Pulse * 55, 0f, 255f)), new SKColor(60, 160, 220, 0) },
                       null, SKShaderTileMode.Clamp),
                   BlendMode = SKBlendMode.Plus,
               })
            canvas.DrawCircle(cx, cy, inner * 0.6f, disc);
    }
}

// --------------------------------------------------------------------------- swarm

/// <summary>A boid-like swarm: coils around the centre, splashes outward on every kick.</summary>
internal sealed class SwarmVisual : VisualTheme
{
    private const int Count = 160;
    private readonly float[] _x = new float[Count];
    private readonly float[] _y = new float[Count];
    private readonly float[] _vx = new float[Count];
    private readonly float[] _vy = new float[Count];
    private readonly float[] _hue = new float[Count];
    private double _last;

    public override string Name => "swarm";
    public override string Title => "SWARM";

    public override SKColor Accent => new(160, 210, 255);

    protected override void Build()
    {
        for (int i = 0; i < Count; i++)
        {
            _x[i] = Width * 0.5f + (Hash(i, 1f, 3f) - 0.5f) * Width * 0.6f;
            _y[i] = Height * 0.5f + (Hash(i, 2f, 5f) - 0.5f) * Height * 0.6f;
            _vx[i] = (Hash(i, 3f, 7f) - 0.5f) * 40f;
            _vy[i] = (Hash(i, 4f, 9f) - 0.5f) * 40f;
            _hue[i] = 0.5f + Hash(i, 5f, 11f) * 0.22f;
        }
        _last = 0;
    }

    public override void Draw(SKCanvas canvas, VisualFrame frame, float width, float height)
    {
        canvas.Clear(new SKColor(2, 3, 9));
        float t = (float)frame.Clock;
        float dt = _last <= 0 ? 0.016f : Math.Clamp((float)(frame.Clock - _last), 0f, 0.05f);
        _last = frame.Clock;
        float cx = width * 0.5f + MathF.Sin(t * 0.23f) * width * 0.18f;
        float cy = height * 0.5f + MathF.Cos(t * 0.19f) * height * 0.16f;
        float swirl = 0.8f + frame.Level * 1.6f;

        using var trail = new SKPaint
        {
            IsAntialias = true,
            Style = SKPaintStyle.Stroke,
            StrokeCap = SKStrokeCap.Round,
            BlendMode = SKBlendMode.Plus,
        };
        using var dot = new SKPaint { IsAntialias = true, BlendMode = SKBlendMode.Plus };
        for (int i = 0; i < Count; i++)
        {
            float dx = cx - _x[i], dy = cy - _y[i];
            float dist = MathF.Sqrt(dx * dx + dy * dy) + 0.001f;
            float pull = 26f + frame.Bass * 120f;
            _vx[i] += (dx / dist) * pull * dt + (-dy / dist) * swirl * 30f * dt;
            _vy[i] += (dy / dist) * pull * dt + (dx / dist) * swirl * 30f * dt;
            _vx[i] *= 1f - dt * 0.9f;
            _vy[i] *= 1f - dt * 0.9f;
            if (frame.Kick)
            {
                _vx[i] -= dx / dist * 180f;
                _vy[i] -= dy / dist * 180f;
            }
            _x[i] += _vx[i] * dt;
            _y[i] += _vy[i] * dt;
            if (_x[i] < -20f) _x[i] = width + 20f;
            if (_x[i] > width + 20f) _x[i] = -20f;
            if (_y[i] < -20f) _y[i] = height + 20f;
            if (_y[i] > height + 20f) _y[i] = -20f;

            float speed = MathF.Sqrt(_vx[i] * _vx[i] + _vy[i] * _vy[i]);
            byte alpha = (byte)Math.Clamp(60 + speed * 0.7f, 0f, 255f);
            trail.StrokeWidth = 1.1f;
            trail.Color = Rgb(_hue[i], 0.55f, 0.95f, (byte)(alpha / 2));
            canvas.DrawLine(_x[i], _y[i], _x[i] - _vx[i] * 0.06f, _y[i] - _vy[i] * 0.06f, trail);
            dot.Color = Rgb(_hue[i], 0.5f, 1f, alpha);
            canvas.DrawCircle(_x[i], _y[i], 1.3f + speed * 0.006f, dot);
        }

        Glow(canvas, new SKPoint(cx, cy), 60 + frame.Bass * 120,
            Rgb(0.56f, 0.6f, 0.5f, (byte)Math.Clamp(14 + frame.Level * 34, 0f, 255f)));
    }
}

// --------------------------------------------------------------------------- truchet

/// <summary>Flowing Truchet arcs on a dark field; the pattern flips on beats and glows with the bands.</summary>
internal sealed class TruchetVisual : VisualTheme
{
    private const int Cols = 12;
    private const int Rows = 7;

    public override string Name => "truchet";
    public override string Title => "TRUCHET";

    public override SKColor Accent => new(120, 200, 255);

    public override void Draw(SKCanvas canvas, VisualFrame frame, float width, float height)
    {
        canvas.Clear(new SKColor(3, 3, 10));
        float t = (float)frame.Clock;
        float cw = width / Cols, ch = height / Rows;

        using var glow = new SKPaint
        {
            Shader = SKShader.CreateRadialGradient(
                new SKPoint(width * 0.5f, height * 0.5f), width * 0.6f,
                new[] { new SKColor(60, 140, 200, (byte)Math.Clamp(16 + frame.Level * 30, 0f, 255f)), new SKColor(0, 0, 0, 0) },
                null, SKShaderTileMode.Clamp),
        };
        canvas.DrawRect(0, 0, width, height, glow);

        using var arc = new SKPaint
        {
            IsAntialias = true,
            Style = SKPaintStyle.Stroke,
            StrokeCap = SKStrokeCap.Round,
            BlendMode = SKBlendMode.Plus,
        };
        for (int gy = 0; gy < Rows; gy++)
        {
            for (int gx = 0; gx < Cols; gx++)
            {
                float speed = 0.25f + Hash(gx, gy, 5f) * 0.5f;
                float flip = Hash(gx, gy, MathF.Floor(t * speed)) > 0.5f ? 1f : 0f;
                float hue = 0.5f + Hash(gx, gy, 9f) * 0.22f;
                float x = gx * cw, y = gy * ch;
                float band = frame.BandAt((gx / (float)Cols + gy / (float)Rows) * 0.5f);
                arc.StrokeWidth = 1.4f + band * 3.4f + frame.KickEnv * 0.8f;
                arc.Color = Rgb(hue, 0.6f, 0.9f, (byte)Math.Clamp(60 + band * 170, 0f, 255f));

                if (flip < 0.5f)
                {
                    canvas.DrawArc(SKRect.Create(x, y, cw * 2f, ch * 2f), 180f, 90f, false, arc);
                    canvas.DrawArc(SKRect.Create(x - cw, y - ch, cw * 2f, ch * 2f), 0f, 90f, false, arc);
                }
                else
                {
                    canvas.DrawArc(SKRect.Create(x - cw, y, cw * 2f, ch * 2f), 0f, 90f, false, arc);
                    canvas.DrawArc(SKRect.Create(x, y - ch, cw * 2f, ch * 2f), 180f, 90f, false, arc);
                }
            }
        }
    }
}

// --------------------------------------------------------------------------- prism

/// <summary>A glass prism splitting a white beam into a fan of spectrum rays that breathe with the bands.</summary>
internal sealed class PrismVisual : VisualTheme
{
    public override string Name => "prism";
    public override string Title => "PRISM";

    public override SKColor Accent => new(200, 160, 255);

    public override void Draw(SKCanvas canvas, VisualFrame frame, float width, float height)
    {
        canvas.Clear(new SKColor(4, 4, 12));
        float t = (float)frame.Clock;
        float cx = width * 0.5f, cy = height * 0.52f;
        float spin = MathF.Sin(t * 0.25f) * 4f + frame.KickEnv * 6f;

        using (var star = new SKPaint { IsAntialias = true })
        {
            for (int i = 0; i < 70; i++)
            {
                byte alpha = (byte)Math.Clamp(40 + 70 * MathF.Sin(t * 0.6f + i * 1.3f) * 0.5f + 40, 0f, 255f);
                star.Color = new SKColor(190, 205, 245, alpha);
                canvas.DrawCircle(Hash(i, 1f, 2f) * width, Hash(i, 3f, 4f) * height, Hash(i, 5f, 6f) * 1.1f + 0.3f, star);
            }
        }

        Glow(canvas, new SKPoint(cx, cy), 210,
            Rgb(0.7f, 0.55f, 0.9f, (byte)Math.Clamp(20 + frame.Level * 50, 0f, 255f)));

        canvas.Save();
        canvas.RotateDegrees(spin, cx, cy);

        // Glass body.
        using (var prism = new SKPath())
        {
            prism.MoveTo(cx, cy - 104);
            prism.LineTo(cx + 94, cy + 70);
            prism.LineTo(cx - 94, cy + 70);
            prism.Close();
            using (var fill = new SKPaint
                   {
                       IsAntialias = true,
                       Shader = SKShader.CreateLinearGradient(
                           new SKPoint(cx - 90, cy - 90), new SKPoint(cx + 90, cy + 70),
                           new[] { new SKColor(120, 170, 235, 42), new SKColor(90, 110, 200, 18) },
                           null, SKShaderTileMode.Clamp),
                   })
                canvas.DrawPath(prism, fill);
            using (var edge = new SKPaint
                   {
                       IsAntialias = true,
                       Style = SKPaintStyle.Stroke,
                       StrokeWidth = 1.6f,
                       Color = new SKColor(180, 225, 255, (byte)Math.Clamp(120 + frame.Pulse * 90, 0f, 255f)),
                       BlendMode = SKBlendMode.Plus,
                   })
                canvas.DrawPath(prism, edge);
        }

        // Incoming white beam.
        using (var beam = new SKPaint
               {
                   IsAntialias = true,
                   Style = SKPaintStyle.Stroke,
                   StrokeCap = SKStrokeCap.Round,
                   StrokeWidth = 2.4f,
                   Color = new SKColor(255, 255, 255, (byte)Math.Clamp(150 + frame.Level * 90, 0f, 255f)),
                   BlendMode = SKBlendMode.Plus,
               })
            canvas.DrawLine(0, cy - 46, cx - 44, cy - 30, beam);

        // Refracted fan.
        using (var ray = new SKPaint
               {
                   IsAntialias = true,
                   Style = SKPaintStyle.Stroke,
                   StrokeCap = SKStrokeCap.Round,
                   BlendMode = SKBlendMode.Plus,
               })
        {
            for (int i = 0; i < 40; i++)
            {
                float u = i / 39f;
                float angle = -38f + u * 62f;
                float length = (width * 0.42f) * (0.72f + frame.BandAt(u) * 0.5f);
                float radians = angle * MathF.PI / 180f;
                float x2 = cx + MathF.Cos(radians) * length;
                float y2 = cy + 26 + MathF.Sin(radians) * length * 0.62f;
                ray.StrokeWidth = 3.6f;
                ray.Color = Rgb(0.82f - u * 0.7f, 0.7f, 0.9f, 26);
                canvas.DrawLine(cx + 62, cy + 22, x2, y2, ray);
                ray.StrokeWidth = 1.1f;
                ray.Color = Rgb(0.82f - u * 0.7f, 0.55f, 1f, (byte)Math.Clamp(120 + frame.BandAt(u) * 130, 0f, 255f));
                canvas.DrawLine(cx + 62, cy + 22, x2, y2, ray);
            }
        }

        canvas.Restore();

        // Dust motes catching the light.
        using (var mote = new SKPaint { IsAntialias = true, BlendMode = SKBlendMode.Plus })
        {
            for (int i = 0; i < 34; i++)
            {
                float y = (Hash(i, 2f, 8f) * height + t * (6f + Hash(i, 3f, 9f) * 12f)) % height;
                mote.Color = new SKColor(220, 240, 255, (byte)(20 + Hash(i, 4f, 10f) * 60));
                canvas.DrawCircle(Hash(i, 1f, 7f) * width, y, Hash(i, 5f, 11f) * 1.2f + 0.4f, mote);
            }
        }
    }
}

// --------------------------------------------------------------------------- clockwork

/// <summary>Brass gears on a blueprint: tooth counts and speeds derived from the tempo.</summary>
internal sealed class ClockworkVisual : VisualTheme
{
    private static readonly (float X, float Y, float R, int Teeth, float Speed)[] Gears =
    {
        (300f, 250f, 88f, 18, 0.32f),
        (452f, 214f, 58f, 12, -0.49f),
        (392f, 366f, 64f, 14, -0.3f),
        (566f, 300f, 74f, 16, 0.38f),
        (678f, 214f, 46f, 10, -0.62f),
        (204f, 172f, 38f, 9, -0.74f),
    };
    private float _angle;

    public override string Name => "clockwork";
    public override string Title => "CLOCKWORK";

    public override SKColor Accent => new(240, 190, 110);

    public override void Draw(SKCanvas canvas, VisualFrame frame, float width, float height)
    {
        canvas.Clear(new SKColor(4, 6, 10));
        float t = (float)frame.Clock;

        // Blueprint grid.
        using (var grid = new SKPaint { IsAntialias = false, Color = new SKColor(80, 150, 200, 13), StrokeWidth = 1f })
        {
            for (float x = 0; x < width; x += 40f) canvas.DrawLine(x, 0, x, height, grid);
            for (float y = 0; y < height; y += 40f) canvas.DrawLine(0, y, width, y, grid);
        }

        _angle += (0.22f + frame.Level * 0.5f) * 0.016f;

        using var body = new SKPaint { IsAntialias = true };
        using var edge = new SKPaint
        {
            IsAntialias = true,
            Style = SKPaintStyle.Stroke,
            StrokeCap = SKStrokeCap.Round,
            BlendMode = SKBlendMode.Plus,
        };
        for (int g = 0; g < Gears.Length; g++)
        {
            var (gx, gy, radius, teeth, speed) = Gears[g];
            float angle = (_angle * speed * 360f) % 360f;
            body.Color = new SKColor(24, 18, 8, 235);
            canvas.DrawCircle(gx, gy, radius, body);
            body.Style = SKPaintStyle.Stroke;
            body.StrokeWidth = 2f;
            body.Color = new SKColor(180, 128, 58, 200);
            canvas.DrawCircle(gx, gy, radius, body);
            body.Style = SKPaintStyle.Fill;

            edge.Color = Rgb(0.09f, 0.55f, 0.9f, (byte)Math.Clamp(110 + frame.BandAt(g / (float)Gears.Length) * 120, 0f, 255f));
            edge.StrokeWidth = 2.4f;
            float toothW = MathF.PI * 2f / teeth;
            for (int tooth = 0; tooth < teeth; tooth++)
            {
                float a = angle * MathF.PI / 180f + tooth * toothW;
                canvas.DrawLine(
                    gx + MathF.Cos(a) * (radius - 6f), gy + MathF.Sin(a) * (radius - 6f),
                    gx + MathF.Cos(a) * (radius + 7f), gy + MathF.Sin(a) * (radius + 7f), edge);
            }

            edge.StrokeWidth = 1f;
            edge.Color = new SKColor(180, 128, 58, 90);
            canvas.DrawCircle(gx, gy, radius * 0.72f, edge);
            canvas.DrawCircle(gx, gy, radius * 0.34f, edge);
            edge.StrokeWidth = 2f;
            for (int spoke = 0; spoke < 5; spoke++)
            {
                float a = angle * MathF.PI / 180f + spoke * MathF.PI * 2f / 5f;
                canvas.DrawLine(
                    gx + MathF.Cos(a) * radius * 0.2f, gy + MathF.Sin(a) * radius * 0.2f,
                    gx + MathF.Cos(a) * radius * 0.66f, gy + MathF.Sin(a) * radius * 0.66f, edge);
            }

            body.Color = new SKColor(230, 180, 90, (byte)Math.Clamp(200 + frame.Pulse * 55, 0f, 255f));
            canvas.DrawCircle(gx, gy, 4.2f + frame.KickEnv * 2f, body);
        }

        Glow(canvas, new SKPoint(Gears[0].X, Gears[0].Y), 60 + frame.KickEnv * 180,
            Rgb(0.09f, 0.6f, 0.7f, (byte)Math.Clamp(20 + frame.KickEnv * 90, 0f, 255f)));
    }
}

// --------------------------------------------------------------------------- night bloom

/// <summary>A dusk garden where each flower opens with its own band; fireflies drift between stems.</summary>
internal sealed class BloomVisual : VisualTheme
{
    private const int Flowers = 9;
    private const int Fireflies = 44;
    private readonly float[] _stemX = new float[Flowers];
    private readonly float[] _stemH = new float[Flowers];
    private readonly float[] _hue = new float[Flowers];
    private readonly float[] _phase = new float[Flowers];
    private readonly float[] _fx = new float[Fireflies];
    private readonly float[] _fy = new float[Fireflies];
    private readonly float[] _fp = new float[Fireflies];

    public override string Name => "bloom";
    public override string Title => "NIGHT BLOOM";

    public override SKColor Accent => new(255, 160, 210);

    protected override void Build()
    {
        for (int i = 0; i < Flowers; i++)
        {
            _stemX[i] = (i + 0.6f) / (Flowers + 0.2f);
            _stemH[i] = 0.24f + Hash(i, 1.4f, 3f) * 0.2f;
            _hue[i] = Hash(i, 2.7f, 5f);
            _phase[i] = Hash(i, 3.9f, 7f) * MathF.PI * 2f;
        }
        for (int i = 0; i < Fireflies; i++)
        {
            _fx[i] = Hash(i, 4.4f, 9f);
            _fy[i] = 0.45f + Hash(i, 5.6f, 11f) * 0.45f;
            _fp[i] = Hash(i, 6.8f, 13f) * MathF.PI * 2f;
        }
    }

    public override void Draw(SKCanvas canvas, VisualFrame frame, float width, float height)
    {
        FillVertical(canvas, width, height, new SKColor(12, 8, 28), new SKColor(60, 22, 52));
        float t = (float)frame.Clock;

        Glow(canvas, new SKPoint(width * 0.5f, height * 0.98f), height * 0.85f,
            Rgb(0.94f, 0.6f, 0.5f, (byte)Math.Clamp(30 + frame.Bass * 60, 0f, 255f)));

        // Ground.
        using (var ground = new SKPaint
               {
                   IsAntialias = true,
                   Color = new SKColor(14, 9, 24, 255),
                   Shader = SKShader.CreateLinearGradient(
                       new SKPoint(0, height * 0.86f), new SKPoint(0, height),
                       new[] { new SKColor(16, 10, 26, 0), new SKColor(10, 6, 18, 245) },
                       null, SKShaderTileMode.Clamp),
               })
            canvas.DrawRect(0, height * 0.86f, width, height * 0.14f, ground);

        using var stemPaint = new SKPaint
        {
            IsAntialias = true,
            Style = SKPaintStyle.Stroke,
            StrokeCap = SKStrokeCap.Round,
            StrokeWidth = 2.2f,
        };
        using var petal = new SKPaint { IsAntialias = true };
        using var core = new SKPaint { IsAntialias = true, BlendMode = SKBlendMode.Plus };
        for (int i = 0; i < Flowers; i++)
        {
            float baseY = height * 0.93f;
            float x = _stemX[i] * width;
            float bloom = Math.Clamp(frame.BandAt((i + 0.5f) / Flowers) * 1.5f, 0f, 1f);
            float stemH = _stemH[i] * height * (0.8f + bloom * 0.4f);
            float headX = x + MathF.Sin(t * 0.5f + _phase[i]) * 14f;
            float headY = baseY - stemH;

            stemPaint.Color = new SKColor(70, 130, 92, 190);
            using (var stem = new SKPath())
            {
                stem.MoveTo(x, baseY);
                stem.QuadTo(x + MathF.Sin(t * 0.4f + _phase[i]) * 26f, baseY - stemH * 0.55f, headX, headY);
                canvas.DrawPath(stem, stemPaint);
            }

            int petals = 6 + i % 3;
            float petalLen = (12f + bloom * 22f) * (0.8f + frame.Pulse * 0.3f);
            float petalWide = petalLen * 0.42f;
            for (int p = 0; p < petals; p++)
            {
                float a = p / (float)petals * MathF.PI * 2f + t * 0.3f + _phase[i];
                float px = headX + MathF.Cos(a) * petalLen * 0.55f;
                float py = headY + MathF.Sin(a) * petalLen * 0.55f;
                petal.Color = Rgb(_hue[i], 0.35f, 0.95f, (byte)Math.Clamp(70 + bloom * 165, 0f, 255f));
                canvas.Save();
                canvas.RotateDegrees(a * 180f / MathF.PI, px, py);
                canvas.DrawOval(SKRect.Create(px - petalLen * 0.5f, py - petalWide * 0.5f, petalLen, petalWide), petal);
                canvas.Restore();
            }

            core.Color = new SKColor(255, 240, 190, (byte)Math.Clamp(140 + bloom * 115, 0f, 255f));
            canvas.DrawCircle(headX, headY, 2.6f + bloom * 3.4f, core);
            Glow(canvas, new SKPoint(headX, headY), petalLen * 1.6f,
                Rgb(_hue[i], 0.4f, 0.9f, (byte)Math.Clamp(10 + bloom * 60, 0f, 255f)));
        }

        // Fireflies.
        using (var fly = new SKPaint { IsAntialias = true, BlendMode = SKBlendMode.Plus })
        {
            for (int i = 0; i < Fireflies; i++)
            {
                float x = _fx[i] * width + MathF.Sin(t * 0.5f + _fp[i]) * 60f;
                float y = _fy[i] * height + MathF.Cos(t * 0.4f + _fp[i] * 1.7f) * 34f;
                byte alpha = (byte)Math.Clamp(40 + 140 * MathF.Sin(t * 1.4f + _fp[i]) * 0.5f + 60, 0f, 255f);
                fly.Color = new SKColor(255, 226, 140, alpha);
                canvas.DrawCircle(x, y, 1.1f + frame.Air * 2.4f, fly);
            }
        }
    }
}
