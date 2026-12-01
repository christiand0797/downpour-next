using SkiaSharp;

namespace Downpour_Desktop.Visuals;

// --------------------------------------------------------------------------- molten

/// <summary>Slow lava blobs lit from below; bass swells the pool and kicks send embers up.</summary>
internal sealed class MoltenVisual : VisualTheme
{
    private const int Blobs = 9;
    private const int Embers = 90;
    private readonly float[] _br = new float[Blobs];
    private readonly float[] _bphase = new float[Blobs];
    private readonly float[] _bspeed = new float[Blobs];
    private readonly float[] _ex = new float[Embers];
    private readonly float[] _ey = new float[Embers];
    private readonly float[] _espeed = new float[Embers];
    private readonly float[] _esize = new float[Embers];

    public override string Name => "molten";
    public override string Title => "MOLTEN";

    public override SKColor Accent => new(255, 148, 64);

    protected override void Build()
    {
        for (int i = 0; i < Blobs; i++)
        {
            _br[i] = 0.16f + Hash(i, 7.7f, 19f) * 0.24f;
            _bphase[i] = Hash(i, 2.2f, 29f) * MathF.PI * 2f;
            _bspeed[i] = 0.14f + Hash(i, 8.8f, 31f) * 0.22f;
        }
        for (int i = 0; i < Embers; i++)
        {
            _ex[i] = Hash(i, 3.3f, 41f);
            _ey[i] = Hash(i, 9.1f, 43f);
            _espeed[i] = 0.02f + Hash(i, 5.5f, 47f) * 0.09f;
            _esize[i] = 0.5f + Hash(i, 6.6f, 53f) * 2.1f;
        }
    }

    public override void Draw(SKCanvas canvas, VisualFrame frame, float width, float height)
    {
        FillVertical(canvas, width, height, new SKColor(8, 2, 3), new SKColor(24, 6, 4));
        float t = (float)frame.Clock;
        float swell = 1f + frame.Bass * 0.5f + frame.KickEnv * 0.35f;

        for (int i = 0; i < Blobs; i++)
        {
            float x = (0.5f + MathF.Sin(t * _bspeed[i] + _bphase[i]) * 0.42f) * width;
            float y = (0.78f + MathF.Cos(t * _bspeed[i] * 0.73f + _bphase[i] * 1.7f) * 0.18f) * height;
            float radius = _br[i] * height * swell * (1f + MathF.Sin(t * 0.7f + i) * 0.08f);
            float heat = 0.02f + Hash(i, 2f, 3f) * 0.07f;
            var core = Rgb(heat, 0.95f, 0.85f, (byte)Math.Clamp(48 + frame.Bass * 90 + frame.Pulse * 20, 0f, 255f));
            using var shader = SKShader.CreateRadialGradient(
                new SKPoint(x, y), radius,
                new[] { core, Rgb(heat + 0.02f, 0.9f, 0.45f, 70), core.WithAlpha(0) },
                new[] { 0f, 0.55f, 1f }, SKShaderTileMode.Clamp);
            using var paint = new SKPaint { Shader = shader, BlendMode = SKBlendMode.Plus };
            canvas.DrawCircle(x, y, radius, paint);
        }

        // Crust that the pool glows through.
        using (var crust = new SKPaint
               {
                   Shader = SKShader.CreateLinearGradient(
                       new SKPoint(0, height * 0.7f), new SKPoint(0, height),
                       new[] { new SKColor(5, 1, 2, 0), new SKColor(4, 1, 2, 210) },
                       null, SKShaderTileMode.Clamp),
               })
            canvas.DrawRect(0, height * 0.7f, width, height * 0.3f, crust);

        float rise = 1f + frame.Bass * 2.2f;
        using var ember = new SKPaint { IsAntialias = true };
        for (int i = 0; i < Embers; i++)
        {
            float y = _ey[i] * height - t * _espeed[i] * height * rise;
            y %= height;
            if (y < 0) y += height;
            float x = _ex[i] * width + MathF.Sin(t * 0.8f + i * 1.7f) * 22f;
            byte alpha = (byte)Math.Clamp(70 + 120 * (1f - y / height), 0f, 255f);
            ember.Color = Rgb(0.05f, 0.85f, 0.95f, alpha);
            canvas.DrawCircle(x, y, _esize[i] * (0.7f + frame.KickEnv * 0.5f), ember);
        }

        Glow(canvas, new SKPoint(width * 0.5f, height * 1.02f), height * 0.6f,
            Rgb(0.03f, 0.9f, 0.5f, (byte)Math.Clamp(30 + frame.Bass * 70, 0f, 255f)));
    }
}

// --------------------------------------------------------------------------- wormhole

/// <summary>A tunnel of wobbling rings falling toward the camera, with a bright throat and spokes.</summary>
internal sealed class WormholeVisual : VisualTheme
{
    private const int Rings = 26;

    public override string Name => "wormhole";
    public override string Title => "WORMHOLE";

    public override SKColor Accent => new(180, 140, 255);

    public override void Draw(SKCanvas canvas, VisualFrame frame, float width, float height)
    {
        canvas.Clear(new SKColor(2, 2, 8));
        float cx = width * 0.5f, cy = height * 0.52f;
        float t = (float)frame.Clock;

        Glow(canvas, new SKPoint(cx, cy), 90 + frame.Bass * 150,
            Rgb(0.58f, 0.7f, 0.8f, (byte)Math.Clamp(50 + frame.Level * 90, 0f, 255f)));

        for (int i = Rings - 1; i >= 0; i--)
        {
            float phase = i / (float)Rings + t * 0.09f;
            phase -= MathF.Floor(phase);
            float depth = phase;                       // 0 = far, 1 = at the camera
            float radius = 12f + MathF.Pow(depth, 2.4f) * height * 1.35f;
            float wobble = 1f + frame.BandAt(depth) * 0.16f + frame.KickEnv * 0.05f;
            float rx = radius * wobble;
            float ry = radius * 0.56f * wobble;
            float spin = t * 0.22f + i * 0.05f;
            byte alpha = (byte)Math.Clamp(28 + depth * 210, 0f, 255f);
            float hue = 0.56f + depth * 0.16f + frame.Centroid * 0.12f;

            using var ring = new SKPaint
            {
                IsAntialias = true,
                Style = SKPaintStyle.Stroke,
                StrokeWidth = 0.8f + depth * 3.6f,
                Color = Rgb(hue, 0.72f, 0.95f, alpha),
                BlendMode = SKBlendMode.Plus,
            };
            canvas.Save();
            canvas.RotateDegrees(spin * 18f, cx, cy);
            canvas.DrawOval(SKRect.Create(cx - rx, cy - ry, rx * 2, ry * 2), ring);
            ring.StrokeWidth *= 2.6f;
            ring.Color = ring.Color.WithAlpha((byte)(alpha / 5));
            canvas.DrawOval(SKRect.Create(cx - rx, cy - ry, rx * 2, ry * 2), ring);
            canvas.Restore();
        }

        // Radial spokes spinning out of the throat.
        using (var spokes = new SKPaint
               {
                   IsAntialias = true,
                   Style = SKPaintStyle.Stroke,
                   StrokeWidth = 2f,
                   BlendMode = SKBlendMode.Plus,
               })
        {
            for (int i = 0; i < 36; i++)
            {
                float angle = i / 36f * MathF.PI * 2f + t * 0.3f;
                float length = 40 + frame.BandAt(i / 36f) * height * 0.9f;
                spokes.Color = Rgb(0.5f + i / 36f * 0.2f, 0.7f, 0.9f,
                    (byte)Math.Clamp(20 + frame.BandAt(i / 36f) * 120, 0f, 255f));
                canvas.DrawLine(
                    cx + MathF.Cos(angle) * 24, cy + MathF.Sin(angle) * 14,
                    cx + MathF.Cos(angle) * length, cy + MathF.Sin(angle) * length * 0.56f, spokes);
            }
        }

        using (var core = new SKPaint
               {
                   IsAntialias = true,
                   Color = new SKColor(240, 250, 255, (byte)Math.Clamp(150 + frame.Pulse * 100, 0f, 255f)),
                   BlendMode = SKBlendMode.Plus,
               })
            canvas.DrawCircle(cx, cy, 3.2f + frame.Level * 9f, core);
    }
}

// --------------------------------------------------------------------------- snowfall

/// <summary>Three parallax layers of snow over a frozen valley, with a moon and gusting wind.</summary>
internal sealed class SnowfallVisual : VisualTheme
{
    private const int Flakes = 320;
    private readonly float[] _x = new float[Flakes];
    private readonly float[] _y = new float[Flakes];
    private readonly float[] _z = new float[Flakes];
    private readonly float[] _spin = new float[Flakes];

    public override string Name => "snowfall";
    public override string Title => "SNOWFALL";

    public override SKColor Accent => new(190, 226, 255);

    protected override void Build()
    {
        for (int i = 0; i < Flakes; i++)
        {
            _x[i] = Hash(i, 1.1f, 3f);
            _y[i] = Hash(i, 2.2f, 5f);
            _z[i] = 0.15f + Hash(i, 3.3f, 7f) * 0.85f;
            _spin[i] = Hash(i, 4.4f, 9f) * MathF.PI * 2f;
        }
    }

    public override void Draw(SKCanvas canvas, VisualFrame frame, float width, float height)
    {
        FillVertical(canvas, width, height, new SKColor(6, 12, 26), new SKColor(18, 34, 58));
        float t = (float)frame.Clock;
        float horizon = height * 0.62f;

        var moon = new SKPoint(width * 0.76f, height * 0.24f);
        Glow(canvas, moon, 130, new SKColor(180, 214, 255, (byte)Math.Clamp(26 + frame.Air * 40, 0f, 255f)));
        using (var disc = new SKPaint { IsAntialias = true, Color = new SKColor(226, 236, 250, 235) })
            canvas.DrawCircle(moon, 30, disc);
        using (var shade = new SKPaint { IsAntialias = true, Color = new SKColor(190, 205, 232, 120) })
        {
            canvas.DrawCircle(moon + new SKPoint(-9, -6), 6, shade);
            canvas.DrawCircle(moon + new SKPoint(7, 8), 4, shade);
            canvas.DrawCircle(moon + new SKPoint(-2, 12), 3, shade);
        }

        using (var ridge = new SKPaint { IsAntialias = true, Color = new SKColor(11, 22, 40, 255) })
        using (var path = new SKPath())
        {
            path.MoveTo(0, height);
            path.LineTo(0, horizon + 26);
            for (int x = 0; x <= 12; x++)
                path.LineTo(x / 12f * width, horizon + MathF.Sin(x * 1.3f + 1.1f) * 24f - 8f);
            path.LineTo(width, height);
            path.Close();
            canvas.DrawPath(path, ridge);

            using var closer = new SKPaint { IsAntialias = true, Color = new SKColor(7, 15, 29, 255) };
            using var near = new SKPath();
            near.MoveTo(0, height);
            near.LineTo(0, horizon + 74);
            for (int x = 0; x < 10; x++)
                near.LineTo(x / 9f * width, horizon + 70 + MathF.Sin(x * 0.9f + 3f) * 30f);
            near.LineTo(width, height);
            near.Close();
            canvas.DrawPath(near, closer);
        }

        float wind = MathF.Sin(t * 0.35f) * (18f + frame.Treble * 70f) + frame.KickEnv * 26f;
        using var flake = new SKPaint { IsAntialias = true };
        for (int i = 0; i < Flakes; i++)
        {
            float z = _z[i];
            float fall = (0.035f + z * 0.1f) * (1f + frame.Bass * 0.6f);
            float y = (_y[i] * height + t * fall * height) % (height + 20f);
            float x = (_x[i] * width + MathF.Sin(t * (0.3f + z * 0.5f) + _spin[i]) * 12f * z + wind * z) % (width + 30f);
            if (x < -15f) x += width + 30f;
            flake.Color = new SKColor(222, 238, 255, (byte)Math.Clamp(40 + z * 190, 0f, 255f));
            canvas.DrawCircle(x, y, 0.6f + z * 2.6f, flake);
        }

        using (var haze = new SKPaint
               {
                   Shader = SKShader.CreateLinearGradient(
                       new SKPoint(0, height * 0.55f), new SKPoint(0, height),
                       new[] { new SKColor(150, 190, 235, 0), new SKColor(150, 190, 235, 26) },
                       null, SKShaderTileMode.Clamp),
               })
            canvas.DrawRect(0, height * 0.55f, width, height * 0.45f, haze);
    }
}

// --------------------------------------------------------------------------- rain on glass

/// <summary>Blurred city bokeh behind a wet pane: droplets swell, streak down and wipe the light.</summary>
internal sealed class RainGlassVisual : VisualTheme
{
    private const int Lights = 26;
    private const int Drops = 52;
    private readonly float[] _lx = new float[Lights];
    private readonly float[] _ly = new float[Lights];
    private readonly float[] _lh = new float[Lights];
    private readonly float[] _lr = new float[Lights];
    private readonly float[] _dx = new float[Drops];
    private readonly float[] _dy = new float[Drops];
    private readonly float[] _dspeed = new float[Drops];
    private readonly float[] _dsize = new float[Drops];

    public override string Name => "rain-glass";
    public override string Title => "RAIN ON GLASS";

    public override SKColor Accent => new(150, 200, 235);

    protected override void Build()
    {
        for (int i = 0; i < Lights; i++)
        {
            _lx[i] = Hash(i, 1.7f, 2f);
            _ly[i] = 0.2f + Hash(i, 3.1f, 4f) * 0.6f;
            _lh[i] = Hash(i, 5.3f, 6f);
            _lr[i] = 18f + Hash(i, 7.9f, 8f) * 46f;
        }
        for (int i = 0; i < Drops; i++)
        {
            _dx[i] = Hash(i, 2.9f, 12f);
            _dy[i] = Hash(i, 4.7f, 14f);
            _dspeed[i] = 0.02f + Hash(i, 6.1f, 16f) * 0.07f;
            _dsize[i] = 2.2f + Hash(i, 8.3f, 18f) * 5.5f;
        }
    }

    public override void Draw(SKCanvas canvas, VisualFrame frame, float width, float height)
    {
        FillVertical(canvas, width, height, new SKColor(6, 10, 20), new SKColor(9, 16, 30));
        float t = (float)frame.Clock;

        for (int i = 0; i < Lights; i++)
        {
            var centre = new SKPoint(_lx[i] * width + MathF.Sin(t * 0.1f + i) * 6f, _ly[i] * height);
            float radius = _lr[i] * (1f + frame.Bass * 0.25f);
            var colour = Rgb(0.02f + _lh[i] * 0.92f, 0.62f, 0.85f,
                (byte)Math.Clamp(18 + frame.Peak * 40, 0f, 255f));
            using var shader = SKShader.CreateRadialGradient(
                centre, radius, new[] { colour, colour.WithAlpha(0) }, null, SKShaderTileMode.Clamp);
            using var paint = new SKPaint { Shader = shader, BlendMode = SKBlendMode.Plus };
            canvas.DrawCircle(centre, radius, paint);
        }

        using (var fog = new SKPaint
               {
                   Shader = SKShader.CreateLinearGradient(
                       new SKPoint(0, 0), new SKPoint(0, height),
                       new[] { new SKColor(150, 190, 235, 30), new SKColor(120, 170, 230, 8) },
                       null, SKShaderTileMode.Clamp),
               })
            canvas.DrawRect(0, 0, width, height, fog);

        float rain = 0.5f + frame.Treble * 0.9f;
        using var trail = new SKPaint { IsAntialias = true, Style = SKPaintStyle.Stroke, StrokeCap = SKStrokeCap.Round };
        using var body = new SKPaint { IsAntialias = true, BlendMode = SKBlendMode.Plus };
        using var glint = new SKPaint { IsAntialias = true };
        for (int i = 0; i < Drops; i++)
        {
            float speed = _dspeed[i] * (0.6f + rain);
            float y = (_dy[i] * height + t * speed * height * 3.6f) % (height + 40f);
            float x = _dx[i] * width + MathF.Sin(t * (0.4f + _dspeed[i] * 6f) + i) * 6f;
            float size = _dsize[i] * (1f + frame.KickEnv * 0.25f);

            trail.Color = new SKColor(170, 210, 255, (byte)Math.Clamp(30 + rain * 40, 0f, 255f));
            trail.StrokeWidth = Math.Max(1f, size * 0.35f);
            canvas.DrawLine(x, y - 30f * speed * 6f, x, y - size, trail);
            body.Color = new SKColor(205, 228, 255, (byte)Math.Clamp(70 + rain * 70, 0f, 255f));
            canvas.DrawCircle(x, y, size, body);
            glint.Color = new SKColor(255, 255, 255, 210);
            canvas.DrawCircle(x - size * 0.35f, y - size * 0.35f, Math.Max(0.6f, size * 0.28f), glint);
        }
    }
}

// --------------------------------------------------------------------------- fireworks

/// <summary>Night bursts: kicks launch shells that bloom into gravity-bound sparks over a city.</summary>
internal sealed class FireworksVisual : VisualTheme
{
    private const int Shells = 6;
    private const int SparkCount = 320;
    private readonly float[] _shellX = new float[Shells];
    private readonly float[] _shellY = new float[Shells];
    private readonly float[] _shellVy = new float[Shells];
    private readonly float[] _shellLife = new float[Shells];
    private readonly float[] _shellHue = new float[Shells];
    private readonly float[] _sx = new float[SparkCount];
    private readonly float[] _sy = new float[SparkCount];
    private readonly float[] _svx = new float[SparkCount];
    private readonly float[] _svy = new float[SparkCount];
    private readonly float[] _slife = new float[SparkCount];
    private readonly float[] _shue = new float[SparkCount];
    private int _cursor;
    private double _last;

    public override string Name => "fireworks";
    public override string Title => "FIREWORKS";

    public override SKColor Accent => new(255, 190, 110);

    public override void Draw(SKCanvas canvas, VisualFrame frame, float width, float height)
    {
        FillVertical(canvas, width, height, new SKColor(2, 4, 14), new SKColor(6, 9, 24));
        float t = (float)frame.Clock;
        bool first = _last <= 0;
        float dt = first ? 0.016f : Math.Clamp((float)(frame.Clock - _last), 0f, 0.05f);
        _last = frame.Clock;

        // Stars and a low moon so the scene reads even between shells.
        using (var star = new SKPaint { IsAntialias = true })
        {
            for (int i = 0; i < 110; i++)
            {
                float sx = Hash(i, 1.1f, 5f) * width;
                float sy = Hash(i, 2.3f, 7f) * height * 0.62f;
                byte alpha = (byte)Math.Clamp(30 + 90 * MathF.Sin(t * 0.7f + i * 1.9f) * 0.5f + 60, 0f, 255f);
                star.Color = new SKColor(200, 214, 255, alpha);
                canvas.DrawCircle(sx, sy, Hash(i, 3.7f, 9f) * 1.1f + 0.3f, star);
            }
        }
        float moonX = width * 0.82f, moonY = height * 0.2f;
        Glow(canvas, new SKPoint(moonX, moonY), 96, new SKColor(255, 240, 205, (byte)Math.Clamp(38 + frame.Level * 40, 0f, 255f)));
        using (var moon = new SKPaint
               {
                   IsAntialias = true,
                   Shader = SKShader.CreateRadialGradient(
                       new SKPoint(moonX - 5, moonY - 5), 22,
                       new[] { new SKColor(255, 250, 232, 245), new SKColor(232, 224, 196, 210) },
                       null, SKShaderTileMode.Clamp),
               })
            canvas.DrawCircle(moonX, moonY, 19, moon);

        if (first)
        {
            Burst(width * 0.3f, height * 0.3f, 0.09f, 44);
            Burst(width * 0.66f, height * 0.24f, 0.55f, 38);
        }

        using (var city = new SKPaint { IsAntialias = true, Color = new SKColor(4, 6, 16, 255) })
        {
            for (int i = 0; i < 18; i++)
            {
                float bh = 18f + Hash(i, 1.4f, 3f) * 64f;
                canvas.DrawRect(i * width / 18f, height - bh, width / 18f + 3f, bh, city);
            }
        }
        using (var window = new SKPaint { IsAntialias = true })
        {
            for (int i = 0; i < 70; i++)
            {
                float wx = Hash(i, 4.4f, 11f) * width;
                float wy = height - 8f - Hash(i, 5.9f, 13f) * 58f;
                byte alpha = (byte)Math.Clamp(50 + 120 * MathF.Sin(t * 0.3f + i * 2.1f) * 0.5f + 60, 0f, 255f);
                window.Color = new SKColor(255, 208, 128, alpha);
                canvas.DrawRect(wx, wy, 1.6f, 2.2f, window);
            }
        }

        if (frame.Kick || Hash(t, 1f, 2f) < dt * 0.9f)
        {
            for (int i = 0; i < Shells; i++)
            {
                if (_shellLife[i] > 0) continue;
                _shellX[i] = 0.18f + (float)Hash(t, i, 5f) * 0.64f;
                _shellY[i] = height;
                _shellVy[i] = -(0.55f + (float)Hash(t, i, 9f) * 0.35f) * height;
                _shellLife[i] = 1.05f + (float)Hash(t, i, 11f) * 0.35f;
                _shellHue[i] = (float)Hash(t, i, 13f);
                break;
            }
        }

        using var dot = new SKPaint { IsAntialias = true, BlendMode = SKBlendMode.Plus };
        for (int i = 0; i < Shells; i++)
        {
            if (_shellLife[i] <= 0) continue;
            _shellLife[i] -= dt;
            _shellY[i] += _shellVy[i] * dt;
            _shellVy[i] += height * 0.42f * dt;
            float x = _shellX[i] * width;
            dot.Color = Rgb(_shellHue[i], 0.7f, 1f, 235);
            canvas.DrawCircle(x, _shellY[i], 2.6f, dot);
            dot.Color = Rgb(_shellHue[i], 0.6f, 1f, 70);
            canvas.DrawCircle(x, _shellY[i], 7f, dot);

            if (_shellLife[i] <= 0 || _shellVy[i] > -height * 0.08f)
            {
                _shellLife[i] = 0;
                Burst(x, _shellY[i], _shellHue[i], 46 + (int)(frame.Level * 26));
            }
        }

        for (int i = 0; i < SparkCount; i++)
        {
            if (_slife[i] <= 0) continue;
            _slife[i] -= dt;
            _sx[i] += _svx[i] * dt;
            _sy[i] += _svy[i] * dt;
            _svy[i] += height * 0.34f * dt;
            _svx[i] *= 1f - dt * 0.55f;
            _svy[i] *= 1f - dt * 0.35f;
            byte alpha = (byte)Math.Clamp(_slife[i] * 320f, 0f, 255f);
            dot.Color = Rgb(_shue[i], 0.55f, 1f, alpha);
            canvas.DrawCircle(_sx[i], _sy[i], 1.5f + _slife[i] * 2.2f, dot);
            dot.Color = Rgb(_shue[i], 0.5f, 0.9f, (byte)(alpha / 4));
            canvas.DrawCircle(_sx[i], _sy[i], 5f + _slife[i] * 6f, dot);
        }

        using (var smoke = new SKPaint
               {
                   Shader = SKShader.CreateLinearGradient(
                       new SKPoint(0, height * 0.55f), new SKPoint(0, height),
                       new[] { new SKColor(20, 16, 40, 0), new SKColor(20, 16, 40, 120) },
                       null, SKShaderTileMode.Clamp),
               })
            canvas.DrawRect(0, height * 0.55f, width, height * 0.45f, smoke);
    }

    private void Burst(float x, float y, float hue, int count)
    {
        for (int i = 0; i < count; i++)
        {
            int index = _cursor;
            _cursor = (_cursor + 1) % SparkCount;
            float angle = i / (float)count * MathF.PI * 2f + (float)Hash(i, x, 3f);
            float speed = 55f + (float)Hash(i, y, 7f) * 140f;
            _sx[index] = x;
            _sy[index] = y;
            _svx[index] = MathF.Cos(angle) * speed;
            _svy[index] = MathF.Sin(angle) * speed;
            _slife[index] = 0.9f + (float)Hash(i, x, 11f) * 0.7f;
            _shue[index] = (hue + (float)Hash(i, y, 13f) * 0.12f) % 1f;
        }
    }
}

// --------------------------------------------------------------------------- helix

/// <summary>Two counter-rotating strands of light with rungs, sampled from the spectrum along the spine.</summary>
internal sealed class HelixVisual : VisualTheme
{
    private const int Samples = 84;

    public override string Name => "helix";
    public override string Title => "HELIX";

    public override SKColor Accent => new(120, 240, 200);

    public override void Draw(SKCanvas canvas, VisualFrame frame, float width, float height)
    {
        canvas.Clear(new SKColor(3, 3, 12));
        float cx = width * 0.5f;
        float t = (float)frame.Clock;
        float top = 34f, bottom = height - 46f;
        float span = bottom - top;
        float rate = 1.1f + frame.Level * 0.7f;
        float breathing = 1f + frame.Bass * 0.3f + frame.KickEnv * 0.18f;

        Glow(canvas, new SKPoint(cx, height * 0.5f), 190,
            Rgb(0.55f, 0.6f, 0.5f, (byte)Math.Clamp(20 + frame.Level * 40, 0f, 255f)));

        using var bead = new SKPaint { IsAntialias = true, BlendMode = SKBlendMode.Plus };
        for (int strand = 0; strand < 2; strand++)
        {
            float offset = strand == 0 ? 0f : MathF.PI;
            float hue = strand == 0 ? 0.53f : 0.83f;
            for (int i = 0; i < Samples; i++)
            {
                float u = i / (float)(Samples - 1);
                float y = top + u * span;
                float angle = u * MathF.PI * 5.2f + t * rate + offset;
                float radius = (26f + frame.BandAt(u) * 58f) * breathing * MathF.Sin(u * MathF.PI);
                float x = cx + MathF.Sin(angle) * radius;
                float z = MathF.Cos(angle);
                float depth = 0.62f + z * 0.38f;
                byte alpha = (byte)Math.Clamp((90 + 165 * depth) * (0.55f + frame.Pulse * 0.45f), 0f, 255f);
                bead.Color = Rgb(hue, 0.65f, 1f, alpha);
                float size = 1.6f + depth * 2.8f + frame.KickEnv * 1.5f;
                canvas.DrawCircle(x, y, size, bead);
                if (depth > 0.75f)
                {
                    bead.Color = Rgb(hue, 0.5f, 0.9f, (byte)(alpha / 4));
                    canvas.DrawCircle(x, y, size * 3.4f, bead);
                }
            }
        }

        using var rung = new SKPaint
        {
            IsAntialias = true,
            Style = SKPaintStyle.Stroke,
            StrokeCap = SKStrokeCap.Round,
            BlendMode = SKBlendMode.Plus,
        };
        for (int i = 0; i < Samples; i += 3)
        {
            float u = i / (float)(Samples - 1);
            float y = top + u * span;
            float angle = u * MathF.PI * 5.2f + t * rate;
            float radius = (26f + frame.BandAt(u) * 58f) * breathing * MathF.Sin(u * MathF.PI);
            rung.StrokeWidth = 0.8f + (1f - u) * 0.8f;
            rung.Color = Rgb(0.68f, 0.55f, 0.85f, (byte)Math.Clamp(12 + frame.Level * 40, 0f, 255f));
            canvas.DrawLine(cx + MathF.Sin(angle) * radius, y, cx + MathF.Sin(angle + MathF.PI) * radius, y, rung);
        }
    }
}

// --------------------------------------------------------------------------- orrery

/// <summary>A brass orrery: planets on glowing rails, nudged forward by every kick.</summary>
internal sealed class OrreryVisual : VisualTheme
{
    private static readonly float[] Radii = { 62f, 96f, 138f, 186f, 240f };
    private static readonly float[] Speeds = { 0.32f, 0.22f, 0.15f, 0.1f, 0.07f };
    private static readonly float[] Sizes = { 4.2f, 5.8f, 6.6f, 5.2f, 7.8f };
    private static readonly float[] Hues = { 0.86f, 0.55f, 0.36f, 0.02f, 0.66f };
    private float _epoch;

    public override string Name => "orrery";
    public override string Title => "ORRERY";

    public override SKColor Accent => new(255, 214, 150);

    public override void Draw(SKCanvas canvas, VisualFrame frame, float width, float height)
    {
        FillVertical(canvas, width, height, new SKColor(4, 4, 12), new SKColor(7, 6, 18));
        float cx = width * 0.5f, cy = height * 0.52f;
        float t = (float)frame.Clock;
        _epoch += frame.KickEnv * 0.01f;

        using (var star = new SKPaint { IsAntialias = true })
        {
            for (int i = 0; i < 90; i++)
            {
                float x = Hash(i, 1f, 2f) * width;
                float y = Hash(i, 3f, 4f) * height;
                byte alpha = (byte)Math.Clamp(40 + 90 * MathF.Sin(t * 0.8f + i) * 0.5f + 60, 0f, 255f);
                star.Color = new SKColor(200, 214, 255, alpha);
                canvas.DrawCircle(x, y, Hash(i, 5f, 6f) * 1.2f + 0.3f, star);
            }
        }

        Glow(canvas, new SKPoint(cx, cy), 70 + frame.Bass * 60,
            Rgb(0.1f, 0.8f, 0.9f, (byte)Math.Clamp(60 + frame.Level * 100, 0f, 255f)));

        using var rail = new SKPaint
        {
            IsAntialias = true,
            Style = SKPaintStyle.Stroke,
            StrokeWidth = 0.9f,
            BlendMode = SKBlendMode.Plus,
        };
        using var body = new SKPaint { IsAntialias = true, BlendMode = SKBlendMode.Plus };
        for (int i = 0; i < Radii.Length; i++)
        {
            float radius = Radii[i];
            rail.Color = new SKColor(150, 190, 235, (byte)Math.Clamp(16 + frame.BandAt(i / 5f) * 46, 0f, 255f));
            canvas.DrawCircle(cx, cy, radius, rail);

            float angle = t * Speeds[i] + i * 1.7f + _epoch;
            float px = cx + MathF.Cos(angle) * radius;
            float py = cy + MathF.Sin(angle) * radius * 0.86f;

            for (int tailStep = 6; tailStep >= 1; tailStep--)
            {
                float trailAngle = angle - tailStep * 0.055f;
                body.Color = Rgb(Hues[i], 0.6f, 0.9f, (byte)(36 / tailStep));
                canvas.DrawCircle(
                    cx + MathF.Cos(trailAngle) * radius,
                    cy + MathF.Sin(trailAngle) * radius * 0.86f,
                    Sizes[i] * 0.5f, body);
            }

            body.Color = Rgb(Hues[i], 0.45f, 1f, 240);
            canvas.DrawCircle(px, py, Sizes[i] * (1f + frame.KickEnv * 0.3f), body);
            body.Color = Rgb(Hues[i], 0.5f, 0.9f, 60);
            canvas.DrawCircle(px, py, Sizes[i] * 3.4f, body);
        }

        body.Color = new SKColor(255, 244, 214, (byte)Math.Clamp(210 + frame.Pulse * 45, 0f, 255f));
        canvas.DrawCircle(cx, cy, 11f + frame.Bass * 7f, body);
        Glow(canvas, new SKPoint(cx, cy), 60, new SKColor(255, 236, 190, (byte)Math.Clamp(40 + frame.Bass * 90, 0f, 255f)));
    }
}

// --------------------------------------------------------------------------- wire terrain

/// <summary>A scrolling synthwave ridge: perspective grid rows, magenta to cyan, with a sliced sun.</summary>
internal sealed class TerrainVisual : VisualTheme
{
    private const int Rows = 26;
    private const int Cols = 30;

    public override string Name => "terrain";
    public override string Title => "WIRE TERRAIN";

    public override SKColor Accent => new(140, 255, 190);

    public override void Draw(SKCanvas canvas, VisualFrame frame, float width, float height)
    {
        float horizon = height * 0.5f;
        FillVertical(canvas, width, height, new SKColor(14, 6, 34), new SKColor(58, 14, 62));
        float t = (float)frame.Clock;

        var sun = new SKPoint(width * 0.5f, horizon - 34f);
        Glow(canvas, sun, 180, Rgb(0.95f, 0.7f, 0.75f, (byte)Math.Clamp(60 + frame.Bass * 50, 0f, 255f)));
        using (var disc = new SKPaint
               {
                   Shader = SKShader.CreateLinearGradient(
                       new SKPoint(0, horizon - 150), new SKPoint(0, horizon),
                       new[] { new SKColor(255, 236, 150, 245), new SKColor(255, 88, 120, 235) },
                       null, SKShaderTileMode.Clamp),
               })
            canvas.DrawCircle(sun, 96, disc);
        using (var slice = new SKPaint { IsAntialias = false, Color = new SKColor(58, 14, 62, 255) })
        {
            for (int i = 0; i < 7; i++)
                canvas.DrawRect(0, horizon - 58 + i * 9f, width, 2.6f + i * 0.7f, slice);
        }

        float scroll = t * 0.22f;
        float amplitude = 26f + frame.Bass * 52f + frame.KickEnv * 22f;
        using var line = new SKPaint
        {
            IsAntialias = true,
            Style = SKPaintStyle.Stroke,
            StrokeWidth = 1.1f,
            BlendMode = SKBlendMode.Plus,
        };

        for (int r = 0; r < Rows; r++)
        {
            float depth = (r / (float)Rows + scroll) % 1f;
            float y = horizon + MathF.Pow(depth, 2.1f) * (height - horizon);
            line.Color = Rgb(0.86f - depth * 0.34f, 0.75f, 0.95f, (byte)Math.Clamp(30 + depth * 190, 0f, 255f));
            line.StrokeWidth = 0.7f + depth * 1.8f;
            using var row = new SKPath();
            for (int c = 0; c <= Cols; c++)
            {
                float u = c / (float)Cols - 0.5f;
                float ridge = MathF.Sin(u * 9.2f + depth * 6.4f + t * 0.6f) * amplitude * depth;
                float x = width * 0.5f + u * width * (0.25f + depth * 1.35f);
                if (c == 0) row.MoveTo(x, y + ridge);
                else row.LineTo(x, y + ridge);
            }
            canvas.DrawPath(row, line);
        }

        line.Color = Rgb(0.7f, 0.6f, 0.9f, (byte)Math.Clamp(14 + frame.Level * 50, 0f, 255f));
        line.StrokeWidth = 0.8f;
        for (int c = 0; c <= Cols; c++)
        {
            float u = c / (float)Cols - 0.5f;
            canvas.DrawLine(
                width * 0.5f + u * width * 0.02f, horizon,
                width * 0.5f + u * width * 2.1f, height, line);
        }

        using (var haze = new SKPaint
               {
                   Shader = SKShader.CreateLinearGradient(
                       new SKPoint(0, horizon - 30), new SKPoint(0, horizon + 60),
                       new[] { new SKColor(255, 120, 180, 0), new SKColor(255, 120, 180, 42), new SKColor(255, 120, 180, 0) },
                       new[] { 0f, 0.5f, 1f }, SKShaderTileMode.Clamp),
               })
            canvas.DrawRect(0, horizon - 30, width, 90, haze);
    }
}
