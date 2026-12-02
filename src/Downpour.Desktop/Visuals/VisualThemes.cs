using SkiaSharp;

namespace Downpour_Desktop.Visuals;

/// <summary>Design-space size every theme is authored against; the canvas is scaled to the tab.</summary>
internal static class VisualLayout
{
    public const float Width = 960f;
    public const float Height = 540f;
}

internal abstract class VisualTheme
{
    private static readonly SKTypeface MonoFace =
        SKTypeface.FromFamilyName("Consolas", SKFontStyle.Normal) ?? SKTypeface.Default;

    private readonly SKPaint _fill = new() { IsAntialias = true, Style = SKPaintStyle.Fill };
    private readonly SKPaint _plus = new() { IsAntialias = true, Style = SKPaintStyle.Fill, BlendMode = SKBlendMode.Plus };
    private readonly SKPaint _stroke = new()
    {
        IsAntialias = true,
        Style = SKPaintStyle.Stroke,
        StrokeCap = SKStrokeCap.Round,
        StrokeJoin = SKStrokeJoin.Round,
        BlendMode = SKBlendMode.Plus,
    };

    public abstract string Name { get; }
    public abstract string Title { get; }

    /// <summary>The colour this scene contributes to the HUD.</summary>
    public virtual SKColor Accent => new(95, 225, 255);

    protected float Width { get; private set; } = VisualLayout.Width;
    protected float Height { get; private set; } = VisualLayout.Height;

    public void Resize(float width, float height)
    {
        Width = width;
        Height = height;
        Build();
    }

    protected virtual void Build() { }

    public abstract void Draw(SKCanvas canvas, VisualFrame frame, float width, float height);

    protected static SKColor Rgb(float hue, float saturation, float value, byte alpha = 255)
    {
        hue %= 1f;
        if (hue < 0) hue += 1f;
        float h = hue * 6f;
        int sector = (int)h;
        float f = h - sector;
        float p = value * (1 - saturation);
        float q = value * (1 - saturation * f);
        float t = value * (1 - saturation * (1 - f));
        (float r, float g, float b) = (sector % 6) switch
        {
            0 => (value, t, p),
            1 => (q, value, p),
            2 => (p, value, t),
            3 => (p, q, value),
            4 => (t, p, value),
            _ => (value, p, q),
        };
        return new SKColor((byte)(r * 255), (byte)(g * 255), (byte)(b * 255), alpha);
    }

    protected SKPaint Fill(SKColor color)
    {
        _fill.Color = color;
        _fill.Shader = null;
        _fill.BlendMode = SKBlendMode.SrcOver;
        return _fill;
    }

    protected SKPaint FillPlus(SKColor color)
    {
        _plus.Color = color;
        _plus.Shader = null;
        return _plus;
    }

    protected SKPaint Stroke(SKColor color, float width, bool additive = true)
    {
        _stroke.Color = color;
        _stroke.StrokeWidth = width;
        _stroke.BlendMode = additive ? SKBlendMode.Plus : SKBlendMode.SrcOver;
        return _stroke;
    }

    protected void FillVertical(SKCanvas canvas, float width, float height, SKColor top, SKColor bottom)
    {
        using var shader = SKShader.CreateLinearGradient(
            new SKPoint(0, 0), new SKPoint(0, height), new[] { top, bottom }, null, SKShaderTileMode.Clamp);
        using var paint = new SKPaint { Shader = shader };
        canvas.DrawRect(0, 0, width, height, paint);
    }

    protected internal static void Glow(SKCanvas canvas, SKPoint centre, float radius, SKColor color)
    {
        if (radius <= 0.5f || color.Alpha == 0) return;
        using var shader = SKShader.CreateRadialGradient(
            centre, radius, new[] { color, color.WithAlpha(0) }, new[] { 0f, 1f }, SKShaderTileMode.Clamp);
        using var paint = new SKPaint { Shader = shader, BlendMode = SKBlendMode.Plus };
        canvas.DrawCircle(centre, radius, paint);
    }

    /// <summary>Radial spectrum around a point: the polygon is the band envelope, the fat stroke is its halo.</summary>
    protected void SpectrumRing(
        SKCanvas canvas, SKPoint centre, float radius, VisualFrame frame, float hue, byte alpha, float thickness)
    {
        using var path = new SKPath();
        for (int i = 0; i <= VisualFrame.BandCount; i++)
        {
            int band = i % VisualFrame.BandCount;
            float angle = i / (float)VisualFrame.BandCount * MathF.PI * 2f - MathF.PI / 2f;
            float r = radius + frame.Bands[band] * radius * 0.5f;
            float x = centre.X + MathF.Cos(angle) * r;
            float y = centre.Y + MathF.Sin(angle) * r;
            if (i == 0) path.MoveTo(x, y);
            else path.LineTo(x, y);
        }
        var colour = Rgb(hue, 0.8f, 0.95f, alpha);
        canvas.DrawPath(path, Stroke(colour.WithAlpha((byte)(alpha / 3)), thickness * 5f));
        canvas.DrawPath(path, Stroke(colour, thickness));
    }

    protected static float Hash(float x, float y, float seed)
    {
        float n = MathF.Sin(x * 12.9898f + y * 78.233f + seed * 37.7f) * 43758.5453f;
        return n - MathF.Floor(n);
    }

    protected static SKFont Mono(float size) => new(MonoFace, size);
}

// --------------------------------------------------------------------------- night city

internal sealed class NightCityVisual : VisualTheme
{
    public override string Name => "night-city";
    public override string Title => "NIGHT CITY";

    private readonly Random _rng = new(20261130);
    private readonly List<Building> _buildings = new();
    private readonly List<Window> _liveWindows = new();
    private readonly List<(float X, float Y, float Phase, float Size, float Warm)> _stars = new();
    private readonly List<(float X, float Y, float Speed, float Scale, byte Alpha)> _clouds = new();
    private readonly List<(float X, float Y, float Speed)> _rain = new();
    private readonly List<(float X, float Y, float Speed, bool Warm, float Len)> _cars = new();
    private readonly List<(float X, float Height, float Phase)> _lamps = new();
    private readonly SKPicture?[] _layers = new SKPicture?[3];

    private sealed class Building
    {
        public float X, W, H, Seed, Tint, Antenna;
        public int Layer;
        public bool Sign;
        public float SignHue;
    }

    private readonly struct Window
    {
        public Window(float x, float y, float tint, float phase, float rate)
        {
            X = x; Y = y; Tint = tint; Phase = phase; Rate = rate;
        }
        public readonly float X, Y, Tint, Phase, Rate;
    }

    protected override void Build()
    {
        _buildings.Clear();
        _liveWindows.Clear();
        _stars.Clear();
        _clouds.Clear();
        _rain.Clear();
        _cars.Clear();
        _lamps.Clear();
        for (int layer = 0; layer < _layers.Length; layer++)
        {
            _layers[layer]?.Dispose();
            _layers[layer] = null;
        }

        for (int layer = 0; layer < 3; layer++)
        {
            float x = -40f;
            while (x < Width + 40)
            {
                float w = 44 + _rng.NextSingle() * (90 + layer * 24);
                float h = (Height * (0.24f + layer * 0.11f)) + _rng.NextSingle() * Height * 0.28f;
                _buildings.Add(new Building
                {
                    X = x,
                    W = w,
                    H = h,
                    Seed = _rng.NextSingle(),
                    Tint = _rng.NextSingle(),
                    Layer = layer,
                    Antenna = _rng.NextDouble() < 0.35 ? 18 + _rng.NextSingle() * 40 : 0,
                    Sign = _rng.NextDouble() < 0.28,
                    SignHue = _rng.NextSingle(),
                });
                x += w + 2 + _rng.NextSingle() * 12;
            }
        }

        for (int i = 0; i < 150; i++)
            _stars.Add((_rng.NextSingle() * Width, _rng.NextSingle() * Height * 0.52f, _rng.NextSingle() * 6.28f,
                0.7f + _rng.NextSingle() * 1.7f, _rng.NextSingle()));
        for (int i = 0; i < 9; i++)
            _clouds.Add((_rng.NextSingle() * Width, 30 + _rng.NextSingle() * Height * 0.3f, 3 + _rng.NextSingle() * 9,
                70 + _rng.NextSingle() * 120, (byte)(12 + _rng.NextSingle() * 22)));
        for (int i = 0; i < 160; i++)
            _rain.Add((_rng.NextSingle() * Width, _rng.NextSingle() * Height, 140 + _rng.NextSingle() * 260));
        for (int i = 0; i < 9; i++)
            _cars.Add((_rng.NextSingle() * Width, Height * 0.84f + _rng.NextSingle() * 56, 40 + _rng.NextSingle() * 110,
                _rng.NextDouble() < 0.42, 18 + _rng.NextSingle() * 26));
        for (int i = 0; i < 7; i++)
            _lamps.Add((60 + i * (Width - 120) / 6f + _rng.NextSingle() * 20, 90 + _rng.NextSingle() * 40,
                _rng.NextSingle() * 6.28f));

        // Each depth layer is recorded once: bodies, windows and antennas then cost two picture draws a frame.
        for (int layer = 0; layer < 3; layer++)
        {
            float horizon = Height * 0.9f;
            using var recorder = new SKPictureRecorder();
            var record = recorder.BeginRecording(SKRect.Create(0, 0, VisualLayout.Width, VisualLayout.Height));
            foreach (var building in _buildings)
            {
                if (building.Layer != layer) continue;
                float top = horizon - building.H;
                using (var shader = SKShader.CreateLinearGradient(
                           new SKPoint(0, top), new SKPoint(0, horizon),
                           new[] { Rgb(building.Tint, 0.52f, 0.14f, 255), new SKColor(5, 5, 13) },
                           null, SKShaderTileMode.Clamp))
                using (var paint = new SKPaint { Shader = shader })
                    record.DrawRect(building.X, top, building.W, building.H, paint);

                if (building.Antenna > 0)
                {
                    float ax = building.X + building.W * 0.5f;
                    record.DrawLine(ax, top, ax, top - building.Antenna,
                        Stroke(new SKColor(74, 80, 100, 210), 1f, false));
                }

                float stepX = layer == 0 ? 13f : layer == 1 ? 12f : 15f;
                float stepY = layer == 0 ? 11f : layer == 1 ? 11f : 14f;
                float sizeX = layer == 2 ? 4.4f : 3.2f;
                float sizeY = layer == 2 ? 5.6f : 4f;
                for (float wy = top + 10; wy < horizon - 8; wy += stepY)
                {
                    for (float wx = building.X + 6; wx < building.X + building.W - 6; wx += stepX)
                    {
                        float lit = Hash(wx, wy, building.Seed);
                        if (lit > 0.46f) continue;
                        float dim = layer == 0 ? 0.4f : layer == 1 ? 0.68f : 1f;
                        byte alpha = (byte)(20 + lit * 120 * dim);
                        float pick = Hash(wx + 13, wy + 7, building.Seed + 3);
                        SKColor colour = pick < 0.55f
                            ? new SKColor(255, 214, 162, alpha)
                            : pick < 0.9f
                                ? new SKColor(172, 206, 246, alpha)
                                : Rgb(building.Tint, 0.4f, 0.95f, alpha);
                        if (lit < 0.2f && layer > 0)
                            _liveWindows.Add(new Window(wx, wy, building.Tint, lit * 40f, 0.8f + lit * 6f));
                        else
                            record.DrawRect(wx, wy, sizeX, sizeY, Fill(colour));
                    }
                }
            }
            _layers[layer]?.Dispose();
            _layers[layer] = recorder.EndRecording();
        }
    }

    public override void Draw(SKCanvas canvas, VisualFrame frame, float width, float height)
    {
        FillVertical(canvas, width, height, new SKColor(14, 11, 38), new SKColor(4, 4, 13));
        float t = (float)frame.Clock;
        float horizon = height * 0.9f;

        foreach (var (sx, sy, phase, size, warm) in _stars)
        {
            byte alpha = (byte)(70 + 150 * MathF.Abs(MathF.Sin(t * 0.55f + phase)));
            var colour = warm > 0.82f ? new SKColor(255, 224, 190, alpha) : new SKColor(200, 212, 255, alpha);
            canvas.DrawCircle(sx, sy, size, Fill(colour));
        }

        foreach (var (cx, cy, speed, scale, alpha) in _clouds)
        {
            float x = (cx + t * speed) % (width + 400) - 200;
            using var shader = SKShader.CreateRadialGradient(
                new SKPoint(x, cy), scale, new[] { new SKColor(90, 80, 140, alpha), SKColors.Transparent },
                null, SKShaderTileMode.Clamp);
            using var paint = new SKPaint { Shader = shader, BlendMode = SKBlendMode.Plus };
            canvas.DrawOval(SKRect.Create(x - scale, cy - scale * 0.35f, scale * 2, scale * 0.7f), paint);
        }

        var moon = new SKPoint(width * 0.78f, height * 0.18f);
        Glow(canvas, moon, 150 + frame.Treble * 70, new SKColor(190, 200, 255, (byte)(36 + frame.Air * 90)));
        canvas.DrawCircle(moon, 27, Fill(new SKColor(240, 240, 226, 235)));
        canvas.DrawCircle(moon + new SKPoint(-8, -6), 6, Fill(new SKColor(214, 214, 200, 190)));
        canvas.DrawCircle(moon + new SKPoint(9, 7), 4, Fill(new SKColor(216, 216, 202, 170)));
        canvas.DrawCircle(moon + new SKPoint(-2, 12), 3, Fill(new SKColor(220, 220, 205, 160)));
        var halo = Stroke(new SKColor(180, 190, 255, (byte)(26 + frame.Treble * 40)), 1.2f);
        canvas.DrawCircle(moon, 40 + frame.Treble * 16, halo);

        // Horizon haze: city light dome at a fixed exposure, never pulsing with the level.
        Glow(canvas, new SKPoint(width * 0.45f, horizon), width * 0.7f, new SKColor(120, 60, 160, 34));

        for (int layer = 0; layer < 3; layer++)
        {
            float drift = (float)Math.Sin(t * (0.1f + layer * 0.05f)) * (layer * 5f);
            var picture = _layers[layer];
            if (picture is null) continue;
            canvas.Save();
            canvas.Translate(drift, 0);
            canvas.DrawPicture(picture);
            canvas.Restore();
        }

        // Signs and antenna beacons animate separately from the baked skyline.
        foreach (var b in _buildings)
        {
            if (b.Layer == 0) continue;
            float drift = (float)Math.Sin(t * (0.1f + b.Layer * 0.05f)) * (b.Layer * 5f);
            float top = horizon - b.H;
            if (b.Antenna > 0 && (t * 1.4f + b.Seed * 7f) % 3f < 0.4f)
                Glow(canvas, new SKPoint(b.X + drift + b.W * 0.5f, top - b.Antenna), 14,
                    new SKColor(255, 70, 70, 150));
            if (b.Sign)
            {
                var sign = Rgb(b.SignHue, 0.85f, 0.95f, (byte)(150 + 90 * frame.Pulse));
                float sw = MathF.Min(b.W * 0.45f, 26f);
                canvas.DrawRect(b.X + drift + b.W - sw - 6, top + 12, sw, 34, Fill(sign));
                Glow(canvas, new SKPoint(b.X + drift + b.W - sw * 0.5f - 6, top + 29), 40 + frame.Pulse * 14,
                    sign.WithAlpha(100));
                for (int bar = 0; bar < 5; bar++)
                {
                    float value = frame.Bands[(bar * 9 + (int)(b.Seed * 20)) % VisualFrame.BandCount];
                    canvas.DrawRect(b.X + drift + b.W - sw - 3, top + 22 + bar * 4, value * (sw - 6), 2,
                        Fill(new SKColor(6, 6, 14, 200)));
                }
            }
        }

        // Live flicker windows: a sparse set so the skyline never freezes.
        foreach (var window in _liveWindows)
        {
            float flicker = MathF.Sin(t * window.Rate + window.Phase);
            if (flicker < -0.2f) continue;
            byte alpha = (byte)(70 + 90 * flicker + 50 * frame.Level);
            canvas.DrawRect(window.X, window.Y, 3.2f, 4f, Fill(Rgb(window.Tint, 0.45f, 0.92f, alpha)));
        }

        // Street: wet asphalt catching the skyline and every light.
        using (var shader = SKShader.CreateLinearGradient(
                   new SKPoint(0, horizon), new SKPoint(0, height),
                   new[] { new SKColor(70, 30, 80, 150), new SKColor(8, 7, 16) },
                   null, SKShaderTileMode.Clamp))
        using (var paint = new SKPaint { Shader = shader })
        {
            canvas.DrawRect(0, horizon, width, height - horizon, paint);
        }

        canvas.Save();
        canvas.ClipRect(SKRect.Create(0, horizon, width, height - horizon));
        canvas.Translate(0, horizon * 2f);
        canvas.Scale(1f, -1f);
        for (int layer = 0; layer < 3; layer++)
        {
            if (_layers[layer] is null) continue;
            canvas.DrawPicture(_layers[layer]!);
        }
        using (var reflection = new SKPaint
               {
                   Color = new SKColor(255, 255, 255, 30),
                   BlendMode = SKBlendMode.Plus,
               })
            canvas.DrawRect(0, 0, width, horizon, reflection);
        canvas.Restore();

        foreach (var (lx, lh, phase) in _lamps)
        {
            float sway = MathF.Sin(t * 0.4f + phase) * 3;
            canvas.DrawLine(lx, horizon, lx + sway, horizon - lh, Stroke(new SKColor(60, 64, 84, 230), 2f, false));
            canvas.DrawCircle(lx + sway, horizon - lh, 2.4f, Fill(new SKColor(255, 232, 190, 240)));
            Glow(canvas, new SKPoint(lx + sway, horizon - lh), 40, new SKColor(255, 196, 120, 70));
            Glow(canvas, new SKPoint(lx + sway, horizon + 8), 26, new SKColor(255, 180, 100, 40));
        }

        foreach (var (cx, cy, speed, warm, len) in _cars)
        {
            float x = (cx + t * speed * (0.35f + frame.Level * 1.4f)) % (width + 160) - 80;
            var colour = warm ? new SKColor(255, 150, 80, 190) : new SKColor(210, 230, 255, 175);
            canvas.DrawRect(x, cy, len, 3, FillPlus(colour));
            Glow(canvas, new SKPoint(x + (warm ? len : 0), cy + 1), 26, colour.WithAlpha(80));
            canvas.DrawRect(x, cy + 4, len * 0.8f, 1, Fill(colour.WithAlpha(70)));
        }

        var rainPaint = Stroke(new SKColor(120, 160, 220, (byte)(36 + frame.Treble * 80)), 1.1f);
        {
            foreach (var (rx, ry, speed) in _rain)
            {
                float y = (ry + t * speed * (0.35f + frame.Treble * 1.4f)) % height;
                canvas.DrawLine(rx, y, rx - 2.5f, y + 15, rainPaint);
            }
        }

    }
}

// --------------------------------------------------------------------------- neon ribbons

internal sealed class NeonVisual : VisualTheme
{
    public override string Name => "neon";
    public override string Title => "NEON DRIFT";

    private readonly (float Phase, float Speed, float Hue, int Band, float Base)[] _lanes =
    {
        (0.2f, 0.7f, 0.55f, 2, 0.30f),
        (1.9f, 1.1f, 0.83f, 5, 0.42f),
        (3.4f, 0.55f, 0.05f, 8, 0.55f),
        (4.8f, 0.9f, 0.72f, 13, 0.36f),
        (2.6f, 1.25f, 0.38f, 18, 0.64f),
        (5.9f, 0.65f, 0.95f, 24, 0.49f),
    };

    public override void Draw(SKCanvas canvas, VisualFrame frame, float width, float height)
    {
        canvas.Clear(new SKColor(4, 3, 12));
        float t = (float)frame.Clock;
        float horizon = height * 0.66f;

        // Sunset: a striped disc burning through the haze.
        var sun = new SKPoint(width * 0.5f, horizon - 20);
        Glow(canvas, sun, 300 + frame.Bass * 80, new SKColor(255, 60, 170, 70));
        using (var disc = SKShader.CreateLinearGradient(
                   new SKPoint(0, horizon - 170), new SKPoint(0, horizon + 40),
                   new[] { new SKColor(255, 214, 130, 245), new SKColor(255, 70, 150, 235), new SKColor(120, 30, 120, 220) },
                   null, SKShaderTileMode.Clamp))
        using (var paint = new SKPaint { Shader = disc, IsAntialias = true })
            canvas.DrawCircle(sun, 118, paint);
        for (int cut = 0; cut < 9; cut++)
        {
            float y = horizon - 118 + cut * 15f;
            float gap = 2 + cut * 2.4f + frame.Bass * 5;
            canvas.DrawRect(sun.X - 130, y, 260, gap, Fill(new SKColor(4, 3, 12, 240)));
        }

        // Reflective grid floor.
        var grid = Stroke(new SKColor(120, 70, 220, (byte)(40 + frame.Level * 90)), 1.1f);
        {
            for (int i = 0; i <= 26; i++)
            {
                float x = (i - 13) * width * 0.12f + width * 0.5f;
                float bottom = width * 0.5f + (x - width * 0.5f) * 3.4f;
                canvas.DrawLine(width * 0.5f + (x - width * 0.5f) * 0.12f, horizon, bottom, height, grid);
            }
            for (int row = 0; row < 14; row++)
            {
                float z = (row + (t * 0.55f % 1f)) / 14f;
                float y = horizon + (float)Math.Pow(z, 2.2) * (height - horizon);
                canvas.DrawLine(0, y, width, y, grid);
            }
        }

        // Ridge silhouette made from the low half of the spectrum.
        using (var ridge = new SKPath())
        {
            ridge.MoveTo(0, horizon);
            int points = 56;
            for (int i = 0; i <= points; i++)
            {
                float x = i / (float)points * width;
                int band = Math.Min(VisualFrame.BandCount - 1, i * VisualFrame.BandCount / points);
                float peak = frame.Bands[band];
                ridge.LineTo(x, horizon - peak * height * 0.22f - 4);
            }
            ridge.LineTo(width, horizon);
            ridge.Close();
            using var shader = SKShader.CreateLinearGradient(
                new SKPoint(0, horizon - 100), new SKPoint(0, horizon),
                new[] { new SKColor(150, 60, 200, 210), new SKColor(20, 8, 40, 250) }, null, SKShaderTileMode.Clamp);
            using var paint = new SKPaint { Shader = shader };
            canvas.DrawPath(ridge, paint);
        }

        foreach (var lane in _lanes)
        {
            float energy = frame.Bands[lane.Band % VisualFrame.BandCount];
            float amp = height * (0.022f + 0.085f * energy + 0.02f * frame.Level);
            float baseY = height * lane.Base;
            float hue = (lane.Hue + frame.Bass * 0.18f + t * 0.01f) % 1f;
            var core = Rgb(hue, 0.62f, 1f);
            var halo = Rgb(hue, 0.9f, 0.75f, (byte)(18 + energy * 42));

            using var path = new SKPath();
            bool started = false;
            for (float x = -14; x <= width + 14; x += 8)
            {
                float y = baseY
                          + amp * MathF.Sin(x * 0.006f * (1f + energy) + t * lane.Speed + lane.Phase)
                          + amp * 0.42f * MathF.Sin(x * 0.019f - t * 0.75f + lane.Phase * 2f)
                          + amp * 0.1f * MathF.Sin(x * 0.05f + t * 1.6f);
                if (!started) { path.MoveTo(x, y); started = true; }
                else path.LineTo(x, y);
            }
            canvas.DrawPath(path, Stroke(halo, 13 + energy * 9));
            canvas.DrawPath(path, Stroke(core.WithAlpha(90), 5 + energy * 4));
            canvas.DrawPath(path, Stroke(core.WithAlpha(190), 1.4f + energy * 1.6f));
        }

        // Vertical light columns rising off the horizon, one per region.
        for (int i = 0; i < 7; i++)
        {
            float x = width * (0.08f + i * 0.14f) + MathF.Sin(t * 0.3f + i) * 18;
            float energy = frame.Bands[(i * 8) % VisualFrame.BandCount];
            using var shader = SKShader.CreateLinearGradient(
                new SKPoint(0, horizon), new SKPoint(0, horizon - 220 * (0.4f + energy)),
                new[] { Rgb(0.55f + i * 0.05f, 0.8f, 0.9f, (byte)(50 + energy * 70)), SKColors.Transparent },
                null, SKShaderTileMode.Clamp);
            using var paint = new SKPaint { Shader = shader, BlendMode = SKBlendMode.Plus };
            canvas.DrawRect(x - 14, horizon - 220, 28, 220, paint);
        }

        // Floating dust with a slight sway.
        for (int i = 0; i < 70; i++)
        {
            float phase = i * 1.618f;
            float x = (i * 97.3f + t * (8 + (i % 5) * 4)) % width;
            float y = height * 0.25f + MathF.Sin(t * 0.6f + phase) * height * 0.3f + (i % 11) * 8;
            byte alpha = (byte)(30 + 90 * MathF.Abs(MathF.Sin(t + phase)));
            canvas.DrawCircle(x, y, 0.9f + (i % 3) * 0.5f, Fill(new SKColor(255, 180, 240, alpha)));
        }

    }
}

// --------------------------------------------------------------------------- plasma

internal sealed class PlasmaVisual : VisualTheme
{
    private static readonly float[] Hues = { 0.62f, 0.86f, 0.12f, 0.48f, 0.72f, 0.95f, 0.36f };
    private readonly List<(float X, float Y, float Phase, float Speed, float Radius)> _motes = new();

    public override string Name => "plasma";
    public override string Title => "PLASMA";

    protected override void Build()
    {
        _motes.Clear();
        var rng = new Random(8811);
        for (int i = 0; i < 120; i++)
            _motes.Add((rng.NextSingle() * Width, rng.NextSingle() * Height, rng.NextSingle() * 6.28f,
                0.2f + rng.NextSingle() * 0.9f, 0.8f + rng.NextSingle() * 2.2f));
    }

    public override void Draw(SKCanvas canvas, VisualFrame frame, float width, float height)
    {
        canvas.Clear(new SKColor(2, 2, 8));
        float t = (float)frame.Clock;
        float cx = width * 0.5f, cy = height * 0.5f;

        for (int i = 0; i < Hues.Length; i++)
        {
            float px = width * (0.5f + 0.36f * MathF.Sin(t * (0.21f + i * 0.03f) + i * 1.7f));
            float py = height * (0.5f + 0.32f * MathF.Cos(t * (0.17f + i * 0.021f) + i * 2.3f));
            float radius = (105 + i * 18) * (1f + frame.Bass * 0.42f + frame.Pulse * 0.14f);
            var colour = Rgb(Hues[i] + frame.Bass * 0.12f, 0.85f, 0.9f, (byte)(34 + frame.Level * 34));
            Glow(canvas, new SKPoint(px, py), radius, colour);
            Glow(canvas, new SKPoint(px, py), radius * 0.22f, Rgb(Hues[i], 0.35f, 1f, 90));

            // Filament contours around each cell.
            using var filament = new SKPath();
            for (int s = 0; s <= 40; s++)
            {
                float a = s / 40f * MathF.PI * 2f;
                float wobble = MathF.Sin(a * 5 + t * (0.8f + i * 0.12f) + i) * 12
                               + MathF.Sin(a * 9 - t * 0.6f) * 5;
                float r = radius * 0.35f + wobble;
                float x = px + MathF.Cos(a) * r * 1.4f;
                float y = py + MathF.Sin(a) * r;
                if (s == 0) filament.MoveTo(x, y);
                else filament.LineTo(x, y);
            }
            canvas.DrawPath(filament, Stroke(Rgb(Hues[i], 0.6f, 0.9f, 100), 1.3f));
        }

        // Domain-warped aura rings around the whole field.
        for (int c = 0; c < 3; c++)
        {
            using var path = new SKPath();
            for (int i = 0; i <= 72; i++)
            {
                float a = i / 72f * MathF.PI * 2f;
                float wobble = MathF.Sin(a * (3 + c) + t * (0.6f + c * 0.22f)) * (16 + frame.Level * 34)
                               + MathF.Sin(a * (5 + c) - t * 0.9f) * 9;
                float r = width * (0.19f + c * 0.085f) + wobble + frame.Bass * 36;
                float x = cx + MathF.Cos(a) * r * 1.4f;
                float y = cy + MathF.Sin(a) * r * 0.8f;
                if (i == 0) path.MoveTo(x, y);
                else path.LineTo(x, y);
            }
            path.Close();
            canvas.DrawPath(path, Stroke(Rgb(0.6f + c * 0.1f, 0.7f, 0.9f, 70), 1.4f + c));
        }

        // Motes spiral toward the loudest cell.
        foreach (var (mx, my, phase, speed, radius) in _motes)
        {
            float angle = phase + t * speed * (0.4f + frame.Level);
            float orbit = 40 + (mx % 260) + frame.Bass * 40;
            float x = cx + MathF.Cos(angle) * orbit + MathF.Sin(t * 0.7f + phase) * 20;
            float y = cy + MathF.Sin(angle) * orbit * 0.62f;
            byte alpha = (byte)(40 + 120 * MathF.Abs(MathF.Sin(t * 1.4f + phase)));
            canvas.DrawCircle(x, y, radius * (0.6f + frame.Pulse * 0.6f), Fill(Rgb(0.55f + (phase % 0.4f), 0.6f, 0.95f, alpha)));
        }

        SpectrumRing(canvas, new SKPoint(cx, cy), width * 0.22f, frame, 0.68f, 60, 1.6f);

        using var vignette = SKShader.CreateRadialGradient(
            new SKPoint(width * 0.5f, height * 0.5f), width * 0.62f,
            new[] { new SKColor(0, 0, 0, 0), new SKColor(0, 0, 0, 155) }, null, SKShaderTileMode.Clamp);
        using var paint = new SKPaint { Shader = vignette };
        canvas.DrawRect(0, 0, width, height, paint);
    }
}

// --------------------------------------------------------------------------- retro eq

internal sealed class EqualizerVisual : VisualTheme
{
    public override string Name => "eq";
    public override string Title => "RETRO EQ";

    private readonly float[] _peaks = new float[VisualFrame.BandCount];
    private readonly float[] _smooth = new float[VisualFrame.BandCount];
    private readonly float[] _ghost = new float[VisualFrame.BandCount];
    private readonly SKFont _tiny = Mono(8.5f);

    public override void Draw(SKCanvas canvas, VisualFrame frame, float width, float height)
    {
        FillVertical(canvas, width, height, new SKColor(7, 10, 19), new SKColor(2, 3, 8));
        float pad = 48;
        float gap = 3.4f;
        float barWidth = (width - pad * 2 - gap * (VisualFrame.BandCount - 1)) / VisualFrame.BandCount;
        float floorY = height - 58;
        float maxBar = height * 0.62f;

        // dB graticule.
        var grid = Stroke(new SKColor(80, 150, 220, 26), 1, additive: false);
        {
            for (int line = 0; line <= 6; line++)
            {
                float y = floorY - line * maxBar / 6f;
                canvas.DrawLine(pad - 10, y, width - pad + 10, y, grid);
            }
            for (int line = 0; line <= 8; line++)
            {
                float x = pad + line * (width - pad * 2) / 8f;
                canvas.DrawLine(x, floorY - maxBar - 16, x, floorY + 10, grid);
            }
        }
        // Ghost of the previous moment, so the meter has afterimage.
        for (int i = 0; i < VisualFrame.BandCount; i++)
        {
            float value = frame.Bands[i];
            _smooth[i] += (value - _smooth[i]) * 0.4f;
            _ghost[i] = MathF.Max(_ghost[i] - 0.02f, _smooth[i] * 0.85f);
            float x = pad + i * (barWidth + gap);
            float h = MathF.Max(1.5f, _ghost[i] * maxBar);
            canvas.DrawRect(x, floorY - h, barWidth, h, Fill(new SKColor(60, 150, 230, 12)));
        }

        for (int i = 0; i < VisualFrame.BandCount; i++)
        {
            float value = frame.Bands[i];
            float x = pad + i * (barWidth + gap);
            float h = MathF.Max(2, value * maxBar);
            float hue = 0.5f - 0.34f * value;
            var top = Rgb(hue, 0.78f, 1f);
            var bottom = Rgb(0.62f - 0.36f * value, 0.88f, 0.9f);

            using (var shader = SKShader.CreateLinearGradient(
                       new SKPoint(0, floorY - h), new SKPoint(0, floorY), new[] { top, bottom },
                       null, SKShaderTileMode.Clamp))
            using (var paint = new SKPaint { Shader = shader, IsAntialias = true })
            {
                canvas.DrawRoundRect(SKRect.Create(x, floorY - h, barWidth, h), barWidth * 0.3f, barWidth * 0.3f, paint);
            }

            // LED segmentation: dark lines cut the bar into blocks.
            var cut = Fill(new SKColor(3, 5, 12, 150));
            {
                for (float seg = floorY - 4; seg > floorY - h; seg -= 6)
                    canvas.DrawRect(x, seg, barWidth, 1.6f, cut);
            }

            if (value > 0.5f) Glow(canvas, new SKPoint(x + barWidth / 2, floorY - h), 24, top.WithAlpha(48));
            if (value > 0.9f)
                canvas.DrawRect(x, floorY - maxBar - 4, barWidth, 3, Fill(new SKColor(255, 90, 120, 220)));

            _peaks[i] = MathF.Max(_peaks[i] - 0.008f, value);
            float peakY = floorY - _peaks[i] * maxBar;
            canvas.DrawRect(x, peakY - 2, barWidth, 2, Fill(new SKColor(255, 244, 252, 150)));

            // Reflection under the floor line.
            float reflection = MathF.Min(h * 0.4f, 60);
            using (var mirror = SKShader.CreateLinearGradient(
                       new SKPoint(0, floorY), new SKPoint(0, floorY + reflection),
                       new[] { bottom.WithAlpha(90), SKColors.Transparent }, null, SKShaderTileMode.Clamp))
            using (var paint = new SKPaint { Shader = mirror })
                canvas.DrawRect(x, floorY + 2, barWidth, reflection, paint);
        }

        var axisPaint = Stroke(new SKColor(120, 210, 255, 55), 1.5f, additive: false);
        canvas.DrawLine(pad - 10, floorY + 4, width - pad + 10, floorY + 4, axisPaint);

        // Peak meter and stereo-ish bars at the edges.
        DrawMeter(canvas, 14, height * 0.24f, 8, height * 0.5f, frame.LevelLeft, "L");
        DrawMeter(canvas, width - 22, height * 0.24f, 8, height * 0.5f, frame.LevelRight, "R");

    }

    private void DrawMeter(SKCanvas canvas, float x, float y, float w, float h, float value, string label)
    {
        canvas.DrawRect(x, y, w, h, Fill(new SKColor(16, 26, 40, 200)));
        for (int seg = 0; seg < 24; seg++)
        {
            float t0 = seg / 24f;
            if (t0 > value) break;
            var colour = Rgb(0.5f - t0 * 0.34f, 0.8f, 0.95f, 220);
            canvas.DrawRect(x + 1.5f, y + h - (seg + 0.8f) * (h / 24f), w - 3, h / 24f - 2, Fill(colour));
        }
        var text = Fill(new SKColor(120, 190, 230, 150));
        canvas.DrawText(label, x + 1, y - 5, SKTextAlign.Left, _tiny, text);
    }
}

// --------------------------------------------------------------------------- oscilloscope

internal sealed class ScopeVisual : VisualTheme
{
    public override string Name => "scope";
    public override string Title => "OSCILLOSCOPE";

    private readonly float[][] _history = Enumerable.Range(0, 6).Select(_ => new float[VisualFrame.WaveformPoints]).ToArray();
    private int _cursor;
    private readonly SKFont _small = Mono(9f);
    private readonly SKFont _tiny = Mono(7.5f);

    public override void Draw(SKCanvas canvas, VisualFrame frame, float width, float height)
    {
        canvas.Clear(new SKColor(2, 10, 6));
        float mid = height * 0.5f;
        float amp = height * 0.32f * (0.55f + frame.Level * 0.75f);

        // Right channel sits behind the summed trace, so the stereo image is visible on the tube.
        using (var rightTrace = new SKPath())
        {
            for (int i = 0; i < VisualFrame.WaveformPoints; i++)
            {
                float x = i / (float)(VisualFrame.WaveformPoints - 1) * width;
                float y = mid - frame.WaveformRight[i] * amp;
                if (i == 0) rightTrace.MoveTo(x, y);
                else rightTrace.LineTo(x, y);
            }
            canvas.DrawPath(rightTrace, Stroke(new SKColor(255, 186, 96, 80), 1f));
        }

        var fine = Stroke(new SKColor(28, 88, 58, 34), 0.8f, additive: false);
        {
            for (float x = 0; x <= width; x += width / 96f) canvas.DrawLine(x, 0, x, height, fine);
            for (float y = 0; y <= height; y += height / 48f) canvas.DrawLine(0, y, width, y, fine);
        }
        var coarse = Stroke(new SKColor(42, 120, 82, 66), 1.1f, additive: false);
        {
            for (float x = 0; x <= width; x += width / 12f) canvas.DrawLine(x, 0, x, height, coarse);
            for (float y = 0; y <= height; y += height / 8f) canvas.DrawLine(0, y, width, y, coarse);
        }
        var axis = Stroke(new SKColor(60, 170, 110, 90), 1.2f, additive: false);
            canvas.DrawLine(0, mid, width, mid, axis);

        // Trigger marker.
        float triggerX = width * 0.25f;
        var trigger = Stroke(new SKColor(255, 200, 90, 150), 1f);
        {
            canvas.DrawLine(triggerX, 0, triggerX, height, trigger);
            canvas.DrawLine(triggerX - 5, mid - 6, triggerX, mid, trigger);
        }
        var hint = Fill(new SKColor(120, 255, 190, 120));
        {
            canvas.DrawText("CH1  500 mV/div", 14, 18, SKTextAlign.Left, _small, hint);
            canvas.DrawText("2 ms/div", width - 14, 18, SKTextAlign.Right, _small, hint);
            canvas.DrawText("TRIG'D", triggerX + 6, 18, SKTextAlign.Left, _tiny, hint);
            canvas.DrawText($"{frame.Tempo:000} BPM   base x1", width - 14, height - 12, SKTextAlign.Right, _tiny, hint);
            canvas.DrawText($"centroid {frame.Centroid * 100:00}%   ·   width {frame.StereoWidth * 100:00}%", 14, height - 12,
                SKTextAlign.Left, _tiny, hint);
        }

        // Phosphor persistence: the last six traces stay on the tube.
        _cursor = (_cursor + 1) % _history.Length;
        Array.Copy(frame.Waveform, _history[_cursor], VisualFrame.WaveformPoints);
        for (int age = _history.Length - 1; age >= 0; age--)
        {
            int index = (_cursor - age + _history.Length * 2) % _history.Length;
            float alphaFade = 1f - age / (float)_history.Length;
            using var trace = new SKPath();
            for (int i = 0; i < VisualFrame.WaveformPoints; i++)
            {
                float x = i / (float)(VisualFrame.WaveformPoints - 1) * width;
                float y = mid - _history[index][i] * amp;
                if (i == 0) trace.MoveTo(x, y);
                else trace.LineTo(x, y);
            }
            float weight = age == 0 ? 2.4f : 1.4f;
            canvas.DrawPath(trace, Stroke(new SKColor(110, 255, 170, (byte)(35 + 190 * alphaFade * alphaFade)), weight));
        }

        // Band envelope is a second, slower channel.
        using (var envelope = new SKPath())
        {
            for (int i = 0; i < VisualFrame.BandCount; i++)
            {
                float x = i / (float)(VisualFrame.BandCount - 1) * width;
                float y = height * 0.87f - frame.Bands[i] * height * 0.18f;
                if (i == 0) envelope.MoveTo(x, y);
                else envelope.LineTo(x, y);
            }
            canvas.DrawPath(envelope, Stroke(new SKColor(120, 220, 130, 110), 1.2f));
        }

        float sweep = (float)(frame.Clock * 0.55 % 1.0) * width;
        var paint = Stroke(new SKColor(60, 200, 130, 70), 2);
            canvas.DrawLine(sweep, 0, sweep, height, paint);
        if (frame.Beat)
            Glow(canvas, new SKPoint(width * 0.06f, height * 0.08f), 26, new SKColor(120, 255, 170, 190));
        if (frame.Beat)
            canvas.DrawCircle(width * 0.06f, height * 0.08f, 5 + frame.BeatStrength * 4,
                Fill(new SKColor(160, 255, 190, 230)));
    }
}

// --------------------------------------------------------------------------- aquarium

internal sealed class AquariumVisual : VisualTheme
{
    public override string Name => "aquarium";
    public override string Title => "AQUARIUM";

    private readonly Random _rng = new(7719);
    private readonly List<Fish> _fish = new();
    private readonly List<(float X, float H, float Phase, float Hue)> _kelp = new();
    private readonly List<(float X, float Y, float Speed, float Radius)> _bubbles = new();
    private readonly List<(float X, float Phase, float Size)> _plankton = new();
    private readonly List<(float X, float Y, float Size, float Hue)> _coral = new();
    private readonly List<(float X, float Y, float Size)> _rocks = new();

    private sealed class Fish
    {
        public float X, Y, Dir, Speed, Size, Hue, Phase;
        public int Species;
    }

    protected override void Build()
    {
        _fish.Clear(); _kelp.Clear(); _bubbles.Clear(); _plankton.Clear(); _coral.Clear(); _rocks.Clear();
        for (int i = 0; i < 13; i++)
            _fish.Add(new Fish
            {
                X = _rng.NextSingle() * Width,
                Y = Height * (0.2f + _rng.NextSingle() * 0.58f),
                Dir = _rng.NextDouble() < 0.5 ? -1 : 1,
                Speed = 24 + _rng.NextSingle() * 70,
                Size = 8 + _rng.NextSingle() * 16,
                Hue = _rng.NextSingle(),
                Phase = _rng.NextSingle() * 6.28f,
                Species = _rng.Next(3),
            });
        for (int i = 0; i < 16; i++)
            _kelp.Add((_rng.NextSingle() * Width, 60 + _rng.NextSingle() * 170, _rng.NextSingle() * 6f,
                0.25f + _rng.NextSingle() * 0.18f));
        for (int i = 0; i < 18; i++)
            _coral.Add((_rng.NextSingle() * Width, Height * 0.87f + _rng.NextSingle() * 20,
                12 + _rng.NextSingle() * 26, _rng.NextSingle()));
        for (int i = 0; i < 12; i++)
            _rocks.Add((_rng.NextSingle() * Width, Height * 0.9f + _rng.NextSingle() * 18, 16 + _rng.NextSingle() * 46));
        for (int i = 0; i < 60; i++)
            _plankton.Add((_rng.NextSingle() * Width, _rng.NextSingle() * 6f, 0.7f + _rng.NextSingle() * 1.6f));
    }

    public override void Draw(SKCanvas canvas, VisualFrame frame, float width, float height)
    {
        FillVertical(canvas, width, height, new SKColor(11, 66, 86), new SKColor(2, 13, 24));
        float t = (float)frame.Clock;
        float sand = height * 0.9f;

        // Surface shimmer at the top of the tank.
        using (var surface = SKShader.CreateLinearGradient(
                   new SKPoint(0, 0), new SKPoint(0, height * 0.16f),
                   new[] { new SKColor(150, 235, 255, 50), SKColors.Transparent },
                   null, SKShaderTileMode.Clamp))
        using (var paint = new SKPaint { Shader = surface, BlendMode = SKBlendMode.Plus })
            canvas.DrawRect(0, 0, width, height * 0.16f, paint);
        var ripple = Stroke(new SKColor(180, 240, 255, 50), 1.2f);
        {
            for (int i = 0; i < 5; i++)
            {
                float y = 4 + i * 7;
                using var path = new SKPath();
                for (float x = 0; x <= width; x += 16)
                {
                    float yy = y + MathF.Sin(x * 0.02f + t * (0.8f + i * 0.3f) + i) * 3;
                    if (x == 0) path.MoveTo(x, yy);
                    else path.LineTo(x, yy);
                }
                canvas.DrawPath(path, ripple);
            }
        }

        for (int i = 0; i < 5; i++)
        {
            float x = width * (0.14f + i * 0.19f) + MathF.Sin(t * 0.2f + i) * 30;
            using var beam = new SKPath();
            beam.MoveTo(x, 0);
            beam.LineTo(x + 54, 0);
            beam.LineTo(x + 250, height);
            beam.LineTo(x + 30, height);
            beam.Close();
            using var paint = new SKPaint
            {
                Shader = SKShader.CreateLinearGradient(new SKPoint(0, 0), new SKPoint(0, height),
                    new[] { new SKColor(140, 220, 255, (byte)(22 + frame.Air * 40)), SKColors.Transparent },
                    null, SKShaderTileMode.Clamp),
                BlendMode = SKBlendMode.Plus,
            };
            canvas.DrawPath(beam, paint);
        }

        // Sand with ripples and caustics.
        using (var shader = SKShader.CreateLinearGradient(
                   new SKPoint(0, sand), new SKPoint(0, height),
                   new[] { new SKColor(126, 108, 74), new SKColor(36, 30, 24) }, null, SKShaderTileMode.Clamp))
        using (var paint = new SKPaint { Shader = shader })
            canvas.DrawRect(0, sand, width, height - sand, paint);
        var sandRipple = Stroke(new SKColor(200, 236, 220, 26), 5f);
        {
            for (int i = 0; i < 6; i++)
            {
                using var path = new SKPath();
                for (float x = 0; x <= width; x += 24)
                {
                    float y = sand + 10 + i * 9 + MathF.Sin(x * 0.012f + t * 0.5f + i) * 5;
                    if (x == 0) path.MoveTo(x, y);
                    else path.LineTo(x, y);
                }
                canvas.DrawPath(path, sandRipple);
            }
        }
        var caustic = Stroke(new SKColor(190, 240, 255, (byte)(22 + frame.Treble * 40)), 2f);
        {
            for (int i = 0; i < 9; i++)
            {
                float cx = (i * 137.5f + t * 14) % (width + 80) - 40;
                canvas.DrawArc(SKRect.Create(cx, sand - 26, 70, 44), 200, 140, false, caustic);
            }
        }

        foreach (var (rx, ry, size) in _rocks)
        {
            canvas.DrawOval(SKRect.Create(rx - size, ry - size * 0.4f, size * 2, size * 0.85f),
                Fill(new SKColor(46, 52, 50, 220)));
            canvas.DrawOval(SKRect.Create(rx - size * 0.6f, ry - size * 0.5f, size * 1.2f, size * 0.5f),
                Fill(new SKColor(70, 78, 74, 120)));
        }

        foreach (var (cx, cy, size, hue) in _coral)
        {
            var colour = Rgb(hue, 0.55f, 0.6f, 220);
            var branch = Stroke(colour, 4f, additive: false);
            canvas.DrawLine(cx, cy, cx, cy - size, branch);
            canvas.DrawLine(cx, cy - size * 0.6f, cx - size * 0.4f, cy - size, branch);
            canvas.DrawLine(cx, cy - size * 0.5f, cx + size * 0.4f, cy - size * 0.9f, branch);
            canvas.DrawCircle(cx, cy - size, 2.4f, Fill(colour));
            canvas.DrawCircle(cx - size * 0.4f, cy - size, 2, Fill(colour));
            canvas.DrawCircle(cx + size * 0.4f, cy - size * 0.9f, 2, Fill(colour));
        }

        foreach (var (kx, kh, phase, hue) in _kelp)
        {
            float sway = MathF.Sin(t * (0.8f + frame.Mid * 1.4f) + phase);
            using var path = new SKPath();
            path.MoveTo(kx, sand);
            path.CubicTo(kx + sway * 22, sand - kh * 0.4f, kx - sway * 30, sand - kh * 0.75f, kx + sway * 34, sand - kh);
            var stem = Stroke(Rgb(hue, 0.6f, 0.5f, 205), 4.4f, additive: false);
            canvas.DrawPath(path, stem);
            for (int leaf = 1; leaf <= 4; leaf++)
            {
                float ly = sand - kh * leaf / 5f;
                canvas.DrawOval(SKRect.Create(kx + sway * leaf * 3 - 6, ly - 3, 14, 6),
                    Fill(Rgb(hue, 0.5f, 0.55f, 140)));
            }
        }

        foreach (var fish in _fish)
        {
            float x = fish.X + t * fish.Speed * fish.Dir * (0.4f + frame.Level * 1.7f);
            x = (x % (width + 160) + width + 160) % (width + 160) - 80;
            float y = fish.Y + MathF.Sin(t * (1.1f + fish.Species * 0.2f) + fish.Phase) * (8 + fish.Species * 4);
            float size = fish.Size * (0.9f + frame.Bass * 0.16f);
            float dir = fish.Dir;
            var body = Rgb(fish.Hue, 0.62f, 0.95f, 235);
            var fin = Rgb((fish.Hue + 0.12f) % 1f, 0.5f, 0.8f, 210);

            using (var path = new SKPath())
            {
                path.MoveTo(x - size * dir, y);
                path.CubicTo(x - size * 0.3f * dir, y - size * 0.7f, x + size * 0.6f * dir, y - size * 0.55f, x + size * dir, y);
                path.CubicTo(x + size * 0.6f * dir, y + size * 0.55f, x - size * 0.3f * dir, y + size * 0.7f, x - size * dir, y);
                path.Close();
                canvas.DrawPath(path, Fill(body));
            }
            // Lateral stripe and fin detail.
            if (fish.Species != 2)
                canvas.DrawOval(SKRect.Create(x - size * 0.5f, y - size * 0.12f, size, size * 0.28f),
                    Fill(Rgb(fish.Hue, 0.65f, 0.55f, 170)));
            float flap = MathF.Sin(t * 7f + fish.Phase) * 0.5f;
            using (var tail = new SKPath())
            {
                float tx = x - size * dir;
                tail.MoveTo(tx, y);
                tail.LineTo(tx - size * 0.85f * dir, y - size * (0.45f + flap * 0.2f));
                tail.LineTo(tx - size * 0.7f * dir, y);
                tail.LineTo(tx - size * 0.85f * dir, y + size * (0.45f - flap * 0.2f));
                tail.Close();
                canvas.DrawPath(tail, Fill(fin));
            }
            using (var dorsal = new SKPath())
            {
                dorsal.MoveTo(x - size * 0.1f * dir, y - size * 0.5f);
                dorsal.LineTo(x + size * 0.3f * dir, y - size * (0.85f + flap * 0.2f));
                dorsal.LineTo(x + size * 0.5f * dir, y - size * 0.35f);
                dorsal.Close();
                canvas.DrawPath(dorsal, Fill(fin));
            }
            canvas.DrawCircle(x + size * 0.6f * dir, y - size * 0.14f, MathF.Max(1.2f, size * 0.09f),
                Fill(new SKColor(10, 18, 26, 240)));
            canvas.DrawCircle(x + size * 0.64f * dir, y - size * 0.18f, MathF.Max(0.6f, size * 0.035f),
                Fill(new SKColor(230, 250, 255, 200)));
            if (fish.Species == 1)
                Glow(canvas, new SKPoint(x, y), size * 2.2f, Rgb(fish.Hue, 0.6f, 0.8f, 26));
        }

        if (frame.Beat)
        {
            for (int i = 0; i < 3 + (int)(frame.BeatStrength * 8); i++)
                _bubbles.Add((_rng.NextSingle() * width, sand, 24 + _rng.NextSingle() * 34, 1.8f + _rng.NextSingle() * 4));
        }
        for (int i = _bubbles.Count - 1; i >= 0; i--)
        {
            var bubble = _bubbles[i];
            _bubbles[i] = (bubble.X + MathF.Sin(t * 2 + i) * 0.5f, bubble.Y - bubble.Speed * 0.016f, bubble.Speed, bubble.Radius);
            if (_bubbles[i].Y < 10) _bubbles.RemoveAt(i);
        }
        foreach (var bubble in _bubbles)
        {
            canvas.DrawCircle(bubble.X, bubble.Y, bubble.Radius, Stroke(new SKColor(190, 235, 255, 130), 1.3f));
            canvas.DrawCircle(bubble.X - bubble.Radius * 0.3f, bubble.Y - bubble.Radius * 0.3f, bubble.Radius * 0.3f,
                Fill(new SKColor(220, 250, 255, 170)));
        }

        foreach (var (px, phase, size) in _plankton)
        {
            float y = (phase * height + t * 12) % height;
            canvas.DrawCircle(px + MathF.Sin(t + phase) * 5, y, size, Fill(new SKColor(160, 210, 230, 90)));
        }

        // Glass reflection down the right edge.
        using (var glass = SKShader.CreateLinearGradient(
                   new SKPoint(width * 0.86f, 0), new SKPoint(width, 0),
                   new[] { SKColors.Transparent, new SKColor(170, 230, 255, 22) }, null, SKShaderTileMode.Clamp))
        using (var paint = new SKPaint { Shader = glass })
            canvas.DrawRect(width * 0.86f, 0, width * 0.14f, height, paint);
    }
}

// --------------------------------------------------------------------------- shark tank

internal sealed class SharkTankVisual : VisualTheme
{
    public override string Name => "shark-tank";
    public override string Title => "SHARK TANK";

    private readonly (float X, float Y, float Dir, float Speed, float Scale)[] _sharks =
    {
        (0.2f, 0.42f, 1, 46, 1.0f),
        (0.7f, 0.7f, -1, 34, 0.75f),
        (0.45f, 0.24f, 1, 26, 0.5f),
    };
    private readonly Random _rng = new(5150);
    private readonly List<(float X, float Y, float Speed, float Radius)> _bubbles = new();
    private readonly List<(float X, float Y, float Phase, float Speed)> _minnows = new();
    private readonly List<(float X, float Height, float Phase)> _kelp = new();

    protected override void Build()
    {
        _minnows.Clear(); _kelp.Clear();
        for (int i = 0; i < 40; i++)
            _minnows.Add((_rng.NextSingle() * Width, Height * (0.18f + _rng.NextSingle() * 0.64f),
                _rng.NextSingle() * 6f, 16 + _rng.NextSingle() * 22));
        for (int i = 0; i < 10; i++)
            _kelp.Add((_rng.NextSingle() * Width, 70 + _rng.NextSingle() * 160, _rng.NextSingle() * 6f));
    }

    public override void Draw(SKCanvas canvas, VisualFrame frame, float width, float height)
    {
        FillVertical(canvas, width, height, new SKColor(7, 30, 50), new SKColor(1, 5, 13));
        float t = (float)frame.Clock;
        float sand = height * 0.88f;

        for (int i = 0; i < 7; i++)
        {
            float x = width * (0.1f + i * 0.13f) + MathF.Sin(t * 0.22f + i * 1.4f) * 46;
            using var beam = new SKPath();
            beam.MoveTo(x, 0);
            beam.LineTo(x + 40, 0);
            beam.LineTo(x + 210, height);
            beam.LineTo(x + 96, height);
            beam.Close();
            using var beamPaint = new SKPaint
            {
                Shader = SKShader.CreateLinearGradient(new SKPoint(0, 0), new SKPoint(0, height),
                    new[] { new SKColor(130, 210, 245, (byte)(10 + frame.Air * 22)), SKColors.Transparent },
                    null, SKShaderTileMode.Clamp),
                BlendMode = SKBlendMode.Plus,
            };
            canvas.DrawPath(beam, beamPaint);
        }

        // Distant silhouette for depth.
        using (var far = new SKPath())
        {
            float fx = (t * 8f % (width + 400)) - 200;
            far.MoveTo(fx, height * 0.6f);
            far.CubicTo(fx + 60, height * 0.55f, fx + 150, height * 0.57f, fx + 200, height * 0.62f);
            far.CubicTo(fx + 150, height * 0.66f, fx + 60, height * 0.65f, fx, height * 0.6f);
            canvas.DrawPath(far, Fill(new SKColor(16, 34, 46, 190)));
        }

        using (var shader = SKShader.CreateLinearGradient(
                   new SKPoint(0, sand), new SKPoint(0, height),
                   new[] { new SKColor(92, 84, 66), new SKColor(26, 24, 20) }, null, SKShaderTileMode.Clamp))
        using (var paint = new SKPaint { Shader = shader })
            canvas.DrawRect(0, sand, width, height - sand, paint);
        var ripple = Stroke(new SKColor(150, 190, 210, 20), 4f);
        {
            for (int i = 0; i < 5; i++)
            {
                using var path = new SKPath();
                for (float x = 0; x <= width; x += 22)
                {
                    float y = sand + 12 + i * 9 + MathF.Sin(x * 0.016f + t * 0.4f + i) * 4;
                    if (x == 0) path.MoveTo(x, y);
                    else path.LineTo(x, y);
                }
                canvas.DrawPath(path, ripple);
            }
        }
        var caustic = Stroke(new SKColor(160, 220, 250, (byte)(24 + frame.Treble * 44)), 2f);
        {
            for (int i = 0; i < 8; i++)
            {
                float cx = (i * 151.3f + t * 11) % (width + 80) - 40;
                canvas.DrawArc(SKRect.Create(cx, sand - 30, 80, 48), 200, 140, false, caustic);
            }
        }

        foreach (var (kx, kh, phase) in _kelp)
        {
            float sway = MathF.Sin(t * 0.7f + phase) * 18;
            using var path = new SKPath();
            path.MoveTo(kx, sand);
            path.CubicTo(kx + sway, sand - kh * 0.35f, kx - sway, sand - kh * 0.7f, kx + sway * 1.4f, sand - kh);
            canvas.DrawPath(path, Stroke(new SKColor(24, 52, 54, 220), 4f, false));
        }

        // The school drifts as one body and scatters on a beat.
        float schoolX = width * 0.5f + MathF.Sin(t * 0.3f) * width * 0.25f;
        float schoolY = height * 0.46f + MathF.Cos(t * 0.22f) * height * 0.16f;
        float scatter = frame.Beat ? 1f + frame.BeatStrength * 0.7f : 1f;
        foreach (var (mx, my, phase, speed) in _minnows)
        {
            float x = schoolX + (mx - width * 0.5f) * 0.55f * scatter + MathF.Sin(t * 0.9f + phase) * 14;
            float y = schoolY + (my - height * 0.46f) * 0.6f * scatter + MathF.Cos(t * 1.1f + phase) * 10;
            canvas.DrawLine(x, y, x + 8, y, Stroke(new SKColor(180, 212, 228, 205), 1.1f, false));
            canvas.DrawCircle(x - 1, y, 0.8f, Fill(new SKColor(200, 230, 240, 170)));
        }

        foreach (var shark in _sharks)
        {
            float progress = ((shark.X + t * shark.Speed * (0.0016f + frame.Bass * 0.0022f)) % 1f + 1f) % 1f;
            float sx = -160 + progress * (width + 320);
            float sy = shark.Y * height + MathF.Sin(t * 0.45f + shark.X * 4) * 16;
            float scale = shark.Scale * 1.16f * (0.92f + frame.Level * 0.16f);
            int dir = shark.Dir >= 0 ? 1 : -1;

            // Spotlight picking the shark out of the murk.
            Glow(canvas, new SKPoint(sx, sy), 175 * scale, new SKColor(120, 190, 230, 44));

            var body = new SKColor(130, 150, 166, 246);
            var belly = new SKColor(212, 224, 232, 220);
            using (var path = new SKPath())
            {
                path.MoveTo(sx - 96 * scale * dir, sy);
                path.CubicTo(sx - 50 * scale * dir, sy - 32 * scale, sx + 30 * scale * dir, sy - 32 * scale, sx + 88 * scale * dir, sy - 2 * scale);
                path.CubicTo(sx + 42 * scale * dir, sy + 24 * scale, sx - 42 * scale * dir, sy + 26 * scale, sx - 96 * scale * dir, sy);
                path.Close();
                canvas.DrawPath(path, Fill(body));
            }
            using (var bellyPath = new SKPath())
            {
                bellyPath.MoveTo(sx - 80 * scale * dir, sy + 6 * scale);
                bellyPath.CubicTo(sx - 30 * scale * dir, sy + 24 * scale, sx + 40 * scale * dir, sy + 22 * scale, sx + 80 * scale * dir, sy + 2 * scale);
                bellyPath.CubicTo(sx + 30 * scale * dir, sy + 12 * scale, sx - 30 * scale * dir, sy + 14 * scale, sx - 80 * scale * dir, sy + 6 * scale);
                bellyPath.Close();
                canvas.DrawPath(bellyPath, Fill(belly.WithAlpha(150)));
            }
            using (var fin = new SKPath())
            {
                fin.MoveTo(sx - 6 * scale * dir, sy - 22 * scale);
                fin.LineTo(sx + 26 * scale * dir, sy - 56 * scale);
                fin.LineTo(sx + 32 * scale * dir, sy - 15 * scale);
                fin.Close();
                canvas.DrawPath(fin, Fill(body));
            }
            using (var tail = new SKPath())
            {
                tail.MoveTo(sx - 92 * scale * dir, sy - 2 * scale);
                tail.LineTo(sx - 132 * scale * dir, sy - 30 * scale);
                tail.LineTo(sx - 122 * scale * dir, sy + 22 * scale);
                tail.Close();
                canvas.DrawPath(tail, Fill(body));
            }
            using (var pectoral = new SKPath())
            {
                pectoral.MoveTo(sx + 8 * scale * dir, sy + 8 * scale);
                pectoral.LineTo(sx - 26 * scale * dir, sy + 34 * scale);
                pectoral.LineTo(sx + 18 * scale * dir, sy + 13 * scale);
                pectoral.Close();
                canvas.DrawPath(pectoral, Fill(body));
            }
            // Gill slits.
            var gills = Stroke(new SKColor(48, 60, 68, 190), 1.4f * scale, false);
            {
                for (int gill = 0; gill < 4; gill++)
                {
                    float gx = sx + (44 - gill * 7) * scale * dir;
                    canvas.DrawLine(gx, sy - 8 * scale, gx - 3 * scale * dir, sy + 8 * scale, gills);
                }
            }
            canvas.DrawCircle(sx + 62 * scale * dir, sy - 8 * scale, 2.8f * scale, Fill(new SKColor(16, 20, 26, 240)));
            canvas.DrawCircle(sx + 63 * scale * dir, sy - 9 * scale, 1f * scale, Fill(new SKColor(230, 240, 245, 200)));
            if (frame.Beat)
                Glow(canvas, new SKPoint(sx + 20 * scale * dir, sy), 60 * scale, new SKColor(160, 220, 255, 24));
        }

        if (frame.Beat)
        {
            for (int i = 0; i < 2 + (int)(frame.BeatStrength * 6); i++)
                _bubbles.Add((_rng.NextSingle() * width, height - 6, 30 + _rng.NextSingle() * 34, 1.4f + _rng.NextSingle() * 3));
        }
        for (int i = _bubbles.Count - 1; i >= 0; i--)
        {
            var b = _bubbles[i];
            _bubbles[i] = (b.X, b.Y - 1.1f, b.Speed, b.Radius);
            if (_bubbles[i].Y < 6) _bubbles.RemoveAt(i);
        }
        foreach (var b in _bubbles)
            canvas.DrawCircle(b.X, b.Y, b.Radius, Stroke(new SKColor(170, 215, 245, 120), 1.2f));

        using var vignette = SKShader.CreateRadialGradient(
            new SKPoint(width * 0.5f, height * 0.5f), width * 0.7f,
            new[] { new SKColor(0, 0, 0, 0), new SKColor(0, 0, 0, 130) }, null, SKShaderTileMode.Clamp);
        using var vignettePaint = new SKPaint { Shader = vignette };
        canvas.DrawRect(0, 0, width, height, vignettePaint);
    }
}

// --------------------------------------------------------------------------- alien world

internal sealed class AlienVisual : VisualTheme
{
    public override string Name => "alien";
    public override string Title => "ALIEN WORLD";

    private readonly Random _rng = new(31337);
    private readonly List<(float X, float Y, float Phase, float Size)> _stars = new();
    private readonly List<(float X, float H, float Phase, float Hue)> _flora = new();
    private readonly List<(float X, float Y, float Speed)> _spores = new();
    private readonly List<(float X, float Y, float Size, float Phase)> _islands = new();

    protected override void Build()
    {
        _stars.Clear(); _flora.Clear(); _spores.Clear(); _islands.Clear();
        for (int i = 0; i < 170; i++)
            _stars.Add((_rng.NextSingle() * Width, _rng.NextSingle() * Height * 0.58f, _rng.NextSingle() * 6, 0.6f + _rng.NextSingle() * 1.6f));
        for (int i = 0; i < 26; i++)
            _flora.Add((_rng.NextSingle() * Width, 34 + _rng.NextSingle() * 90, _rng.NextSingle() * 6,
                0.32f + _rng.NextSingle() * 0.3f));
        for (int i = 0; i < 60; i++)
            _spores.Add((_rng.NextSingle() * Width, _rng.NextSingle() * Height, 8 + _rng.NextSingle() * 26));
        for (int i = 0; i < 4; i++)
            _islands.Add((_rng.NextSingle() * Width, Height * (0.24f + _rng.NextSingle() * 0.2f),
                26 + _rng.NextSingle() * 46, _rng.NextSingle() * 6));
    }

    public override void Draw(SKCanvas canvas, VisualFrame frame, float width, float height)
    {
        FillVertical(canvas, width, height, new SKColor(26, 12, 50), new SKColor(5, 3, 15));
        float t = (float)frame.Clock;
        float horizon = height * 0.68f;

        foreach (var (sx, sy, phase, size) in _stars)
        {
            byte alpha = (byte)(60 + 150 * MathF.Abs(MathF.Sin(t * 0.6f + phase)));
            canvas.DrawCircle(sx, sy, size, Fill(new SKColor(212, 202, 255, alpha)));
        }

        // Aurora ribbons in the alien sky.
        for (int ribbon = 0; ribbon < 4; ribbon++)
        {
            using var path = new SKPath();
            for (float x = 0; x <= width; x += 20)
            {
                float y = height * (0.16f + ribbon * 0.05f)
                          + MathF.Sin(x * 0.005f + t * (0.3f + ribbon * 0.1f) + ribbon) * 32
                          + MathF.Sin(x * 0.017f - t * 0.4f) * 10 * (0.5f + frame.Mid);
                if (x == 0) path.MoveTo(x, y);
                else path.LineTo(x, y);
            }
            using var shader = SKShader.CreateLinearGradient(
                new SKPoint(0, height * 0.1f), new SKPoint(0, height * 0.4f),
                new[] { SKColors.Transparent, Rgb(0.35f + ribbon * 0.12f, 0.7f, 0.8f, (byte)(30 + frame.Mid * 40)), SKColors.Transparent },
                null, SKShaderTileMode.Clamp);
            using var paint = new SKPaint
            {
                Shader = shader,
                Style = SKPaintStyle.Stroke,
                StrokeWidth = 34f - ribbon * 5,
                IsAntialias = true,
                BlendMode = SKBlendMode.Plus,
            };
            canvas.DrawPath(path, paint);
        }

        // Ringed planet.
        var planet = new SKPoint(width * 0.24f, height * 0.19f);
        Glow(canvas, planet, 130, new SKColor(120, 255, 190, (byte)(30 + frame.Air * 60)));
        var ring = Stroke(new SKColor(180, 255, 220, 150), 3f);
        {
            canvas.Save();
            canvas.Translate(planet.X, planet.Y);
            canvas.RotateDegrees(-18);
            canvas.Scale(1.9f, 0.5f);
            canvas.DrawCircle(0, 0, 38, ring);
            canvas.Restore();
        }
        using (var disc = SKShader.CreateRadialGradient(
                   planet + new SKPoint(-8, -8), 46,
                   new[] { new SKColor(220, 255, 235), new SKColor(80, 190, 150) }, null, SKShaderTileMode.Clamp))
        using (var paint = new SKPaint { Shader = disc, IsAntialias = true })
            canvas.DrawCircle(planet, 26, paint);
        canvas.DrawCircle(planet + new SKPoint(10, 6), 7, Fill(new SKColor(60, 160, 130, 120)));

        var moon = new SKPoint(width * 0.76f, height * 0.27f);
        Glow(canvas, moon, 90, new SKColor(160, 140, 255, 46));
        canvas.DrawCircle(moon, 14, Fill(new SKColor(214, 196, 255, 210)));

        // Floating islands with roots.
        foreach (var (ix, iy, size, phase) in _islands)
        {
            float bob = MathF.Sin(t * 0.5f + phase) * 7;
            using (var island = new SKPath())
            {
                island.MoveTo(ix - size, iy + bob);
                island.CubicTo(ix - size * 0.4f, iy + bob - size * 0.3f, ix + size * 0.4f, iy + bob - size * 0.3f, ix + size, iy + bob);
                island.LineTo(ix + size * 0.2f, iy + bob + size * 0.45f);
                island.LineTo(ix - size * 0.3f, iy + bob + size * 0.35f);
                island.Close();
                canvas.DrawPath(island, Fill(new SKColor(52, 40, 78, 220)));
            }
            var root = Stroke(new SKColor(90, 220, 170, 90), 1.6f);
            {
                for (int r = 0; r < 4; r++)
                    canvas.DrawLine(ix - size * 0.4f + r * size * 0.24f, iy + bob + size * 0.3f,
                        ix - size * 0.2f + r * size * 0.16f, iy + bob + size * 0.75f, root);
            }
            canvas.DrawCircle(ix, iy + bob - size * 0.2f, 2.6f, Fill(new SKColor(190, 255, 230, 210)));
        }

        // Terrain with layered ridges.
        for (int layer = 0; layer < 2; layer++)
        {
            using var terrain = new SKPath();
            terrain.MoveTo(0, horizon + 16 + layer * 26);
            for (float x = 0; x <= width; x += 12)
            {
                float y = horizon + layer * 26 + MathF.Sin(x * (0.011f + layer * 0.006f) + layer * 2f) * (14 + layer * 10)
                          + MathF.Sin(x * (0.04f - layer * 0.01f)) * 5;
                terrain.LineTo(x, y);
            }
            terrain.LineTo(width, height);
            terrain.LineTo(0, height);
            terrain.Close();
            using var shader = SKShader.CreateLinearGradient(
                new SKPoint(0, horizon + layer * 20), new SKPoint(0, height),
                new[] { new SKColor((byte)(18 + layer * 8), (byte)(52 + layer * 12), (byte)(46 + layer * 10), 235), new SKColor(3, 12, 12) },
                null, SKShaderTileMode.Clamp);
            using var paint = new SKPaint { Shader = shader };
            canvas.DrawPath(terrain, paint);
        }

        // Glowing ground veins.
        var veins = Stroke(new SKColor(110, 255, 200, (byte)(34 + frame.Level * 60)), 1.2f);
        {
            for (int i = 0; i < 8; i++)
            {
                using var vein = new SKPath();
                float vx = width * (0.08f + i * 0.12f);
                vein.MoveTo(vx, height);
                for (int s = 1; s <= 6; s++)
                    vein.LineTo(vx + MathF.Sin(t * 0.4f + i + s * 0.6f) * 18, height - s * 16);
                canvas.DrawPath(vein, veins);
            }
        }

        foreach (var (fx, fh, phase, hue) in _flora)
        {
            float sway = MathF.Sin(t * 1.1f + phase);
            float baseY = horizon + 34;
            canvas.DrawLine(fx, baseY, fx + sway * 12, baseY - fh, Stroke(Rgb(hue, 0.75f, 0.55f, 190), 2.2f));
            var tip = Rgb(hue, 0.4f, 0.7f);
            float tipX = fx + sway * 12;
            float tipY = baseY - fh;
            Glow(canvas, new SKPoint(tipX, tipY), 26 + frame.Pulse * 20, tip.WithAlpha(70));
            canvas.DrawCircle(tipX, tipY, 3.2f, Fill(tip));
            canvas.DrawCircle(tipX, tipY, 6f + frame.Treble * 4, Stroke(tip.WithAlpha(90), 1f));
        }

        // The monolith.
        float monolithX = width * 0.5f + MathF.Sin(t * 0.32f) * width * 0.15f;
        using (var beam = new SKPath())
        {
            beam.MoveTo(monolithX - 22, height * 0.12f);
            beam.LineTo(monolithX + 22, height * 0.12f);
            beam.LineTo(monolithX + 120, horizon);
            beam.LineTo(monolithX - 120, horizon);
            beam.Close();
            using var paint = new SKPaint
            {
                Shader = SKShader.CreateLinearGradient(new SKPoint(0, 0), new SKPoint(0, horizon),
                    new[] { new SKColor(140, 255, 200, 54), SKColors.Transparent },
                    null, SKShaderTileMode.Clamp),
                BlendMode = SKBlendMode.Plus,
            };
            canvas.DrawPath(beam, paint);
        }
        canvas.DrawOval(SKRect.Create(monolithX - 52, height * 0.09f, 104, 24), Fill(new SKColor(214, 244, 255, 225)));
        Glow(canvas, new SKPoint(monolithX, height * 0.12f), 70, new SKColor(150, 255, 220, 70));
        canvas.DrawRect(monolithX - 9, horizon - 54, 18, 54, Fill(new SKColor(10, 24, 26, 235)));
        canvas.DrawRect(monolithX - 5, horizon - 46, 10, 30,
            Fill(new SKColor(150, 255, 220, 120)));

        foreach (var (px, py, speed) in _spores)
        {
            float y = (py - t * speed) % height;
            if (y < 0) y += height;
            float x = px + MathF.Sin(t + py) * 7;
            byte alpha = (byte)(60 + 110 * MathF.Abs(MathF.Sin(t * 0.9f + py)));
            canvas.DrawCircle(x, y, 1.4f, Fill(new SKColor(160, 255, 210, alpha)));
        }

    }
}

// --------------------------------------------------------------------------- tunnel

internal sealed class TunnelVisual : VisualTheme
{
    public override string Name => "tunnel";
    public override string Title => "NEON TUNNEL";

    private readonly float[] _ringLevel = new float[22];

    public override void Draw(SKCanvas canvas, VisualFrame frame, float width, float height)
    {
        canvas.Clear(new SKColor(3, 3, 9));
        float t = (float)frame.Clock;
        float cx = width / 2, cy = height / 2;
        float speed = 0.15f + frame.Level * 0.42f + frame.Pulse * 0.18f;

        Glow(canvas, new SKPoint(cx, cy), 200 + frame.Bass * 150, new SKColor(160, 90, 255, (byte)(38 + frame.Bass * 55)));

        // Hyperspace streaks behind the rings.
        var streak = Stroke(new SKColor(150, 130, 255, (byte)(40 + frame.Treble * 80)), 1.1f);
        {
            for (int i = 0; i < 70; i++)
            {
                float angle = i * 2.399f + t * 0.02f;
                float near = 0.1f + ((i * 0.137f + t * speed * 0.5f) % 1f);
                float far = MathF.Min(1f, near + 0.06f + frame.Treble * 0.05f);
                canvas.DrawLine(
                    cx + MathF.Cos(angle) * width * 0.55f * near, cy + MathF.Sin(angle) * height * 0.6f * near,
                    cx + MathF.Cos(angle) * width * 0.55f * far, cy + MathF.Sin(angle) * height * 0.6f * far, streak);
            }
        }

        // Rings with ribs between them.
        for (int i = 0; i < 22; i++)
        {
            float fraction = ((i / 22f) + t * speed) % 1f;
            float scale = 0.03f + fraction * fraction * 1.15f;
            float halfW = width * 0.55f * scale;
            float halfH = height * 0.58f * scale;
            float hue = (0.55f + fraction * 0.35f + frame.Bass * 0.1f) % 1f;
            _ringLevel[i] += (frame.Bands[(i * 3) % VisualFrame.BandCount] - _ringLevel[i]) * 0.3f;
            float energy = _ringLevel[i];
            byte alpha = (byte)(24 + 210 * fraction);
            var colour = Rgb(hue, 0.8f, 0.95f, alpha);
            float thickness = 1.2f + fraction * 3.4f + energy * 2.2f;
            canvas.DrawRoundRect(
                SKRect.Create(cx - halfW, cy - halfH, halfW * 2, halfH * 2),
                halfW * 0.18f, halfH * 0.18f, Stroke(colour, thickness));
            if (energy > 0.45f)
                canvas.DrawRoundRect(
                    SKRect.Create(cx - halfW, cy - halfH, halfW * 2, halfH * 2),
                    halfW * 0.18f, halfH * 0.18f, Stroke(colour.WithAlpha((byte)(alpha / 3)), thickness * 5f));

            // Ribs: short radial marks on every ring.
            var rib = Stroke(colour.WithAlpha((byte)(alpha / 2)), 1f);
            {
                for (int spoke = 0; spoke < 12; spoke++)
                {
                    float angle = spoke * MathF.PI / 6f + t * 0.12f;
                    canvas.DrawLine(
                        cx + MathF.Cos(angle) * halfW, cy + MathF.Sin(angle) * halfH,
                        cx + MathF.Cos(angle) * halfW * 1.16f, cy + MathF.Sin(angle) * halfH * 1.16f, rib);
                }
            }
        }

        // Portal swirl at the far end.
        var swirl = Stroke(new SKColor(210, 170, 255, 120), 1.4f);
        {
            for (int arc = 0; arc < 5; arc++)
            {
                float radius = 10 + arc * 7 + frame.Bass * 12;
                canvas.DrawArc(
                    SKRect.Create(cx - radius, cy - radius * 0.72f, radius * 2, radius * 1.44f),
                    arc * 70 + t * 30, 150, false, swirl);
            }
        }
        SpectrumRing(canvas, new SKPoint(cx, cy), 14 + frame.Bass * 22, frame, 0.74f, 120, 1.4f);

    }
}

// --------------------------------------------------------------------------- aurora

internal sealed class AuroraVisual : VisualTheme
{
    public override string Name => "aurora";
    public override string Title => "AURORA";

    private readonly Random _rng = new(60611);
    private readonly List<(float X, float Y, float Phase, float Size)> _stars = new();
    private readonly List<float> _ridge = new();
    private double _meteorAt = 4;

    protected override void Build()
    {
        _stars.Clear();
        _ridge.Clear();
        for (int i = 0; i < 220; i++)
            _stars.Add((_rng.NextSingle() * Width, _rng.NextSingle() * Height * 0.62f,
                _rng.NextSingle() * 6.28f, 0.5f + _rng.NextSingle() * 1.6f));
        for (int i = 0; i <= 64; i++)
            _ridge.Add(_rng.NextSingle() * 0.8f + 0.1f);
        // Two smoothing passes turn the random walk into a believable ridgeline.
        for (int pass = 0; pass < 2; pass++)
        {
            var smoothed = new float[_ridge.Count];
            for (int i = 0; i < _ridge.Count; i++)
            {
                float previous = _ridge[Math.Max(0, i - 1)];
                float next = _ridge[Math.Min(_ridge.Count - 1, i + 1)];
                smoothed[i] = (previous + _ridge[i] * 2f + next) * 0.25f;
            }
            _ridge.Clear();
            _ridge.AddRange(smoothed);
        }
    }

    public override void Draw(SKCanvas canvas, VisualFrame frame, float width, float height)
    {
        FillVertical(canvas, width, height, new SKColor(6, 10, 30), new SKColor(2, 4, 12));
        float t = (float)frame.Clock;
        float lake = height * 0.78f;

        foreach (var (sx, sy, phase, size) in _stars)
        {
            byte alpha = (byte)(70 + 150 * MathF.Abs(MathF.Sin(t * 0.4f + phase)));
            canvas.DrawCircle(sx, sy, size, Fill(new SKColor(214, 224, 255, alpha)));
        }

        // Meteor.
        if (t >= _meteorAt)
        {
            float age = t - (float)_meteorAt;
            if (age < 1.2f)
            {
                float x = width * 0.7f - age * 380;
                float y = height * 0.1f + age * 130;
                var tail = Stroke(new SKColor(220, 235, 255, (byte)(200 * (1 - age / 1.2f))), 2f);
                canvas.DrawLine(x, y, x + 70, y - 24, tail);
                Glow(canvas, new SKPoint(x, y), 26, new SKColor(200, 225, 255, 90));
            }
            else
            {
                _meteorAt = t + 6 + _rng.NextSingle() * 9;
            }
        }

        DrawCurtains(canvas, frame, width, height, 1f);

        // Mountain ridge with a snow line.
        using (var ridge = new SKPath())
        {
            ridge.MoveTo(0, lake);
            for (int i = 0; i < _ridge.Count; i++)
            {
                float x = i / (_ridge.Count - 1f) * width;
                float y = lake - 30 - _ridge[i] * height * 0.26f
                          - MathF.Sin(i * 0.6f) * 16;
                ridge.LineTo(x, y);
            }
            ridge.LineTo(width, lake);
            ridge.LineTo(width, height);
            ridge.LineTo(0, height);
            ridge.Close();
            using var shader = SKShader.CreateLinearGradient(
                new SKPoint(0, lake - height * 0.3f), new SKPoint(0, lake),
                new[] { new SKColor(34, 44, 74), new SKColor(6, 9, 20) }, null, SKShaderTileMode.Clamp);
            using var paint = new SKPaint { Shader = shader };
            canvas.DrawPath(ridge, paint);
        }
        var snow = Stroke(new SKColor(150, 190, 255, 46), 1f);
        {
            using var path = new SKPath();
            for (int i = 0; i < _ridge.Count; i++)
            {
                float x = i / (_ridge.Count - 1f) * width;
                float y = lake - 30 - _ridge[i] * height * 0.26f - MathF.Sin(i * 0.6f) * 16;
                if (i == 0) path.MoveTo(x, y);
                else path.LineTo(x, y);
            }
            canvas.DrawPath(path, snow);
        }

        // Frozen lake: mirrored aurora through the ice.
        canvas.Save();
        canvas.ClipRect(SKRect.Create(0, lake, width, height - lake));
        canvas.Translate(0, lake * 2f);
        canvas.Scale(1f, -1f);
        DrawCurtains(canvas, frame, width, height, 0.28f);
        canvas.Restore();
        using (var ice = SKShader.CreateLinearGradient(
                   new SKPoint(0, lake), new SKPoint(0, height),
                   new[] { new SKColor(10, 30, 46, 60), new SKColor(0, 4, 10, 220) }, null, SKShaderTileMode.Clamp))
        using (var paint = new SKPaint { Shader = ice })
            canvas.DrawRect(0, lake, width, height - lake, paint);
        var crack = Stroke(new SKColor(150, 210, 255, 26), 1f);
        {
            for (int i = 0; i < 9; i++)
            {
                float x = i * width / 8f;
                canvas.DrawLine(x, lake + 6, x + 26, height, crack);
                canvas.DrawLine(x, lake + 6, x - 22, height, crack);
            }
        }

    }

    private void DrawCurtains(SKCanvas canvas, VisualFrame frame, float width, float height, float opacity)
    {
        float t = (float)frame.Clock;
        for (int ribbon = 0; ribbon < 6; ribbon++)
        {
            float hue = 0.38f + ribbon * 0.07f + frame.Bass * 0.05f;
            float baseY = height * (0.14f + ribbon * 0.052f);
            float amp = 30 + ribbon * 8 + frame.Mid * 26;
            using var path = new SKPath();
            for (int i = 0; i <= 56; i++)
            {
                float x = i / 56f * width;
                float y = baseY
                          + MathF.Sin(x * 0.005f + t * (0.25f + ribbon * 0.05f) + ribbon * 1.4f) * amp
                          + MathF.Sin(x * 0.016f - t * 0.18f + ribbon) * amp * 0.35f;
                if (i == 0) path.MoveTo(x, y);
                else path.LineTo(x, y);
            }
            using var shader = SKShader.CreateLinearGradient(
                new SKPoint(0, baseY - 120), new SKPoint(0, baseY + 20),
                new[]
                {
                    SKColors.Transparent,
                    Rgb(hue, 0.7f, 0.85f, (byte)(46 * opacity)),
                    Rgb((hue + 0.12f) % 1f, 0.85f, 0.7f, (byte)(16 * opacity)),
                },
                new[] { 0f, 0.55f, 1f }, SKShaderTileMode.Clamp);
            using var paint = new SKPaint
            {
                Shader = shader,
                Style = SKPaintStyle.Stroke,
                StrokeWidth = 44f - ribbon * 4,
                IsAntialias = true,
                StrokeCap = SKStrokeCap.Round,
                BlendMode = SKBlendMode.Plus,
            };
            canvas.DrawPath(path, paint);
            var core = Stroke(Rgb(hue, 0.45f, 0.95f, (byte)(40 * opacity)), 2f);
            canvas.DrawPath(path, core);
        }
    }
}

// --------------------------------------------------------------------------- data rain

internal sealed class DataRainVisual : VisualTheme
{
    public override string Name => "data-rain";
    public override string Title => "DATA RAIN";

    private readonly Random _rng = new(14159);
    private readonly List<(float X, float Speed, float Phase, int Length, float Hue, float Size)> _columns = new();
    protected override void Build()
    {
        _columns.Clear();
        for (int i = 0; i < 74; i++)
            _columns.Add((12 + i * (Width - 24) / 74f + _rng.NextSingle() * 6, 40 + _rng.NextSingle() * 120,
                _rng.NextSingle() * 6.28f, 6 + _rng.Next(18), 0.34f + _rng.NextSingle() * 0.28f,
                5f + _rng.NextSingle() * 7f));
    }

    public override void Draw(SKCanvas canvas, VisualFrame frame, float width, float height)
    {
        FillVertical(canvas, width, height, new SKColor(2, 10, 8), new SKColor(1, 4, 5));
        float t = (float)frame.Clock;

        var grid = Stroke(new SKColor(50, 180, 120, 22), 0.8f, additive: false);
        {
            for (float x = 0; x <= width; x += 40) canvas.DrawLine(x, 0, x, height, grid);
            for (float y = 0; y <= height; y += 40) canvas.DrawLine(0, y, width, y, grid);
        }

        // Code rain: each column is a head plus a fading tail.
        foreach (var (cx, speed, phase, length, hue, size) in _columns)
        {
            float travel = (height + 220) * ((t * speed / (height + 220) + phase / 6.28f) % 1f);
            float headY = travel - 110;
            float energy = frame.Bands[(int)(cx / width * (VisualFrame.BandCount - 1))];
            for (int k = 0; k < length; k++)
            {
                float y = headY - k * (size + 4);
                if (y < -12 || y > height + 12) continue;
                float fade = 1f - k / (float)length;
                byte alpha = (byte)(Math.Clamp(30 + 210 * fade * (0.4f + energy * 0.8f), 0f, 255f));
                var colour = Rgb(hue, 0.75f, 0.75f + fade * 0.25f, alpha);
                float w = size;
                float h = size * 0.62f;
                if (k == 0)
                {
                    canvas.DrawRect(cx - 1, y - 1, w + 2, h + 2, Fill(new SKColor(220, 255, 235, 230)));
                    Glow(canvas, new SKPoint(cx + w / 2, y + h / 2), 16, colour.WithAlpha(110));
                }
                else
                {
                    canvas.DrawRect(cx, y, w * (0.55f + 0.45f * fade), h, Fill(colour));
                    if ((k & 3) == 0)
                        canvas.DrawRect(cx + w * 0.75f, y + h * 0.2f, w * 0.25f, h * 0.6f, Fill(colour));
                }
            }
        }

        // Slow scan sweep.
        float sweep = (t * 0.12f % 1f) * height;
        using (var scan = SKShader.CreateLinearGradient(
                   new SKPoint(0, sweep - 40), new SKPoint(0, sweep + 40),
                   new[] { SKColors.Transparent, new SKColor(120, 255, 190, 26), SKColors.Transparent },
                   null, SKShaderTileMode.Clamp))
        using (var paint = new SKPaint { Shader = scan })
            canvas.DrawRect(0, sweep - 40, width, 80, paint);
    }
}

/// <summary>Shuffled rotation of the native themes with a timed crossfade.</summary>
internal sealed class VisualShow
{
    private static readonly VisualTheme[] All =
    {
        new NightCityVisual(),
        new NeonVisual(),
        new PlasmaVisual(),
        new EqualizerVisual(),
        new ScopeVisual(),
        new AquariumVisual(),
        new SharkTankVisual(),
        new AlienVisual(),
        new TunnelVisual(),
        new AuroraVisual(),
        new DataRainVisual(),
        new StarfieldVisual(),
        new SynthGridVisual(),
        new VectorScopeVisual(),
        new EmberVisual(),
        new KaleidoscopeVisual(),
        new RippleVisual(),
        new GalaxyVisual(),
        new SpectrogramVisual(),
        new CircuitVisual(),
        new MoltenVisual(),
        new WormholeVisual(),
        new SnowfallVisual(),
        new RainGlassVisual(),
        new FireworksVisual(),
        new HelixVisual(),
        new OrreryVisual(),
        new TerrainVisual(),
        new BubblesVisual(),
        new LissajousVisual(),
        new RadialEqVisual(),
        new SwarmVisual(),
        new TruchetVisual(),
        new PrismVisual(),
        new ClockworkVisual(),
        new BloomVisual(),
        new SlabCityVisual(),
        new NightGarageVisual(),
        new HeatPursuitVisual(),
        new CanyonVisual(),
        new FestivalRunVisual(),
        new CrashLabVisual(),
        new LoopTrackVisual(),
        new WastelandVisual(),
        new PalmSunsetVisual(),
        new DriftSmokeVisual(),
        new VoxelWorldVisual(),
        new RallyStageVisual(),

        // Expansion pack (VisualThemesPack.cs, VisualThemesPack2.cs): the catalogue reaches one hundred themes.
        new WiggleRingVisual(),
        new HexRingsVisual(),
        new SpectrumHudVisual(),
        new NeuralStormVisual(),
        new BassReactorVisual(),
        new GlitchCoreVisual(),
        new DatamoshVisual(),
        new SignalLossVisual(),
        new VhsDreamVisual(),
        new MyceliumVisual(),
        new SynapseVisual(),
        new CoralReefVisual(),
        new ZenGardenVisual(),
        new InkFlowVisual(),
        new FiberOpticVisual(),
        new MagnetarVisual(),
        new QuasarVisual(),
        new PulsarVisual(),
        new GravityWellVisual(),
        new SatelliteVisual(),
        new MeteorShowerVisual(),
        new DuneSeaVisual(),
        new MonolithVisual(),
        new TesseractVisual(),
        new FractalTreeVisual(),
        new SolarFlareVisual(),
        new AbyssVisual(),

        // Five families of five: one renderer each, five distinct looks.
        new MandalaVisual("mandala", "MANDALA", 12, 0.08f, 0.18f),
        new MandalaVisual("rosette", "ROSETTE", 8, 0.55f, 0.24f),
        new MandalaVisual("dreamcatcher", "DREAMCATCHER", 16, 0.78f, 0.12f),
        new MandalaVisual("lotus", "LOTUS", 10, 0.92f, 0.20f),
        new MandalaVisual("sri-yantra", "SRI YANTRA", 6, 0.12f, 0.10f),
        new ConstellationVisual("orion", "ORION", 0.60f, 1.3f, 150f),
        new ConstellationVisual("andromeda", "ANDROMEDA", 0.78f, 3.7f, 170f),
        new ConstellationVisual("pleiades", "PLEIADES", 0.55f, 5.1f, 110f),
        new ConstellationVisual("cygnus", "CYGNUS", 0.95f, 7.9f, 140f),
        new ConstellationVisual("lyra", "LYRA", 0.42f, 9.3f, 130f),
        new RibbonVisual("silk", "SILK", 0.86f, 0.55f, 6),
        new RibbonVisual("lagoon", "LAGOON", 0.50f, 0.40f, 5),
        new RibbonVisual("veil", "LIGHT VEIL", 0.70f, 0.70f, 7),
        new RibbonVisual("undertow", "UNDERTOW", 0.55f, 0.90f, 4),
        new RibbonVisual("currents", "CURRENTS", 0.08f, 0.50f, 8),
        new PixelVisual("pixel-rain", "PIXEL RAIN", 0.50f, 14, 40f),
        new PixelVisual("8bit-sky", "8-BIT SKY", 0.75f, 20, 24f),
        new PixelVisual("mosaic", "MOSAIC", 0.12f, 26, 12f),
        new PixelVisual("block-wave", "BLOCK WAVE", 0.60f, 18, 60f),
        new PixelVisual("arcade", "ARCADE", 0.90f, 12, 34f),
        new OrbitVisual("atom", "ATOM", 0.55f, 4, 1.1f),
        new OrbitVisual("orbits", "ORBITS", 0.72f, 6, 0.8f),
        new OrbitVisual("gyroscope", "GYROSCOPE", 0.12f, 7, 1.8f),
        new OrbitVisual("solaris", "SOLARIS", 0.08f, 9, 0.55f),
        new OrbitVisual("electron", "ELECTRON", 0.50f, 3, 2.4f),
    };

    internal static IReadOnlyList<VisualTheme> Catalog => All;


    private readonly Random _rng = new(424242);
    private readonly List<VisualTheme> _bag = new();
    private readonly List<VisualTheme> _available;
    private VisualTheme _current;
    private VisualTheme? _next;
    private float _fadeProgress = -1f;

    public VisualShow(IReadOnlyList<string>? only = null, float hold = 42f, float fade = 2.6f)
    {
        _available = only is { Count: > 0 }
            ? All.Where(theme => only.Contains(theme.Name)).ToList()
            : All.ToList();
        if (_available.Count == 0) _available = All.ToList();
        _current = _available[_rng.Next(_available.Count)];
        Hold = MathF.Max(4f, hold);
        Fade = MathF.Max(0.4f, fade);
        Timer = Hold;
    }

    public IReadOnlyList<VisualTheme> Themes => All;
    public float Hold { get; }
    public float Fade { get; }
    public float Timer { get; private set; }
    public bool Fading => _fadeProgress >= 0f;
    public VisualTheme Shown => Fading && _fadeProgress >= 0.5f ? _next! : _current;
    public string CurrentTitle => Shown.Title;
    public string CurrentName => Shown.Name;
    public int ShownOrdinal => Array.IndexOf(All, Shown) + 1;
    public int ThemeCount => All.Length;
    public string NextTitle => _next?.Title ?? "";
    public float Progress => 1f - Math.Clamp(Timer / Hold, 0f, 1f);

    public void Resize(float width, float height)
    {
        foreach (var theme in All) theme.Resize(width, height);
    }

    public void Skip()
    {
        BeginNext();
    }

    public void Tick(float dt)
    {
        if (Fading)
        {
            _fadeProgress += dt / Fade;
            if (_fadeProgress >= 1f)
            {
                _current = _next!;
                _next = null;
                _fadeProgress = -1f;
                Timer = Hold;
            }
            return;
        }
        Timer -= dt;
        if (Timer <= 0f) BeginNext();
    }

    private void BeginNext()
    {
        if (Fading)
        {
            _current = _next!;
            _next = null;
            _fadeProgress = -1f;
        }
        if (_bag.Count == 0)
        {
            _bag.AddRange(_available.Where(theme => theme != _current));
            for (int i = _bag.Count - 1; i > 0; i--)
            {
                int j = _rng.Next(i + 1);
                (_bag[i], _bag[j]) = (_bag[j], _bag[i]);
            }
            if (_bag.Count == 0) _bag.Add(_current);
        }
        _next = _bag[^1];
        _bag.RemoveAt(_bag.Count - 1);
        _fadeProgress = 0f;
    }

    public void Draw(SKCanvas canvas, VisualFrame frame)
    {
        _current.Draw(canvas, frame, VisualLayout.Width, VisualLayout.Height);
        if (_fadeProgress >= 0f && _next is not null)
        {
            byte alpha = (byte)(Math.Clamp(_fadeProgress, 0f, 1f) * 255);
            using var layer = new SKPaint { Color = SKColors.White.WithAlpha(alpha) };
            canvas.SaveLayer(layer);
            _next.Draw(canvas, frame, VisualLayout.Width, VisualLayout.Height);
            canvas.Restore();
        }
    }
}
