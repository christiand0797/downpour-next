using System.Diagnostics;
using SkiaSharp;

namespace Downpour_Desktop.Visuals;

/// <summary>
/// The one renderer for the Visuals tab: theme scene, beat-driven camera work, glitch slices, chromatic aberration,
/// double bloom, particles and the Downpour HUD. Everything is composited at the 960 x 540 design resolution and
/// presented with a single scaled blit, so the frame cost does not grow with the window size.
/// </summary>
internal sealed class VisualPresentation
{
    private const int DesignWidth = 960;
    private const int DesignHeight = 540;

    private static readonly SKTypeface DisplayFace =
        SKTypeface.FromFamilyName("Segoe UI Variable Display", SKFontStyle.Bold) ?? SKTypeface.Default;
    private static readonly SKTypeface BodyFace =
        SKTypeface.FromFamilyName("Segoe UI", SKFontStyle.Normal) ?? SKTypeface.Default;
    private static readonly SKTypeface BoldFace =
        SKTypeface.FromFamilyName("Segoe UI", SKFontStyle.Bold) ?? SKTypeface.Default;
    private static readonly SKFont EyebrowFont = new(BoldFace, 10.5f);
    private static readonly SKFont TitleFont = new(DisplayFace, 27);
    private static readonly SKFont SmallFont = new(BodyFace, 12);
    private static readonly SKFont TinyFont = new(BoldFace, 8.5f);

    private static readonly float[] RedMatrix =
    {
        0.62f, 0f, 0f, 0f, 0f,
        0f, 0f, 0f, 0f, 0f,
        0f, 0f, 0f, 0f, 0f,
        0f, 0f, 0f, 1f, 0f,
    };

    private static readonly float[] BlueMatrix =
    {
        0f, 0f, 0f, 0f, 0f,
        0f, 0f, 0f, 0f, 0f,
        0f, 0f, 0.62f, 0f, 0f,
        0f, 0f, 0f, 1f, 0f,
    };

    private static readonly SKColorFilter RedFilter = SKColorFilter.CreateColorMatrix(RedMatrix);
    private static readonly SKColorFilter BlueFilter = SKColorFilter.CreateColorMatrix(BlueMatrix);

    // Slight saturation and channel shaping: makes every scene read a little richer without new shader cost.
    private static readonly float[] GradeMatrix =
    {
        1.117f, -0.100f, -0.010f, 0f, 0f,
        -0.030f, 1.040f, -0.010f, 0f, 0f,
        -0.030f, -0.100f, 1.130f, 0f, 0f,
        0f, 0f, 0f, 1f, 0f,
    };
    private static readonly SKColorFilter GradeFilter = SKColorFilter.CreateColorMatrix(GradeMatrix);

    private readonly Random _glitch = new(90210);
    private double _burstStart = 1.0;
    private double _burstEnd;
    private double _nextBurst = 3.0;

    internal static bool EnableTrails = true;
    internal static bool EnableParticles = true;
    internal static bool EnablePush = true;
    internal static bool EnableAberration = true;
    internal static bool EnableBloom = true;

    internal double LastSceneMs;
    internal double LastCompositeMs;
    internal double LastPresentMs;

    private readonly Particle[] _particles = new Particle[220];
    private bool _particlesSeeded;
    private readonly Bokeh[] _bokeh = new Bokeh[24];
    private bool _bokehSeeded;

    private SKBitmap? _trail;
    private SKCanvas? _trailCanvas;
    private SKBitmap? _scene;
    private SKCanvas? _sceneCanvas;
    private SKSurface? _compositeSurface;
    private SKCanvas? _compositeCanvas;
    private SKImage? _compositeImage;
    private SKBitmap? _bloomNear;
    private SKCanvas? _bloomNearCanvas;
    private SKBitmap? _bloomWide;
    private SKCanvas? _bloomWideCanvas;
    private SKBitmap? _overlay;
    private SKBitmap? _grain;

    private static readonly SKSamplingOptions NearestSampling = new(SKFilterMode.Nearest);
    private static readonly SKSamplingOptions SmoothSampling = new(SKFilterMode.Linear);
    private readonly SKPaint _blit = new() { IsAntialias = false };
    private readonly SKPaint _smooth = new() { IsAntialias = false };
    private readonly SKPaint _screen = new() { BlendMode = SKBlendMode.Screen, IsAntialias = false };
    private readonly SKPaint _plusBitmap = new() { BlendMode = SKBlendMode.Plus, IsAntialias = false };
    private readonly SKPaint _graded = new() { IsAntialias = false, ColorFilter = GradeFilter };
    private readonly SKPaint _flat = new() { IsAntialias = false, BlendMode = SKBlendMode.Plus };
    private readonly SKPaint _copy = new() { IsAntialias = false, BlendMode = SKBlendMode.Src };

    public void Render(
        SKCanvas canvas,
        SKImageInfo info,
        VisualShow show,
        VisualFrame frame,
        string title,
        string source,
        bool demo,
        float fps)
    {
        canvas.Clear(new SKColor(2, 3, 8));
        if (info.Width <= 0 || info.Height <= 0) return;
        EnsureBuffers();

        var stage = Stopwatch.StartNew();
        _sceneCanvas!.Clear(new SKColor(3, 4, 10));
        show.Draw(_sceneCanvas, frame);
        LastSceneMs = stage.Elapsed.TotalMilliseconds;
        stage.Restart();

        double clock = frame.Clock;
        if (clock >= _nextBurst)
        {
            _burstStart = clock;
            _burstEnd = clock + 0.28 + _glitch.NextDouble() * 0.42;
            _nextBurst = clock + 4.5 + _glitch.NextDouble() * 4.5;
        }
        bool bursting = clock >= _burstStart && clock <= _burstEnd;
        float intensity = Math.Clamp(
            frame.Pulse * 0.42f + frame.BeatStrength * 0.38f + frame.Treble * 0.16f + frame.KickEnv * 0.12f - 0.12f,
            0f, 1f);
        if (bursting) intensity = MathF.Max(intensity, 0.88f);
        float kick = frame.KickEnv * (0.55f + frame.BeatStrength * 0.45f);

        var whole = SKRect.Create(0, 0, DesignWidth, DesignHeight);
        var compose = _compositeCanvas!;
        compose.Clear(new SKColor(3, 4, 10));

        // Motion trails: the previous composite stays behind the new frame so anything moving smears.
        if (EnableTrails)
        {
            _screen.Color = new SKColor(255, 255, 255, 74);
            compose.DrawBitmap(_trail!, 0, 0, _screen);
        }

        compose.Save();

        // Camera: a slow roll, a beat push-in and a decaying handheld shake.
        float roll = MathF.Sin((float)clock * 0.13f) * 0.32f + ((float)_glitch.NextDouble() - 0.5f) * intensity * 0.8f;
        compose.RotateDegrees(roll, DesignWidth * 0.5f, DesignHeight * 0.5f);
        float shake = 1.2f + intensity * 4.5f + kick * 4.5f;
        compose.Translate(
            ((float)_glitch.NextDouble() * 2f - 1f) * shake,
            ((float)_glitch.NextDouble() * 2f - 1f) * shake * 0.55f);
        float push = EnablePush ? 1f + frame.Pulse * 0.03f + frame.Bass * 0.012f + kick * 0.01f : 1f;
        compose.Translate(DesignWidth * 0.5f, DesignHeight * 0.5f);
        compose.Scale(push);
        compose.Translate(-DesignWidth * 0.5f, -DesignHeight * 0.5f);
        compose.DrawBitmap(_scene!, 0, 0, _graded);

        // Glitch slices: horizontal strips of the scene displaced sideways.
        if (intensity > 0.32f)
        {
            int bands = 1 + (int)(intensity * 5);
            for (int i = 0; i < bands; i++)
            {
                float y = (float)_glitch.NextDouble() * DesignHeight;
                float band = 2f + (float)_glitch.NextDouble() * (6f + intensity * 46f);
                float dx = ((float)_glitch.NextDouble() * 2f - 1f) * (4f + intensity * 80f);
                compose.Save();
                compose.ClipRect(SKRect.Create(0, y, DesignWidth, band));
                compose.Translate(dx, 0);
                compose.DrawBitmap(_scene!, 0, 0, _graded);
                compose.Restore();
            }
        }

        // Beat echo: two scaled ghosts pushing outward from the centre.
        if (kick > 0.2f)
        {
            for (int ghost = 1; ghost <= 1; ghost++)
            {
                compose.Save();
                compose.Translate(DesignWidth * 0.5f, DesignHeight * 0.5f);
                compose.Scale(1f + ghost * (0.012f + kick * 0.02f));
                compose.Translate(-DesignWidth * 0.5f, -DesignHeight * 0.5f);
                _plusBitmap.Color = new SKColor(255, 255, 255, (byte)(kick * 26 / ghost));
                compose.DrawBitmap(_scene!, 0, 0, _plusBitmap);
                compose.Restore();
            }
        }

        compose.Restore(); // camera

        // Beat flash: the theme's own accent colour washing over the frame on every kick.
        if (kick > 0.04f)
        {
            _flat.Color = show.Shown.Accent.WithAlpha((byte)Math.Clamp(kick * 26f, 0f, 255f));
            compose.DrawRect(whole, _flat);
        }

        // Chromatic aberration: always a thin lens fringe, growing into a tear on heavy hits.
        if (EnableAberration)
        {
            float shift = 0.45f + intensity * 6f;
            _plusBitmap.Color = new SKColor(255, 255, 255, 210);
            _plusBitmap.ColorFilter = RedFilter;
            compose.Save();
            compose.Translate(shift, 0);
            compose.DrawBitmap(_scene!, 0, 0, _plusBitmap);
            compose.Restore();
            _plusBitmap.ColorFilter = BlueFilter;
            compose.Save();
            compose.Translate(-shift, 0);
            compose.DrawBitmap(_scene!, 0, 0, _plusBitmap);
            compose.Restore();
            _plusBitmap.ColorFilter = null;
        }

        // Double bloom: a tight halo plus a wide atmospheric wash.
        if (EnableBloom && intensity > 0.16f)
        {
            var nearRect = SKRect.Create(0, 0, _bloomNear!.Width, _bloomNear.Height);
            _bloomNearCanvas!.Clear(SKColors.Transparent);
            _bloomNearCanvas.DrawBitmap(_scene!, whole, nearRect, _blit);
            _screen.Color = new SKColor(255, 255, 255, (byte)(28 + intensity * 52));
            compose.DrawBitmap(_bloomNear, nearRect, whole, _screen);

            if (intensity > 0.4f)
            {
                var wideRect = SKRect.Create(0, 0, _bloomWide!.Width, _bloomWide.Height);
                _bloomWideCanvas!.Clear(SKColors.Transparent);
                _bloomWideCanvas.DrawBitmap(_scene!, whole, wideRect, _blit);
                _screen.Color = new SKColor(255, 255, 255, (byte)(18 + intensity * 34));
                compose.DrawBitmap(_bloomWide, wideRect, whole, _screen);
            }
        }

        if (EnableParticles)
        {
            DrawParticles(compose, frame);
            DrawBokeh(compose, frame);
        }

        compose.DrawBitmap(_overlay!, 0, 0, _blit);

        // Slow CRT sweep.
        float sweepY = (float)(clock * 0.07 % 1.0) * (DesignHeight + 140) - 70;
        using (var sweepShader = SKShader.CreateLinearGradient(
                   new SKPoint(0, sweepY - 64), new SKPoint(0, sweepY + 64),
                   new[] { SKColors.Transparent, new SKColor(120, 220, 255, 15), SKColors.Transparent },
                   null, SKShaderTileMode.Clamp))
        using (var sweep = new SKPaint { Shader = sweepShader, BlendMode = SKBlendMode.Plus })
            compose.DrawRect(0, sweepY - 64, DesignWidth, 128, sweep);

        LastCompositeMs = stage.Elapsed.TotalMilliseconds;
        stage.Restart();

        float scale = MathF.Min(info.Width / (float)DesignWidth, info.Height / (float)DesignHeight);
        float offsetX = (info.Width - DesignWidth * scale) * 0.5f;
        float offsetY = (info.Height - DesignHeight * scale) * 0.5f;

        canvas.Save();
        canvas.Translate(offsetX, offsetY);
        canvas.Scale(scale);
        _compositeImage?.Dispose();
        _compositeImage = _compositeSurface!.Snapshot();
        if (EnableTrails) _trailCanvas!.DrawImage(_compositeImage, 0, 0, NearestSampling, _copy);
        canvas.DrawImage(_compositeImage, whole, SmoothSampling, _smooth);
        DrawHud(canvas, show, frame, title, source, demo, fps);
        canvas.Restore();
        LastPresentMs = stage.Elapsed.TotalMilliseconds;
    }

    private void EnsureBuffers()
    {
        if (_scene is not null) return;

        _scene = new SKBitmap(DesignWidth, DesignHeight, SKColorType.Bgra8888, SKAlphaType.Premul);
        _sceneCanvas = new SKCanvas(_scene);

        _trail = new SKBitmap(DesignWidth, DesignHeight, SKColorType.Bgra8888, SKAlphaType.Premul);
        _trailCanvas = new SKCanvas(_trail);

        if (!_particlesSeeded)
        {
            var seed = new Random(7331);
            for (int i = 0; i < _particles.Length; i++)
            {
                _particles[i] = new Particle
                {
                    X = (float)seed.NextDouble() * DesignWidth,
                    Y = (float)seed.NextDouble() * DesignHeight,
                    Depth = 0.2f + (float)seed.NextDouble() * 0.8f,
                    Speed = 0.3f + (float)seed.NextDouble() * 1.9f,
                    Size = 0.6f + (float)seed.NextDouble() * 2.4f,
                    Hue = (float)seed.NextDouble(),
                    Streak = seed.NextDouble() < 0.35,
                };
            }
            _particlesSeeded = true;
        }

        _compositeSurface = SKSurface.Create(new SKImageInfo(DesignWidth, DesignHeight, SKColorType.Bgra8888, SKAlphaType.Premul));
        _compositeCanvas = _compositeSurface.Canvas;

        _bloomNear = new SKBitmap(DesignWidth / 4, DesignHeight / 4, SKColorType.Bgra8888, SKAlphaType.Premul);
        _bloomNearCanvas = new SKCanvas(_bloomNear);
        _bloomWide = new SKBitmap(DesignWidth / 10, DesignHeight / 10, SKColorType.Bgra8888, SKAlphaType.Premul);
        _bloomWideCanvas = new SKCanvas(_bloomWide);

        _overlay = new SKBitmap(DesignWidth, DesignHeight, SKColorType.Bgra8888, SKAlphaType.Premul);
        using (var overlay = new SKCanvas(_overlay))
        {
            overlay.Clear(SKColors.Transparent);

            using (var scan = new SKPaint { Color = new SKColor(0, 0, 0, 24), IsAntialias = false })
                for (float y = 0; y < DesignHeight; y += 4f) overlay.DrawRect(0, y, DesignWidth, 1f, scan);

            using (var vignette = new SKPaint
                   {
                       Shader = SKShader.CreateRadialGradient(
                           new SKPoint(DesignWidth * 0.5f, DesignHeight * 0.5f), DesignHeight * 0.76f,
                           new[] { new SKColor(0, 0, 0, 0), new SKColor(0, 0, 0, 126) },
                           new[] { 0f, 1f }, SKShaderTileMode.Clamp),
                   })
                overlay.DrawRect(0, 0, DesignWidth, DesignHeight, vignette);

            using (var top = new SKPaint
                   {
                       Shader = SKShader.CreateLinearGradient(
                           new SKPoint(0, 0), new SKPoint(0, 116),
                           new[] { new SKColor(3, 4, 10, 210), new SKColor(3, 4, 10, 0) },
                           new[] { 0f, 1f }, SKShaderTileMode.Clamp),
                   })
                overlay.DrawRect(0, 0, DesignWidth, 116, top);

            using (var bottom = new SKPaint
                   {
                       Shader = SKShader.CreateLinearGradient(
                           new SKPoint(0, DesignHeight), new SKPoint(0, DesignHeight - 180),
                           new[] { new SKColor(3, 4, 10, 232), new SKColor(3, 4, 10, 0) },
                           new[] { 0f, 1f }, SKShaderTileMode.Clamp),
                   })
                overlay.DrawRect(0, DesignHeight - 180, DesignWidth, 180, bottom);
        }

        // Grain is baked into the overlay: a per-frame full-screen shader cost far more than the texture adds.
        _grain = new SKBitmap(128, 128, SKColorType.Bgra8888, SKAlphaType.Premul);
        var noise = new Random(1337);
        for (int y = 0; y < 128; y++)
        {
            for (int x = 0; x < 128; x++)
            {
                byte value = (byte)(noise.Next(96, 210));
                _grain.SetPixel(x, y, new SKColor(value, value, value, (byte)noise.Next(30, 90)));
            }
        }
        using (var grainCanvas = new SKCanvas(_overlay))
        {
            using var grainPaint = new SKPaint { Color = new SKColor(255, 255, 255, 60) };
            for (int y = 0; y < DesignHeight; y += 128)
                for (int x = 0; x < DesignWidth; x += 128)
                    grainCanvas.DrawBitmap(_grain, x, y, grainPaint);
        }
    }

    /// <summary>Parallax dust: bass lifts it, beats brighten it, fast motes draw as streaks.</summary>
    private void DrawParticles(SKCanvas canvas, VisualFrame frame)
    {
        float t = (float)frame.Clock;
        float lift = 10f + frame.Bass * 52f + frame.KickEnv * 26f;
        using var paint = new SKPaint { IsAntialias = true };
        for (int i = 0; i < _particles.Length; i++)
        {
            ref var p = ref _particles[i];
            float travel = (p.Y - t * lift * p.Speed * p.Depth) % (DesignHeight + 70f);
            if (travel < -35f) travel += DesignHeight + 70f;
            float x = p.X + MathF.Sin(t * p.Speed * 0.6f + p.Hue * 6.28f) * 46f * p.Depth;
            x %= DesignWidth + 50f;
            if (x < -24f) x += DesignWidth + 50f;

            byte alpha = (byte)Math.Clamp(10 + 110 * p.Depth * (0.5f + frame.Pulse * 0.5f), 0f, 255f);
            paint.Color = Hue(0.5f + p.Hue * 0.3f, 0.55f, 0.9f, alpha);
            float radius = p.Size * (0.5f + p.Depth * 1.2f);
            canvas.DrawCircle(x, travel, radius, paint);
            if (p.Streak)
            {
                paint.Color = Hue(0.5f + p.Hue * 0.3f, 0.45f, 0.85f, (byte)(alpha * 0.45f));
                canvas.DrawLine(x, travel,
                    x + MathF.Sin(t + p.Hue * 4f) * 16f * p.Depth,
                    travel + (14f + frame.Bass * 20f) * p.Depth, paint);
            }
        }
    }

    private void DrawHud(
        SKCanvas canvas,
        VisualShow show,
        VisualFrame frame,
        string title,
        string source,
        bool demo,
        float fps)
    {
        const float width = DesignWidth;
        const float height = DesignHeight;
        using var paint = new SKPaint { IsAntialias = true };
        SKColor accent = show.Shown.Accent;

        // ---- top left: identity and theme.
        float pulse = frame.Pulse;
        paint.Color = accent.WithAlpha((byte)(170 + pulse * 85));
        canvas.DrawCircle(34, 26, 2.6f + pulse * 1.8f, paint);
        paint.Color = accent.WithAlpha(215);
        canvas.DrawText("DOWNPOUR  /  VISUALS", 44, 30, SKTextAlign.Left, EyebrowFont, paint);

        paint.Color = new SKColor(238, 244, 255, 240);
        canvas.DrawText(title, 28, 64, SKTextAlign.Left, TitleFont, paint);

        using (var rule = new SKPaint
               {
                   IsAntialias = true,
                   Color = accent.WithAlpha(195),
                   StrokeWidth = 2.2f,
                   StrokeCap = SKStrokeCap.Round,
               })
            canvas.DrawLine(29, 76, 76 + frame.Level * 150, 76, rule);

        paint.Color = new SKColor(150, 167, 205, 215);
        canvas.DrawText($"THEME {show.ShownOrdinal:00} / {show.ThemeCount:00}", 28, 94, SKTextAlign.Left, TinyFont, paint);
        paint.Color = new SKColor(255, 255, 255, 30);
        canvas.DrawRect(120, 88, 190, 3, paint);
        paint.Color = accent.WithAlpha(160);
        canvas.DrawRect(120, 88, 190 * show.Progress, 3, paint);

        // ---- top right: source, timing, rhythm.
        paint.Color = demo ? new SKColor(255, 196, 120, 225) : new SKColor(210, 222, 250, 225);
        canvas.DrawText(TrimToWidth(source, 430f, SmallFont), width - 28, 30, SKTextAlign.Right, SmallFont, paint);

        double frameMs = LastSceneMs + LastCompositeMs + LastPresentMs;
        paint.Color = new SKColor(150, 164, 200, 210);
        canvas.DrawText(
            $"{fps:0} fps   ·   {frameMs:0.0} ms   ·   scene {LastSceneMs:0.0}   ·   comp {LastCompositeMs:0.0}",
            width - 28, 50, SKTextAlign.Right, TinyFont, paint);

        paint.Color = new SKColor(140, 158, 200, 200);
        canvas.DrawText(
            $"{frame.Tempo:000} BPM   ·   flux {frame.Flux * 100:00}%   ·   bright {frame.Centroid * 100:00}%   ·   width {frame.StereoWidth * 100:00}%",
            width - 28, 67, SKTextAlign.Right, TinyFont, paint);

        paint.Color = new SKColor(120, 138, 178, 200);
        string mode = demo ? "DEMO TRACK" : "LIVE LOOPBACK";
        string hold = $"{Math.Max(0, (int)MathF.Ceiling(show.Timer))}s";
        string tail = show.Fading && show.NextTitle.Length > 0
            ? $"{mode}   ·   {hold}   ·   next {show.NextTitle}"
            : $"{mode}   ·   {hold} hold";
        canvas.DrawText(tail, width - 28, 84, SKTextAlign.Right, TinyFont, paint);

        if (show.Fading)
        {
            paint.Color = accent.WithAlpha(210);
            canvas.DrawText("CROSSFADING", width - 28, 102, SKTextAlign.Right, TinyFont, paint);
        }

        // ---- bottom left: waveform ribbon.
        float waveX = 30;
        float waveY = height - 104;
        float waveW = 262;
        float waveH = 30;
        paint.Color = accent.WithAlpha(90);
        canvas.DrawText("WAVEFORM", waveX, waveY - 8, SKTextAlign.Left, TinyFont, paint);
        using (var ribbon = new SKPath())
        {
            const int points = 128;
            for (int i = 0; i < points; i++)
            {
                int index = i * (VisualFrame.WaveformPoints - 1) / (points - 1);
                float x = waveX + i / (float)(points - 1) * waveW;
                float y = waveY + waveH * 0.5f - frame.Waveform[index] * waveH * 0.5f;
                if (i == 0) ribbon.MoveTo(x, y);
                else ribbon.LineTo(x, y);
            }
            canvas.DrawPath(ribbon, new SKPaint
            {
                IsAntialias = true,
                Style = SKPaintStyle.Stroke,
                StrokeWidth = 4.4f,
                StrokeCap = SKStrokeCap.Round,
                StrokeJoin = SKStrokeJoin.Round,
                Color = accent.WithAlpha(44),
                BlendMode = SKBlendMode.Plus,
            });
            canvas.DrawPath(ribbon, new SKPaint
            {
                IsAntialias = true,
                Style = SKPaintStyle.Stroke,
                StrokeWidth = 1.3f,
                StrokeCap = SKStrokeCap.Round,
                StrokeJoin = SKStrokeJoin.Round,
                Color = new SKColor(190, 244, 255, 225),
                BlendMode = SKBlendMode.Plus,
            });
        }
        paint.Color = new SKColor(255, 255, 255, 40);
        canvas.DrawLine(waveX, waveY + waveH * 0.5f, waveX + waveW, waveY + waveH * 0.5f, paint);

        // ---- bottom left: transient LEDs.
        float ledY = height - 56;
        DrawLed(canvas, 30, ledY, "KICK", frame.KickEnv, 0.02f, "KICK");
        DrawLed(canvas, 104, ledY, "SNARE", frame.SnareEnv, 0.28f, "SNARE");
        DrawLed(canvas, 186, ledY, "HAT", frame.HatEnv, 0.45f, "HAT");
        DrawLed(canvas, 248, ledY, "BEAT", frame.Pulse, 0.62f, "BEAT");

        paint.Color = new SKColor(130, 143, 176, 190);
        canvas.DrawText("N next theme   ·   P previous", 30, height - 20, SKTextAlign.Left, SmallFont, paint);

        // ---- bottom right: spectrum with peak caps and a faint reflection.
        const int bars = VisualFrame.BandCount;
        const float barWidth = 3.5f;
        const float gap = 1.6f;
        const float maxHeight = 78f;
        float spectrumWidth = bars * (barWidth + gap) - gap;
        float x0 = width - 28 - spectrumWidth;
        float baseY = height - 36;

        paint.Color = accent.WithAlpha(90);
        canvas.DrawText("SPECTRUM  ·  64 BANDS", x0, baseY - maxHeight - 10, SKTextAlign.Left, TinyFont, paint);

        using var level = new SKPaint { IsAntialias = true };
        for (int i = 0; i < bars; i++)
        {
            float value = frame.Bands[i];
            float barHeight = 2 + value * maxHeight;
            float x = x0 + i * (barWidth + gap);
            level.Color = Hue(0.5f - value * 0.32f, 0.8f, 0.6f + value * 0.4f, (byte)(120 + value * 130));
            canvas.DrawRect(x, baseY - barHeight, barWidth, barHeight, level);

            float peak = frame.Peaks[i] * maxHeight;
            level.Color = new SKColor(255, 255, 255, 190);
            canvas.DrawRect(x, baseY - peak - 2.4f, barWidth, 1.8f, level);

            if (value > 0.55f)
            {
                using var glow = SKShader.CreateLinearGradient(
                    new SKPoint(0, baseY), new SKPoint(0, baseY + barHeight * 0.4f),
                    new[] { Hue(0.5f - value * 0.32f, 0.8f, 0.8f, 46), SKColors.Transparent },
                    null, SKShaderTileMode.Clamp);
                using var reflect = new SKPaint { Shader = glow };
                canvas.DrawRect(x, baseY + 2, barWidth, barHeight * 0.4f, reflect);
            }
        }
        paint.Color = new SKColor(255, 255, 255, 34);
        canvas.DrawRect(x0, baseY + 0.5f, spectrumWidth, 1f, paint);

        // Brightness / air readout above the spectrum.
        paint.Color = new SKColor(140, 158, 200, 200);
        canvas.DrawText($"AIR {frame.Air * 100:00}%   ·   SUB {frame.Sub * 100:00}%   ·   FLAT {frame.Flatness * 100:00}%",
            width - 28, baseY - maxHeight - 26, SKTextAlign.Right, TinyFont, paint);

        // Clip warning.
        if (frame.Peak > 0.995f)
        {
            paint.Color = new SKColor(255, 90, 100, 220);
            canvas.DrawText("CLIP", width - 28, 122, SKTextAlign.Right, TinyFont, paint);
        }
    }

    private static string TrimToWidth(string text, float maxWidth, SKFont font)
    {
        if (font.MeasureText(text) <= maxWidth) return text;
        int length = text.Length;
        while (length > 3 && font.MeasureText(text[..length] + "…") > maxWidth) length--;
        return text[..length] + "…";
    }

    private static void DrawLed(
        SKCanvas canvas, float x, float y, string label, float value, float hue, string text)
    {
        var track = SKRect.Create(x, y, 64, 16);
        using (var back = new SKPaint { Color = new SKColor(255, 255, 255, 16), IsAntialias = true })
            canvas.DrawRoundRect(track, 4, 4, back);

        if (value > 0.02f)
        {
            using var fill = new SKPaint
            {
                Color = Hue(hue, 0.75f, 0.95f, (byte)Math.Clamp(60 + value * 195, 0f, 255f)),
                IsAntialias = true,
            };
            canvas.DrawRoundRect(SKRect.Create(x + 1, y + 1, (64 - 2) * Math.Clamp(value, 0f, 1f), 14), 3, 3, fill);
        }
        using var textPaint = new SKPaint
        {
            Color = value > 0.3f ? new SKColor(8, 12, 20, 230) : new SKColor(170, 186, 215, 200),
            IsAntialias = true,
        };
        canvas.DrawText(text, x + 6, y + 11.5f, SKTextAlign.Left, TinyFont, textPaint);
    }

    /// <summary>Out-of-focus foreground discs: cheap, large, and only visible as atmosphere.</summary>
    private void DrawBokeh(SKCanvas canvas, VisualFrame frame)
    {
        if (!_bokehSeeded)
        {
            var seed = new Random(4242);
            for (int i = 0; i < _bokeh.Length; i++)
            {
                _bokeh[i] = new Bokeh
                {
                    X = (float)seed.NextDouble() * DesignWidth,
                    Y = (float)seed.NextDouble() * DesignHeight,
                    R = 8f + (float)seed.NextDouble() * 30f,
                    Phase = (float)seed.NextDouble() * MathF.PI * 2f,
                    Speed = 0.05f + (float)seed.NextDouble() * 0.15f,
                };
            }
            _bokehSeeded = true;
        }

        float t = (float)frame.Clock;
        using var paint = new SKPaint { IsAntialias = true, BlendMode = SKBlendMode.Plus };
        byte alpha = (byte)Math.Clamp(5 + frame.Pulse * 12 + frame.Level * 9, 0f, 255f);
        paint.Color = new SKColor(150, 205, 255, alpha);
        for (int i = 0; i < _bokeh.Length; i++)
        {
            ref var b = ref _bokeh[i];
            float x = b.X + MathF.Sin(t * b.Speed + b.Phase) * 52f;
            float y = b.Y + MathF.Cos(t * b.Speed * 0.8f + b.Phase) * 30f;
            canvas.DrawCircle(x, y, b.R * (1f + frame.Bass * 0.1f), paint);
        }
    }

    private struct Bokeh
    {
        public float X;
        public float Y;
        public float R;
        public float Phase;
        public float Speed;
    }

    private struct Particle
    {
        public float X;
        public float Y;
        public float Depth;
        public float Speed;
        public float Size;
        public float Hue;
        public bool Streak;
    }

    private static SKColor Hue(float hue, float saturation, float value, byte alpha)
    {
        hue %= 1f;
        if (hue < 0) hue += 1f;
        float h = hue * 6f;
        int sector = (int)h;
        float f = h - sector;
        float p = value * (1 - saturation);
        float q = value * (1 - saturation * f);
        float t = value * (1 - saturation * (1 - f));
        (float r, float g, float b) = sector switch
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
}
