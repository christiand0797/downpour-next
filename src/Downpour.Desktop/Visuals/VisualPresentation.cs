using System.Diagnostics;
using SkiaSharp;

namespace Downpour_Desktop.Visuals;

/// <summary>
/// The one renderer for the Visuals tab: theme scene, beat-driven camera work, glitch slices, chromatic aberration,
/// double bloom, particles and the Downpour HUD. The scene is composited at the 960 x 540 design resolution and
/// presented with one smooth blit; the fullscreen window paints that blit and the HUD at native window size.
/// </summary>
internal sealed class VisualPresentation
{
    private const int DesignWidth = 960;
    private const int DesignHeight = 540;

    // The top-centre clock owns a fixed zone. The identity block and the right-hand readouts are trimmed
    // against it, so no track title or source label can run under the numerals at any theme or title length.
    private const float HudMargin = 28f;
    private const float ClockCenterX = DesignWidth * 0.5f;
    private const float ClockCenterY = 54f;
    private const float ClockHalfWidth = 100f;
    private const float ClockPlateTop = 17f;
    private const float ClockPlateHeight = 74f;
    private const float HudGutter = 10f;
    private const float LeftColumnWidth = ClockCenterX - ClockHalfWidth - HudGutter - HudMargin;
    private const float RightColumnWidth = DesignWidth - HudMargin - ClockCenterX - ClockHalfWidth - HudGutter;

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
    private static readonly SKFont ClockFont = new(DisplayFace, 34f);
    private static readonly SKFont ClockSmallFont = new(BodyFace, 11f);
    private static readonly SKFont FlipFont = new(DisplayFace, 19f);
    private static readonly SKFont GlyphFont = new(DisplayFace, 12f);

    /// <summary>Every clock style, in the order the 'C' key cycles them.</summary>
    internal static readonly string[] ClockStyleNames =
    {
        "Digital", "Analog", "Nixie", "Sci-Fi", "Steampunk", "Flip", "Binary", "Matrix",
    };

    private static int _clockStyle;

    /// <summary>The clock style index; the setter keeps a stored preference inside the catalogue.</summary>
    internal static int ClockStyle
    {
        get => _clockStyle;
        set => _clockStyle = Math.Clamp(value, 0, ClockStyleNames.Length - 1);
    }

    internal static void CycleClockStyle() => ClockStyle = (_clockStyle + 1) % ClockStyleNames.Length;

    private static int _clockSecond = -1;
    private static string _clockTime = "00:00:00";
    private static string _clockDate = "";
    private static string _clockDateShort = "";

    /// <summary>
    /// Formats the clock strings once per second instead of once per frame. The show redraws at 60 fps, so
    /// this removes three string allocations and three clock reads from every style on every frame.
    /// </summary>
    private static void UpdateClockText(DateTime now)
    {
        if (now.Second == _clockSecond) return;
        _clockSecond = now.Second;
        _clockTime = now.ToString("HH:mm:ss");
        _clockDate = now.ToString("ddd  dd MMM yyyy");
        _clockDateShort = now.ToString("ddd dd MMM");
    }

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
    private readonly Stopwatch _stage = new();
    private double _burstStart = 1.0;
    private double _burstEnd;
    private double _nextBurst = 3.0;
    private double _haloStart = -10.0;
    private double _haloLast = -10.0;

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
    private readonly VisualCat _cat = new();
    private readonly Spark[] _sparks = new Spark[56];
    private int _sparkCursor;
    private double _lastSpark;
    private double _sparkClock;

    private struct Spark
    {
        public float X, Y, Vx, Vy, Age, Life, Hue;
    }
    private readonly Bokeh[] _bokeh = new Bokeh[24];
    private bool _bokehSeeded;
    private SKBitmap? _bokehSprite;
    private readonly SKPaint _bokehPaint = new() { IsAntialias = true, BlendMode = SKBlendMode.Plus };
    private readonly SKPaint _keyLightPaint = new() { IsAntialias = false, BlendMode = SKBlendMode.Plus };
    private SKShader? _keyLightShader;
    private SKBitmap? _bokehAccentSprite;
    private SKBitmap? _bokehWarmSprite;
    private SKColor _atmosphereAccent;
    private bool _hasAtmosphere;

    private readonly SKPath _wobblePath = new();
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
    private readonly SKPaint _copy = new() { IsAntialias = false, BlendMode = SKBlendMode.Src };
    // Shared stroke paints for the reactive core, so a beat does not allocate a paint per arc, spike and ring.
    private readonly SKPaint _plusGlow = new() { IsAntialias = true, Style = SKPaintStyle.Stroke, BlendMode = SKBlendMode.Plus };
    private readonly SKPaint _plusLine = new() { IsAntialias = true, Style = SKPaintStyle.Stroke, BlendMode = SKBlendMode.Plus };
    private readonly SKPaint _reflection = new() { IsAntialias = false };
    private readonly SKPaint _ledTrack = new() { IsAntialias = true, Color = new SKColor(255, 255, 255, 16) };
    private readonly SKPaint _ledFill = new() { IsAntialias = true };
    private readonly SKPaint _ledText = new() { IsAntialias = true };
    // The track title and the capture source change per theme or track, not per frame; trim them once.
    private string? _titleInput;
    private string _titleShown = "";
    private string? _sourceInput;
    private string _sourceShown = "";

    private static SKColor Rgb(float hue, float saturation, float value, byte alpha = 255)
    {
        hue %= 1f;
        if (hue < 0) hue += 1f;
        float h = hue * 6f;
        int sector = (int)h;
        float f = h - sector;
        float pp = value * (1 - saturation);
        float q = value * (1 - saturation * f);
        float t = value * (1 - saturation * (1 - f));
        (float r, float g, float b) = (sector % 6) switch
        {
            0 => (value, t, pp),
            1 => (q, value, pp),
            2 => (pp, value, t),
            3 => (pp, q, value),
            4 => (t, pp, value),
            _ => (value, pp, q),
        };
        return new SKColor((byte)(r * 255), (byte)(g * 255), (byte)(b * 255), alpha);
    }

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

        _stage.Restart();
        _sceneCanvas!.Clear(new SKColor(3, 4, 10));
        show.Draw(_sceneCanvas, frame);
        LastSceneMs = _stage.Elapsed.TotalMilliseconds;
        _stage.Restart();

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

        // Per-theme motion signature: a deterministic seed from the theme name so each of the 100 themes
        // moves, smears and glitches a little differently without any per-theme code.
        uint themeSeed = 0;
        foreach (char c in show.Shown.Name) themeSeed = themeSeed * 31u + (uint)c;
        float rollAmp = 0.24f + 0.16f * ((themeSeed % 7u) / 6f);
        float shakeMul = 0.85f + 0.30f * (((themeSeed >> 3) % 5u) / 4f);
        float pushMul = 0.85f + 0.30f * (((themeSeed >> 7) % 9u) / 8f);
        byte trailAlpha = (byte)(58 + (themeSeed % 40u));
        float glitchThreshold = 0.26f + 0.12f * (((themeSeed >> 11) % 4u) / 3f);

        // Motion trails: the previous composite stays behind the new frame so anything moving smears.
        if (EnableTrails)
        {
            _screen.Color = new SKColor(255, 255, 255, trailAlpha);
            compose.DrawBitmap(_trail!, whole, _screen);
        }
        compose.Save();

        // Camera: a slow roll, a beat push-in and a decaying handheld shake. Amplitudes are
        // per-theme so each scene breathes with its own rhythm.
        float roll = MathF.Sin((float)clock * 0.13f) * rollAmp + ((float)_glitch.NextDouble() - 0.5f) * intensity * 0.8f;
        if (roll != 0f) compose.RotateDegrees(roll, DesignWidth * 0.5f, DesignHeight * 0.5f);
        float shake = (1.2f + intensity * 4.5f + kick * 4.5f) * shakeMul;
        if (shake > 0f)
            compose.Translate(
                ((float)_glitch.NextDouble() * 2f - 1f) * shake,
                ((float)_glitch.NextDouble() * 2f - 1f) * shake * 0.55f);
        float push = !EnablePush ? 1f : 1f + (frame.Pulse * 0.03f + frame.Bass * 0.012f + kick * 0.01f) * pushMul;
        compose.Translate(DesignWidth * 0.5f, DesignHeight * 0.5f);
        compose.Scale(push);
        compose.Translate(-DesignWidth * 0.5f, -DesignHeight * 0.5f);
        compose.DrawBitmap(_scene!, whole, _graded);

        // Glitch slices: horizontal strips of the scene displaced sideways.
        if (intensity > glitchThreshold)
        {
            int bands = 1 + (int)(intensity * 5);
            for (int i = 0; i < bands; i++)
            {
                float y = (float)_glitch.NextDouble() * DesignHeight;
                float band = 2f + (float)_glitch.NextDouble() * (6f + intensity * 46f);
                float glitchWidth = DesignWidth * (0.28f + (float)_glitch.NextDouble() * 0.5f);
                float glitchX = (float)_glitch.NextDouble() * (DesignWidth - glitchWidth);
                float dx = ((float)_glitch.NextDouble() * 2f - 1f) * (4f + intensity * 80f);
                compose.Save();
                compose.ClipRect(SKRect.Create(glitchX, y, glitchWidth, band));
                compose.Translate(dx, 0);
                compose.DrawBitmap(_scene!, whole, _graded);
                compose.Restore();
            }
        }

        // Chromatic aberration: a lens fringe on the frame edges, not two full-screen copies. It is drawn
        // inside the camera transform with narrow source/destination strips, so the fringe follows the same
        // roll, shake and push as the scene instead of floating over an untransformed copy. The old full-frame
        // version cost ~10 ms at 960 x 540; this stays around 1 ms and widens briefly on heavy hits.
        // During a glitch burst the displaced slices are the effect; holding the fringe would leave an
        // un-glitched copy at the edges, so the fringe yields to the slices instead.
        if (EnableAberration && intensity <= 0.32f)
        {
            float shift = 2.5f + intensity * 13f;
            float band = 14f + intensity * 10f;
            _plusBitmap.Color = new SKColor(255, 255, 255, 235);

            _plusBitmap.ColorFilter = RedFilter;
            compose.DrawBitmap(_scene!,
                SKRect.Create(0, 0, band, DesignHeight),
                SKRect.Create(shift, 0, band, DesignHeight), _plusBitmap);

            _plusBitmap.ColorFilter = BlueFilter;
            compose.DrawBitmap(_scene!,
                SKRect.Create(DesignWidth - band, 0, band, DesignHeight),
                SKRect.Create(DesignWidth - band - shift, 0, band, DesignHeight), _plusBitmap);
            _plusBitmap.ColorFilter = null;
        }

        compose.Restore(); // camera
        // Double bloom: a tight halo plus a wide atmospheric wash at fixed strengths, so the frame never
        // brightens and dims with the beat. The strength fades in with the track level (never a beat gate, so
        // starting playback cannot step the whole frame brighter), and the wide pass is reduced from the small
        // halo instead of rescanning the full scene.
        float bloom = Math.Clamp((frame.Level - 0.02f) / 0.06f, 0f, 1f);
        if (EnableBloom && bloom > 0f)
        {
            var nearRect = SKRect.Create(0, 0, _bloomNear!.Width, _bloomNear.Height);
            _bloomNearCanvas!.Clear(SKColors.Transparent);
            _bloomNearCanvas.DrawBitmap(_scene!, whole, nearRect, _blit);
            _screen.Color = new SKColor(255, 255, 255, (byte)(26 * bloom));
            compose.DrawBitmap(_bloomNear, nearRect, whole, _screen);

            var wideRect = SKRect.Create(0, 0, _bloomWide!.Width, _bloomWide.Height);
            _bloomWideCanvas!.Clear(SKColors.Transparent);
            _bloomWideCanvas.DrawBitmap(_bloomNear, nearRect, wideRect, _blit);
            _screen.Color = new SKColor(255, 255, 255, (byte)(14 * bloom));
            compose.DrawBitmap(_bloomWide, wideRect, whole, _screen);
        }
        // Reactive core: replaces the old plain expanding ring with an instrument that grows, rotates
        // and evolves across the beat fade. It stays photosafe (low alpha, thin strokes, monotonic
        // fade, no whole-frame flash) and uses the current theme's accent so every theme reads
        // differently.
        if (frame.Kick && clock - _haloLast >= 0.30)
        {
            _haloStart = clock;
            _haloLast = clock;
        }

        float haloAge = (float)(clock - _haloStart);
        if (haloAge >= 0f && haloAge <= 1.3f)
        {
            float u = haloAge / 1.3f;
            float fade = (1f - u) * (1f - u);
            float bass = Math.Clamp(frame.Bass, 0f, 1f);
            float kickEnv = Math.Clamp(frame.KickEnv, 0f, 1f);
            float pulse = Math.Clamp(frame.Pulse, 0f, 1f);
            float energy = Math.Clamp(bass * 0.55f + pulse * 0.25f + frame.Level * 0.2f, 0f, 1f);
            SKColor accent = show.Shown.Accent;
            float cx = DesignWidth * 0.5f;
            float cy = DesignHeight * 0.5f;
            float baseR = 80f + bass * 24f + kickEnv * 18f;

            // Three counter-rotating gyro arcs that grow and tilt as the beat fades.
            for (int ring = 0; ring < 3; ring++)
            {
                float radius = baseR * (1.0f + ring * 0.22f) + u * 18f * (ring + 1);
                var rect = SKRect.Create(cx - radius, cy - radius * (0.5f + ring * 0.08f), radius * 2f, radius * (1f + ring * 0.16f));
                var lineColour = ring == 1
                    ? new SKColor(255, 104, 222, (byte)(fade * 90))
                    : new SKColor(86, 232, 255, (byte)(fade * 90));
                compose.Save();
                compose.RotateDegrees(MathF.Sin((float)clock * (0.15f + ring * 0.04f) + ring * 1.6f) * 16f + u * 24f * (ring % 2 == 0 ? 1 : -1), cx, cy);
                compose.RotateDegrees((float)clock * (ring == 1 ? -10f : 8f) + ring * 61f, cx, cy);
                for (int segment = 0; segment < 3; segment++)
                {
                    float start = segment * 120f + (float)clock * (ring == 1 ? -30f : 24f) + u * 40f;
                    float sweep = 60f - ring * 6f + bass * 10f;
                    _plusGlow.StrokeWidth = 6f + ring * 1.5f;
                    _plusGlow.Color = lineColour.WithAlpha((byte)(lineColour.Alpha / 3));
                    compose.DrawArc(rect, start, sweep, false, _plusGlow);
                    _plusLine.StrokeWidth = 1.2f + ring * 0.3f;
                    _plusLine.Color = lineColour;
                    compose.DrawArc(rect, start, sweep, false, _plusLine);
                }
                compose.Restore();
            }

            // Evolving wobble ring that grows outward and fades.
            float wobbleR = baseR * (0.95f + u * 1.6f);
            _wobblePath.Reset();
            {
                const int segments = 96;
                for (int i = 0; i <= segments; i++)
                {
                    float a = i / (float)segments * MathF.PI * 2f;
                    float r = wobbleR + MathF.Sin(a * 5f + (float)clock * 1.3f) * (6f + bass * 14f)
                              + MathF.Sin(a * 9f - (float)clock * 0.9f) * 3f;
                    float x = cx + MathF.Cos(a) * r;
                    float y = cy + MathF.Sin(a) * r;
                    if (i == 0) _wobblePath.MoveTo(x, y);
                    else _wobblePath.LineTo(x, y);
                }
                _wobblePath.Close();
                _plusGlow.StrokeWidth = 4f + u * 4f;
                _plusGlow.Color = accent.WithAlpha((byte)(fade * 28));
                compose.DrawPath(_wobblePath, _plusGlow);
                _plusLine.StrokeWidth = 1f + u * 0.8f;
                _plusLine.Color = accent.WithAlpha((byte)(fade * 62));
                compose.DrawPath(_wobblePath, _plusLine);
            }

            // Spectrum spikes that rise and fall with the beat.
            for (int i = 0; i < VisualFrame.BandCount; i += 6)
            {
                float a = i / (float)VisualFrame.BandCount * MathF.PI * 2f - MathF.PI / 2f;
                float band = frame.Bands[i];
                float r0 = baseR * 1.55f;
                float r1 = r0 + 6f + band * (24f + u * 12f) + bass * 6f;
                var start = new SKPoint(cx + MathF.Cos(a) * r0, cy + MathF.Sin(a) * r0);
                var end = new SKPoint(cx + MathF.Cos(a) * r1, cy + MathF.Sin(a) * r1);
                var col = Rgb(0.50f + i / (float)VisualFrame.BandCount * 0.34f, 0.78f, 0.98f, (byte)(fade * (40 + band * 90)));
                _plusGlow.StrokeWidth = 3f;
                _plusGlow.Color = col.WithAlpha((byte)(col.Alpha / 3));
                compose.DrawLine(start, end, _plusGlow);
                _plusLine.StrokeWidth = 1f;
                _plusLine.Color = col;
                compose.DrawLine(start, end, _plusLine);
            }
        }

        // A constant key light and a short anamorphic streak on strong low-end hits. Both are element-level
        // atmosphere: the key light never follows the beat, and the streak is thin, dim and brief.
        EnsureAtmosphere(show.Shown.Accent);
        DrawKeyLight(compose);
        DrawLensStreak(compose, frame, show.Shown.Accent);

        if (EnableParticles)
        {
            DrawParticles(compose, frame);
            DrawBokeh(compose, frame);
        }

        DrawSparks(compose, frame, show.Shown.Accent);

        compose.DrawBitmap(_overlay!, whole, _blit);

        // Kuro listens along from the corner. He is drawn in design space after the vignette so he stays readable,
        // and everything he does is small, slow and element-level.
        _cat.Draw(compose, frame, DesignWidth, DesignHeight, show.Shown.Accent);

        // Slow CRT sweep.
        float sweepY = (float)(clock * 0.07 % 1.0) * (DesignHeight + 140) - 70;
        using (var sweepShader = SKShader.CreateLinearGradient(
                   new SKPoint(0, sweepY - 64), new SKPoint(0, sweepY + 64),
                   new[] { SKColors.Transparent, new SKColor(120, 220, 255, 15), SKColors.Transparent },
                   null, SKShaderTileMode.Clamp))
        using (var sweep = new SKPaint { Shader = sweepShader, BlendMode = SKBlendMode.Plus })
            compose.DrawRect(0, sweepY - 64, DesignWidth, 128, sweep);

        LastCompositeMs = _stage.Elapsed.TotalMilliseconds;
        _stage.Restart();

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
        LastPresentMs = _stage.Elapsed.TotalMilliseconds;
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

        // A soft-edged lens disc rather than a flat translucent circle. Two tinted copies are baked per theme
        // and reused by every theme, so the atmosphere reads as depth of field instead of dirt on the glass.
        _bokehSprite = new SKBitmap(96, 96, SKColorType.Bgra8888, SKAlphaType.Premul);
        using (var bokehCanvas = new SKCanvas(_bokehSprite))
        {
            bokehCanvas.Clear(SKColors.Transparent);
            using var shader = SKShader.CreateRadialGradient(
                new SKPoint(48, 48), 47f,
                new[]
                {
                    new SKColor(255, 255, 255, 64),
                    new SKColor(255, 255, 255, 150),
                    new SKColor(255, 255, 255, 190),
                    new SKColor(255, 255, 255, 0),
                },
                new[] { 0f, 0.52f, 0.86f, 1f }, SKShaderTileMode.Clamp);
            using var paint = new SKPaint { Shader = shader, IsAntialias = true };
            bokehCanvas.DrawCircle(48, 48, 47, paint);
        }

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
            x += (frame.LevelLeft - frame.LevelRight) * 12f * (0.4f + p.Depth * 0.6f);
            float wrap = DesignWidth + 50f;
            x = (x % wrap + wrap) % wrap;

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

    /// <summary>
    /// A short anamorphic streak on strong low-end hits. It is element-level, thin and dim: the frame's overall
    /// exposure does not step, but every theme gains a little lens character on the beat.
    /// </summary>
    private void DrawLensStreak(SKCanvas canvas, VisualFrame frame, SKColor accent)
    {
        float energy = Math.Clamp(frame.KickEnv * 0.9f + frame.Treble * 0.35f + frame.Air * 0.12f, 0f, 1f);
        if (energy < 0.42f) return;

        float y = DesignHeight * 0.48f + MathF.Sin((float)frame.Clock * 0.9f) * 3f;
        float half = 100f + DesignWidth * 0.12f * energy;
        byte alpha = (byte)(4f + energy * 22f);
        using var shader = SKShader.CreateLinearGradient(
            new SKPoint(DesignWidth * 0.5f - half, y), new SKPoint(DesignWidth * 0.5f + half, y),
            new[]
            {
                SKColors.Transparent,
                accent.WithAlpha((byte)(alpha * 0.42f)),
                accent.WithAlpha(alpha),
                accent.WithAlpha((byte)(alpha * 0.42f)),
                SKColors.Transparent,
            },
            new[] { 0f, 0.22f, 0.5f, 0.78f, 1f }, SKShaderTileMode.Clamp);
        using var paint = new SKPaint { Shader = shader, BlendMode = SKBlendMode.Plus, IsAntialias = true };
        canvas.DrawRect(DesignWidth * 0.5f - half, y - 1.2f, half * 2f, 2.4f, paint);

        paint.Color = accent.WithAlpha((byte)(alpha * 0.35f));
        canvas.DrawRect(DesignWidth * 0.5f - half * 0.72f, y + 4.5f, half * 1.44f, 1f, paint);
    }

    /// <summary>
    /// Rebuild the cached theme resources: a constant top key-light gradient and two tinted copies of the soft
    /// bokeh mask. The renderer changes theme only every 42 seconds, so this is not a per-frame allocation.
    /// </summary>
    private void EnsureAtmosphere(SKColor accent)
    {
        if (_hasAtmosphere && accent == _atmosphereAccent) return;

        _keyLightPaint.Shader = null;
        _keyLightShader?.Dispose();
        _bokehAccentSprite?.Dispose();
        _bokehWarmSprite?.Dispose();

        _keyLightShader = SKShader.CreateRadialGradient(
            new SKPoint(DesignWidth * 0.5f, -DesignHeight * 0.28f), DesignHeight * 1.18f,
            new[] { accent.WithAlpha(12), accent.WithAlpha(0) },
            new[] { 0f, 1f }, SKShaderTileMode.Clamp);
        _keyLightPaint.Shader = _keyLightShader;
        _bokehAccentSprite = TintBokehSprite(accent);
        _bokehWarmSprite = TintBokehSprite(Mix(accent, new SKColor(255, 190, 125), 0.32f));
        _atmosphereAccent = accent;
        _hasAtmosphere = true;
    }

    /// <summary>Bake the theme tint into a copy of the soft bokeh mask once per theme, not per disc per frame.</summary>
    private SKBitmap TintBokehSprite(SKColor color)
    {
        var tinted = new SKBitmap(96, 96, SKColorType.Bgra8888, SKAlphaType.Premul);
        using var canvas = new SKCanvas(tinted);
        canvas.Clear(SKColors.Transparent);
        if (_bokehSprite is null) return tinted;
        using var filter = SKColorFilter.CreateBlendMode(color.WithAlpha(255), SKBlendMode.SrcIn);
        using var paint = new SKPaint { ColorFilter = filter };
        canvas.DrawBitmap(_bokehSprite, 0, 0, paint);
        return tinted;
    }

    /// <summary>
    /// A constant, very low-alpha top key light shared by every scene. It gives the frame a consistent light
    /// direction without following the beat and without changing the scene's own palette.
    /// </summary>
    private void DrawKeyLight(SKCanvas canvas)
    {
        if (_keyLightPaint.Shader is null) return;
        canvas.DrawRect(0, 0, DesignWidth, DesignHeight, _keyLightPaint);
    }

    private void DrawSparks(SKCanvas canvas, VisualFrame frame, SKColor accent)
    {
        double now = frame.Clock;
        float dt = _sparkClock <= 0d ? 1f / 60f : (float)Math.Clamp(now - _sparkClock, 0.0, 0.1);
        _sparkClock = now;

        if (frame.Kick && now - _lastSpark >= 0.5)
        {
            _lastSpark = now;
            for (int i = 0; i < 12; i++)
            {
                ref var spark = ref _sparks[_sparkCursor];
                _sparkCursor = (_sparkCursor + 1) % _sparks.Length;
                spark.X = (float)_glitch.NextDouble() * DesignWidth;
                spark.Y = DesignHeight * (0.22f + (float)_glitch.NextDouble() * 0.62f);
                float angle = (float)(_glitch.NextDouble() * Math.PI * 2);
                float speed = 24f + (float)_glitch.NextDouble() * 96f;
                spark.Vx = MathF.Cos(angle) * speed;
                spark.Vy = MathF.Sin(angle) * speed - 34f;
                spark.Age = 0f;
                spark.Life = 0.55f + (float)_glitch.NextDouble() * 0.75f;
                spark.Hue = 0.5f + (float)_glitch.NextDouble() * 0.4f;
            }
        }

        using var paint = new SKPaint
        {
            IsAntialias = true,
            StrokeWidth = 1.4f,
            StrokeCap = SKStrokeCap.Round,
            BlendMode = SKBlendMode.Plus,
        };
        for (int i = 0; i < _sparks.Length; i++)
        {
            ref var spark = ref _sparks[i];
            if (spark.Life <= 0f) continue;
            spark.Age += dt;
            if (spark.Age >= spark.Life)
            {
                spark.Life = 0f;
                continue;
            }
            spark.X += spark.Vx * dt;
            spark.Y += spark.Vy * dt;
            spark.Vy += 42f * dt;
            float t = spark.Age / spark.Life;
            paint.Color = Mix(accent, Hue(spark.Hue, 0.5f, 1f, 255), 0.55f).WithAlpha((byte)((1f - t) * 165f));
            canvas.DrawLine(spark.X, spark.Y, spark.X - spark.Vx * 0.025f, spark.Y - spark.Vy * 0.025f, paint);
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

        // Thin corner brackets give the frame a finished viewfinder edge without adding a full-frame border.
        using (var bracket = new SKPaint
               {
                   IsAntialias = true,
                   Style = SKPaintStyle.Stroke,
                   StrokeWidth = 1.4f,
                   StrokeCap = SKStrokeCap.Round,
                   Color = accent.WithAlpha(86),
               })
        {
            const float margin = 13f;
            const float length = 22f;
            canvas.DrawLine(margin, margin, margin + length, margin, bracket);
            canvas.DrawLine(margin, margin, margin, margin + length, bracket);
            canvas.DrawLine(width - margin, margin, width - margin - length, margin, bracket);
            canvas.DrawLine(width - margin, margin, width - margin, margin + length, bracket);
            canvas.DrawLine(margin, height - margin, margin + length, height - margin, bracket);
            canvas.DrawLine(margin, height - margin, margin, height - margin - length, bracket);
            canvas.DrawLine(width - margin, height - margin, width - margin - length, height - margin, bracket);
            canvas.DrawLine(width - margin, height - margin, width - margin, height - margin - length, bracket);
        }

        // ---- top left: identity and theme.
        float pulse = frame.Pulse;
        paint.Color = accent.WithAlpha((byte)(170 + pulse * 85));
        canvas.DrawCircle(34, 26, 2.6f + pulse * 1.8f, paint);
        paint.Color = accent.WithAlpha(215);
        canvas.DrawText("DOWNPOUR  /  VISUALS", 44, 30, SKTextAlign.Left, EyebrowFont, paint);

        paint.Color = new SKColor(238, 244, 255, 240);
        canvas.DrawText(TrimTitle(title), HudMargin, 64, SKTextAlign.Left, TitleFont, paint);

        // Easily viewable clock: large, high-contrast, centred in its own reserved zone so it reads at a
        // glance in any theme and no HUD text can run under the numerals.
        DrawClock(canvas, accent, DateTime.Now);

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
        canvas.DrawText(TrimSource(source), width - HudMargin, 30, SKTextAlign.Right, SmallFont, paint);

        double frameMs = LastSceneMs + LastCompositeMs + LastPresentMs;
        paint.Color = new SKColor(150, 164, 200, 210);
        canvas.DrawText(
            TrimToWidth(
                $"{fps:0} fps   ·   {frameMs:0.0} ms   ·   scene {LastSceneMs:0.0}   ·   comp {LastCompositeMs:0.0}",
                RightColumnWidth, TinyFont),
            width - HudMargin, 50, SKTextAlign.Right, TinyFont, paint);

        paint.Color = new SKColor(140, 158, 200, 200);
        canvas.DrawText(
            TrimToWidth(
                $"{frame.Tempo:000} BPM   ·   flux {frame.Flux * 100:00}%   ·   bright {frame.Centroid * 100:00}%   ·   width {frame.StereoWidth * 100:00}%",
                RightColumnWidth, TinyFont),
            width - HudMargin, 67, SKTextAlign.Right, TinyFont, paint);

        paint.Color = new SKColor(120, 138, 178, 200);
        string mode = demo ? "DEMO TRACK" : "LIVE LOOPBACK";
        string hold = $"{Math.Max(0, (int)MathF.Ceiling(show.Timer))}s";
        string tail = show.Fading && show.NextTitle.Length > 0
            ? $"{mode}   ·   {hold}   ·   next {show.NextTitle}"
            : $"{mode}   ·   {hold} hold";
        canvas.DrawText(TrimToWidth(tail, RightColumnWidth, TinyFont), width - HudMargin, 84, SKTextAlign.Right, TinyFont, paint);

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
        using (var area = new SKPath())
        {
            area.MoveTo(waveX, waveY + waveH * 0.5f);
            const int points = 128;
            for (int i = 0; i < points; i++)
            {
                int index = i * (VisualFrame.WaveformPoints - 1) / (points - 1);
                area.LineTo(
                    waveX + i / (float)(points - 1) * waveW,
                    waveY + waveH * 0.5f - frame.Waveform[index] * waveH * 0.5f);
            }
            area.LineTo(waveX + waveW, waveY + waveH * 0.5f);
            area.Close();
            using var areaPaint = new SKPaint
            {
                IsAntialias = true,
                Style = SKPaintStyle.Fill,
                BlendMode = SKBlendMode.Plus,
                Color = accent.WithAlpha(18),
            };
            canvas.DrawPath(area, areaPaint);
        }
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
        canvas.DrawText($"N next theme   ·   P previous   ·   C clock · {ClockStyleNames[ClockStyle]}", 30, height - 20, SKTextAlign.Left, SmallFont, paint);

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
            SKColor spectral = Hue(0.5f - value * 0.32f, 0.8f, 0.6f + value * 0.4f, 255);
            level.Color = spectral.WithAlpha((byte)(120 + value * 130));
            canvas.DrawRect(x, baseY - barHeight, barWidth, barHeight, level);

            float peak = frame.Peaks[i] * maxHeight;
            level.Color = new SKColor(255, 255, 255, 190);
            canvas.DrawRect(x, baseY - peak - 2.4f, barWidth, 1.8f, level);

            if (value > 0.55f)
            {
                // Two falling steps read the same as the old per-bar gradient but allocate no shader each frame.
                float depth = barHeight * 0.4f;
                _reflection.Color = spectral.WithAlpha(18);
                canvas.DrawRect(x, baseY + 2, barWidth, depth, _reflection);
                _reflection.Color = spectral.WithAlpha(7);
                canvas.DrawRect(x, baseY + 2 + depth * 0.45f, barWidth, depth * 0.55f, _reflection);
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

    /// <summary>
    /// Trims the track title once per title. Measuring a long title character by character on every frame
    /// allocates a substring per step; the title only changes when the theme or track changes.
    /// </summary>
    private string TrimTitle(string text)
    {
        if (ReferenceEquals(_titleInput, text)) return _titleShown;
        _titleInput = text;
        _titleShown = TrimToWidth(text, LeftColumnWidth, TitleFont);
        return _titleShown;
    }

    /// <summary>Trims the capture source label once per label, for the same reason as the title.</summary>
    private string TrimSource(string text)
    {
        if (ReferenceEquals(_sourceInput, text)) return _sourceShown;
        _sourceInput = text;
        _sourceShown = TrimToWidth(text, RightColumnWidth, SmallFont);
        return _sourceShown;
    }

    /// <summary>
    /// An easily viewable clock drawn in design space inside its own reserved zone. Eight styles cycle with
    /// the 'C' key; the HUD trims the track title and the right-hand readouts to the space beside it, so no
    /// text can run under the numerals. High contrast, constant plate alpha, no whole-frame flash.
    /// </summary>
    private static void DrawClock(SKCanvas canvas, SKColor accent, DateTime now)
    {
        UpdateClockText(now);
        DrawClockPlate(canvas, accent);
        switch (ClockStyle)
        {
            case 1: DrawClockAnalog(canvas, ClockCenterX, ClockCenterY, accent, now); break;
            case 2: DrawClockNixie(canvas, ClockCenterX, ClockCenterY, accent, now); break;
            case 3: DrawClockSciFi(canvas, ClockCenterX, ClockCenterY, accent, now); break;
            case 4: DrawClockSteampunk(canvas, ClockCenterX, ClockCenterY, accent, now); break;
            case 5: DrawClockFlip(canvas, ClockCenterX, ClockCenterY, accent, now); break;
            case 6: DrawClockBinary(canvas, ClockCenterX, ClockCenterY, accent, now); break;
            case 7: DrawClockMatrix(canvas, ClockCenterX, ClockCenterY, accent, now); break;
            default: DrawClockDigital(canvas, ClockCenterX, ClockCenterY, accent, now); break;
        }
    }

    /// <summary>
    /// The clock's constant backing plate. It never follows the beat and never changes alpha, so the numerals
    /// stay legible over a bright theme without any whole-frame flash.
    /// </summary>
    private static void DrawClockPlate(SKCanvas canvas, SKColor accent)
    {
        var plate = SKRect.Create(
            ClockCenterX - ClockHalfWidth - 8f, ClockPlateTop,
            (ClockHalfWidth + 8f) * 2f, ClockPlateHeight);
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

    private static void DrawClockDigital(SKCanvas canvas, float cx, float cy, SKColor accent, DateTime now)
    {
        string text = _clockTime;
        using (var glow = new SKPaint { IsAntialias = true, Style = SKPaintStyle.Fill, Color = accent.WithAlpha(40) })
            canvas.DrawText(text, cx, cy + 12, SKTextAlign.Center, ClockFont, glow);
        using (var paint = new SKPaint { IsAntialias = true, Color = new SKColor(238, 244, 255, 245) })
            canvas.DrawText(text, cx, cy + 12, SKTextAlign.Center, ClockFont, paint);
        using (var small = new SKPaint { IsAntialias = true, Color = new SKColor(150, 167, 205, 200) })
            canvas.DrawText(_clockDate, cx, cy + 26, SKTextAlign.Center, ClockSmallFont, small);
    }

    private static void DrawClockAnalog(SKCanvas canvas, float cx, float cy, SKColor accent, DateTime now)
    {
        const float r = 29f;
        using (var face = new SKPaint { IsAntialias = true, Style = SKPaintStyle.Stroke, StrokeWidth = 1.6f, Color = accent.WithAlpha(180) })
            canvas.DrawCircle(cx, cy, r, face);
        using (var fill = new SKPaint { IsAntialias = true, Style = SKPaintStyle.Fill, Color = new SKColor(3, 4, 10, 180) })
            canvas.DrawCircle(cx, cy, r - 1.6f, fill);
        // ticks
        using (var tick = new SKPaint { IsAntialias = true, Style = SKPaintStyle.Stroke, StrokeWidth = 1.2f, Color = new SKColor(200, 210, 240, 180), StrokeCap = SKStrokeCap.Round })
        {
            for (int i = 0; i < 12; i++)
            {
                float a = i / 12f * MathF.PI * 2f - MathF.PI / 2f;
                float inner = i % 3 == 0 ? r - 5f : r - 3f;
                canvas.DrawLine(cx + MathF.Cos(a) * inner, cy + MathF.Sin(a) * inner,
                    cx + MathF.Cos(a) * (r - 1f), cy + MathF.Sin(a) * (r - 1f), tick);
            }
        }
        float sec = now.Second + now.Millisecond / 1000f;
        float min = now.Minute + sec / 60f;
        float hr = (now.Hour % 12) + min / 60f;
        DrawHand(canvas, cx, cy, hr / 12f * MathF.PI * 2f - MathF.PI / 2f, r * 0.5f, 2.4f, new SKColor(238, 244, 255, 230));
        DrawHand(canvas, cx, cy, min / 60f * MathF.PI * 2f - MathF.PI / 2f, r * 0.72f, 1.6f, accent.WithAlpha(220));
        DrawHand(canvas, cx, cy, sec / 60f * MathF.PI * 2f - MathF.PI / 2f, r * 0.85f, 1f, new SKColor(255, 120, 140, 220));
        using (var dot = new SKPaint { IsAntialias = true, Style = SKPaintStyle.Fill, Color = accent.WithAlpha(230) })
            canvas.DrawCircle(cx, cy, 2.2f, dot);
    }

    private static void DrawHand(SKCanvas canvas, float cx, float cy, float angle, float length, float width, SKColor color)
    {
        using var paint = new SKPaint { IsAntialias = true, Style = SKPaintStyle.Stroke, StrokeWidth = width, StrokeCap = SKStrokeCap.Round, Color = color };
        canvas.DrawLine(cx, cy, cx + MathF.Cos(angle) * length, cy + MathF.Sin(angle) * length, paint);
    }

    private static void DrawClockNixie(SKCanvas canvas, float cx, float cy, SKColor accent, DateTime now)
    {
        string text = _clockTime;
        float x = cx - 6 * 9f;
        using (var glow = new SKPaint { IsAntialias = true, Color = new SKColor(255, 150, 60, 90), MaskFilter = SKMaskFilter.CreateBlur(SKBlurStyle.Normal, 6f) })
        using (var paint = new SKPaint { IsAntialias = true, Color = new SKColor(255, 170, 70, 245) })
        {
            for (int i = 0; i < text.Length; i++)
            {
                char c = text[i];
                if (c == ':')
                {
                    using (var dots = new SKPaint { IsAntialias = true, Color = new SKColor(255, 176, 84, 220) })
                    {
                        canvas.DrawCircle(x + 3f, cy - 4f, 1.5f, dots);
                        canvas.DrawCircle(x + 3f, cy + 6f, 1.5f, dots);
                    }
                    x += 6f;
                    continue;
                }
                // tube backing
                using (var back = new SKPaint { IsAntialias = true, Style = SKPaintStyle.Fill, Color = new SKColor(40, 22, 10, 200) })
                    canvas.DrawRoundRect(SKRect.Create(x, cy - 16, 16, 24), 3, 3, back);
                canvas.DrawText(c.ToString(), x + 8, cy + 2, SKTextAlign.Center, ClockFont, glow);
                canvas.DrawText(c.ToString(), x + 8, cy + 2, SKTextAlign.Center, ClockFont, paint);
                x += 16f;
            }
        }
        using (var small = new SKPaint { IsAntialias = true, Color = new SKColor(255, 150, 60, 160) })
            canvas.DrawText("NIXIE", cx, cy + 26, SKTextAlign.Center, ClockSmallFont, small);
    }

    private static void DrawClockSciFi(SKCanvas canvas, float cx, float cy, SKColor accent, DateTime now)
    {
        string text = _clockTime;
        // bracketed segmented display
        float width = ClockFont.MeasureText(text) + 24f;
        var rect = SKRect.Create(cx - width * 0.5f, cy - 20, width, 34);
        using (var back = new SKPaint { IsAntialias = true, Style = SKPaintStyle.Fill, Color = new SKColor(8, 14, 30, 200) })
            canvas.DrawRoundRect(rect, 4, 4, back);
        using (var border = new SKPaint { IsAntialias = true, Style = SKPaintStyle.Stroke, StrokeWidth = 1.2f, Color = accent.WithAlpha(200) })
            canvas.DrawRoundRect(rect, 4, 4, border);
        using (var glow = new SKPaint { IsAntialias = true, Color = accent.WithAlpha(70), MaskFilter = SKMaskFilter.CreateBlur(SKBlurStyle.Normal, 4f) })
            canvas.DrawText(text, cx, cy + 4, SKTextAlign.Center, ClockFont, glow);
        using (var paint = new SKPaint { IsAntialias = true, Color = accent.WithAlpha(245) })
            canvas.DrawText(text, cx, cy + 4, SKTextAlign.Center, ClockFont, paint);
        using (var small = new SKPaint { IsAntialias = true, Color = new SKColor(120, 200, 255, 180) })
            canvas.DrawText("SCI-FI  ·  " + _clockDateShort, cx, cy + 26, SKTextAlign.Center, ClockSmallFont, small);
    }

    /// <summary>
    /// Steampunk: engraved brass digits inside a toothed bezel, with two gears that turn at different
    /// speeds. Warm and matte, with a constant exposure so it never flashes with the beat.
    /// </summary>
    private static void DrawClockSteampunk(SKCanvas canvas, float cx, float cy, SKColor accent, DateTime now)
    {
        string text = _clockTime;
        var brass = new SKColor(216, 168, 96, 236);
        var dark = new SKColor(70, 42, 16, 210);
        const float height = 36f;
        float width = ClockFont.MeasureText(text) + 44f;
        var frame = SKRect.Create(cx - width * 0.5f, cy - height * 0.5f + 2f, width, height);

        using (var teeth = new SKPaint
               {
                   IsAntialias = true,
                   Style = SKPaintStyle.Stroke,
                   StrokeWidth = 2.2f,
                   StrokeCap = SKStrokeCap.Round,
                   Color = new SKColor(196, 146, 78, 190),
               })
        {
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

        using (var plate = new SKPaint { IsAntialias = true, Color = new SKColor(34, 22, 12, 226) })
            canvas.DrawRoundRect(frame, 8f, 8f, plate);
        using (var rim = new SKPaint { IsAntialias = true, Style = SKPaintStyle.Stroke, StrokeWidth = 1.6f, Color = brass })
            canvas.DrawRoundRect(frame, 8f, 8f, rim);
        using (var inner = new SKPaint { IsAntialias = true, Style = SKPaintStyle.Stroke, StrokeWidth = 0.9f, Color = dark })
            canvas.DrawRoundRect(
                SKRect.Create(frame.Left + 3.6f, frame.Top + 3.6f, frame.Width - 7.2f, frame.Height - 7.2f),
                6f, 6f, inner);

        DrawGear(canvas, cx - width * 0.5f + 9f, cy + 1f, 6.4f, 10, now.Minute * 0.6f);
        DrawGear(canvas, cx + width * 0.5f - 9f, cy + 1f, 5.2f, 8, -now.Second * 3.0f);

        using (var engrave = new SKPaint { IsAntialias = true, Color = dark })
            canvas.DrawText(text, cx + 1.1f, cy + 13.1f, SKTextAlign.Center, ClockFont, engrave);
        using (var paint = new SKPaint { IsAntialias = true, Color = brass })
            canvas.DrawText(text, cx, cy + 12f, SKTextAlign.Center, ClockFont, paint);
    }

    private static void DrawGear(SKCanvas canvas, float x, float y, float radius, int teeth, float degrees)
    {
        using var paint = new SKPaint { IsAntialias = true, Color = new SKColor(198, 150, 84, 225) };
        canvas.Save();
        canvas.RotateDegrees(degrees, x, y);
        for (int i = 0; i < teeth; i++)
        {
            float a = i / (float)teeth * MathF.PI * 2f;
            canvas.DrawRect(x + MathF.Cos(a) * radius - 1.1f, y + MathF.Sin(a) * radius - 1.1f, 2.2f, 2.2f, paint);
        }
        paint.Style = SKPaintStyle.Stroke;
        paint.StrokeWidth = 1.2f;
        paint.Color = new SKColor(146, 104, 52, 210);
        canvas.DrawCircle(x, y, radius * 0.62f, paint);
        canvas.Restore();
    }

    /// <summary>
    /// Flip: split-flap cards, one per digit, with the two seconds cards folding over once a second. The
    /// fold is a small element-level motion; the cards themselves stay at a constant, low brightness.
    /// </summary>
    private static void DrawClockFlip(SKCanvas canvas, float cx, float cy, SKColor accent, DateTime now)
    {
        string text = _clockTime;
        const float cardWidth = 20f;
        const float cardHeight = 30f;
        const float gap = 3f;
        const float colonGap = 7f;
        float total = 6 * cardWidth + 4 * gap + 2 * colonGap;
        float x = cx - total * 0.5f;
        float top = cy - cardHeight * 0.5f + 4f;
        float fold = now.Millisecond < 140 ? 1f - now.Millisecond / 140f : 0f;

        using var card = new SKPaint { IsAntialias = true, Color = new SKColor(18, 22, 34, 214) };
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
            // The seconds cards fold: their top half folds down over the split line during the first 140 ms.
            bool folding = fold > 0f && i >= text.Length - 2;
            canvas.Save();
            if (folding) canvas.Scale(1f, 1f - fold * 0.45f, x + cardWidth * 0.5f, top + cardHeight * 0.5f);
            canvas.DrawText(c.ToString(), x + cardWidth * 0.5f, top + cardHeight * 0.5f + 7f, SKTextAlign.Center, FlipFont, digit);
            canvas.Restore();
            canvas.DrawRect(x, top + cardHeight * 0.5f - 0.6f, cardWidth, 1.2f, split);
            x += cardWidth + gap;
        }

        using (var small = new SKPaint { IsAntialias = true, Color = new SKColor(150, 167, 205, 200) })
            canvas.DrawText(_clockDate, cx, cy + 28, SKTextAlign.Center, ClockSmallFont, small);
    }

    /// <summary>
    /// Binary: the time as twenty-four bits of binary-coded decimal in one row, with the digits underneath so
    /// the style still reads. Lit bits use the theme accent at a constant alpha.
    /// </summary>
    private static void DrawClockBinary(SKCanvas canvas, float cx, float cy, SKColor accent, DateTime now)
    {
        Span<int> digits = stackalloc int[6];
        digits[0] = now.Hour / 10;
        digits[1] = now.Hour % 10;
        digits[2] = now.Minute / 10;
        digits[3] = now.Minute % 10;
        digits[4] = now.Second / 10;
        digits[5] = now.Second % 10;
        const float pitch = 6.8f;
        const float groupGap = 5f;
        float total = 24 * pitch + 2 * groupGap;
        float x = cx - total * 0.5f;
        float y = cy - 8f;

        using var bit = new SKPaint { IsAntialias = true };
        for (int d = 0; d < digits.Length; d++)
        {
            for (int b = 0; b < 4; b++)
            {
                bool lit = (digits[d] & (8 >> b)) != 0;
                bit.Color = lit ? accent.WithAlpha(240) : new SKColor(255, 255, 255, 34);
                canvas.DrawCircle(x + pitch * 0.5f, y, 2.5f, bit);
                x += pitch;
            }
            if (d is 1 or 3) x += groupGap;
        }

        using (var paint = new SKPaint { IsAntialias = true, Color = new SKColor(160, 200, 235, 215) })
            canvas.DrawText(_clockTime, cx, cy + 14f, SKTextAlign.Center, ClockSmallFont, paint);
        using (var label = new SKPaint { IsAntialias = true, Color = new SKColor(130, 160, 195, 180) })
            canvas.DrawText("BCD  ·  HH MM SS", cx, cy + 27f, SKTextAlign.Center, ClockSmallFont, label);
    }

    /// <summary>
    /// Matrix: the time in a bright green readout over dim falling glyph rows. The rain is seeded by the
    /// second so it drifts instead of flickering, and every part stays at a constant low alpha.
    /// </summary>
    private static void DrawClockMatrix(SKCanvas canvas, float cx, float cy, SKColor accent, DateTime now)
    {
        uint seed = ((uint)now.Second + 1u) * 2654435761u;
        Span<char> glyphs = stackalloc char[11];
        using var rain = new SKPaint { IsAntialias = true };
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

        using (var glow = new SKPaint
               {
                   IsAntialias = true,
                   Color = new SKColor(110, 255, 160, 70),
                   MaskFilter = SKMaskFilter.CreateBlur(SKBlurStyle.Normal, 5f),
               })
            canvas.DrawText(_clockTime, cx, cy + 12f, SKTextAlign.Center, ClockFont, glow);
        using (var paint = new SKPaint { IsAntialias = true, Color = new SKColor(178, 255, 205, 245) })
            canvas.DrawText(_clockTime, cx, cy + 12f, SKTextAlign.Center, ClockFont, paint);
    }

    private void DrawLed(
        SKCanvas canvas, float x, float y, string label, float value, float hue, string text)
    {
        var track = SKRect.Create(x, y, 64, 16);
        canvas.DrawRoundRect(track, 4, 4, _ledTrack);

        if (value > 0.02f)
        {
            _ledFill.Color = Hue(hue, 0.75f, 0.95f, (byte)Math.Clamp(60 + value * 195, 0f, 255f));
            canvas.DrawRoundRect(SKRect.Create(x + 1, y + 1, (64 - 2) * Math.Clamp(value, 0f, 1f), 14), 3, 3, _ledFill);
        }
        _ledText.Color = value > 0.3f ? new SKColor(8, 12, 20, 230) : new SKColor(170, 186, 215, 200);
        canvas.DrawText(text, x + 6, y + 11.5f, SKTextAlign.Left, TinyFont, _ledText);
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
        byte alpha = (byte)Math.Clamp(3 + frame.Pulse * 7 + frame.Level * 5, 0f, 255f);
        float pan = (frame.LevelLeft - frame.LevelRight) * 20f;
        if (_bokehAccentSprite is null || _bokehWarmSprite is null) return;
        _bokehPaint.ColorFilter = null;
        for (int i = 0; i < _bokeh.Length; i++)
        {
            ref var b = ref _bokeh[i];
            float x = b.X + MathF.Sin(t * b.Speed + b.Phase) * 52f + pan;
            float y = b.Y + MathF.Cos(t * b.Speed * 0.8f + b.Phase) * 30f;
            float radius = b.R * (0.78f + frame.Bass * 0.08f);
            _bokehPaint.Color = new SKColor(255, 255, 255, alpha);
            canvas.DrawBitmap(i % 3 == 0 ? _bokehWarmSprite : _bokehAccentSprite,
                SKRect.Create(x - radius, y - radius, radius * 2f, radius * 2f), _bokehPaint);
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

    private static SKColor Mix(SKColor a, SKColor b, float amount)
    {
        float t = Math.Clamp(amount, 0f, 1f);
        return new SKColor(
            (byte)(a.Red + (b.Red - a.Red) * t),
            (byte)(a.Green + (b.Green - a.Green) * t),
            (byte)(a.Blue + (b.Blue - a.Blue) * t),
            (byte)(a.Alpha + (b.Alpha - a.Alpha) * t));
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
