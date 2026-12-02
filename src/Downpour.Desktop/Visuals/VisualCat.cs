using SkiaSharp;

namespace Downpour_Desktop.Visuals;

/// <summary>
/// Kuro, the black cat from the Sakura Sentinel dashboard scene, perched small above the waveform and listening
/// along. He is drawn from behind, the way he sits in the dashboard scene, so he faces the show with the viewer
/// instead of staring out of it: a rounded back, two ears that flick, a cyan collar tag, a pale tail tip and a
/// tail that swishes with the music, wraps around him when he loafs, or lifts when the bass hits. Between songs
/// he changes posture like a real cat: he loafs with his paws tucked, washes a shoulder, stretches when he gets up,
/// and now and then glances over his shoulder for a moment before looking back at the picture. A few notes drift
/// up past him. At dashboard size there is no face to read except that glance, which is the point.
/// </summary>
internal sealed class VisualCat
{
    private const float BoxHeight = 158f;
    // Dashboard parity: the dashboard Kuro is 90 x 120 at CatScale 0.85, about 76 x 102 on screen. This box draws
    // ~116 x 150 design units at scale 0.32, which lands at roughly 74 x 96 px on the 1926-wide overlay.
    private const float Scale = 0.32f;

    private static readonly SKColor Fur = new(9, 9, 15);
    private static readonly SKColor Sheen = new(52, 46, 80);
    private static readonly SKColor InnerEar = new(214, 108, 156);
    private static readonly SKColor Sock = new(238, 233, 244);
    private static readonly SKColor Bean = new(214, 120, 158);
    private static readonly SKColor EyeAmber = new(255, 206, 96);

    private enum Mood { Sitting, Loafing, Grooming, Stretching }

    private readonly SKPaint _fur = new() { IsAntialias = true, Color = Fur };
    private readonly SKPaint _rim = new()
    {
        IsAntialias = true,
        Style = SKPaintStyle.Stroke,
        StrokeCap = SKStrokeCap.Round,
        BlendMode = SKBlendMode.Plus,
    };
    private readonly SKPaint _soft = new() { IsAntialias = true };
    private readonly SKPaint _line = new()
    {
        IsAntialias = true,
        Style = SKPaintStyle.Stroke,
        StrokeCap = SKStrokeCap.Round,
    };

    private readonly Random _rng = new(77);
    private readonly List<Note> _notes = [];

    private double _lastClock = double.NaN;
    private float _earFlick;
    private float _earIn = 4.2f;
    private float _tailSway;
    private float _tailLift;
    private float _headBob;
    private float _headTilt;
    private float _noteIn = 1.4f;

    private Mood _mood = Mood.Sitting;
    private double _moodStart;
    private double _moodEnd;
    private double _nextMood = 8;
    private double _glanceStart = -10;
    private double _nextGlance = 11;
    private float _loaf;
    private float _stretch;
    private float _groom;
    private float _glance;

    private sealed class Note
    {
        public float X;
        public float Y;
        public float Age;
        public float Life;
        public float Drift;
        public float Hue;
    }

    public void Draw(SKCanvas canvas, VisualFrame frame, float width, float height, SKColor accent)
    {
        Update(frame);

        // Small, above the waveform block so he never covers a HUD readout. Bottom of the cat sits at height - 126.
        float left = 18f;
        float baseline = height - 126f;
        float boxTop = baseline - BoxHeight * Scale;

        canvas.Save();
        canvas.Translate(left, boxTop);
        canvas.Scale(Scale);

        using (var shader = SKShader.CreateRadialGradient(
                   new SKPoint(58, 152), 42,
                   [new SKColor(0, 0, 0, 140), new SKColor(0, 0, 0, 0)], [0f, 1f], SKShaderTileMode.Clamp))
        using (var shadow = new SKPaint { Shader = shader, IsAntialias = true })
        {
            var wide = 1f + 0.10f * _loaf;
            canvas.DrawOval(new SKRect(58 - 44 * wide, 144, 58 + 44 * wide, 158), shadow);
        }

        using (var halo = SKShader.CreateRadialGradient(
                   new SKPoint(60, 100), 64,
                   [accent.WithAlpha(24), accent.WithAlpha(0)], [0f, 1f], SKShaderTileMode.Clamp))
        using (var glow = new SKPaint { Shader = halo, BlendMode = SKBlendMode.Plus, IsAntialias = true })
            canvas.DrawCircle(60, 100, 64, glow);

        // Posture: a loaf settles him down and forward, a stretch lengthens him as his rear rises.
        canvas.Translate(60, 155);
        canvas.Scale(1 + 0.05f * _loaf - 0.03f * _stretch, 1 - 0.13f * _loaf + 0.08f * _stretch);
        canvas.Translate(-60, -155);
        canvas.Translate(0, 5f * _loaf - 2f * _stretch);

        canvas.Save();
        canvas.RotateDegrees(_tailSway * 20f + _tailLift, 36, 148);

        DrawTail(canvas, accent);
        DrawPaws(canvas, accent);
        DrawBack(canvas, accent);
        DrawHead(canvas, accent);

        canvas.Restore();

        DrawNotes(canvas, accent);

        canvas.Restore();
    }

    private void Update(VisualFrame frame)
    {
        double now = frame.Clock;
        float dt = double.IsNaN(_lastClock) ? 1f / 60f : (float)Math.Clamp(now - _lastClock, 0.0, 0.25);
        _lastClock = now;

        float energy = Math.Clamp(frame.Pulse * 0.65f + frame.Level * 0.55f + frame.Bass * 0.35f, 0f, 1f);

        UpdateMood(now, energy);

        var moodSpan = Math.Max(0.01, _moodEnd - _moodStart);
        float t = (float)Math.Clamp((now - _moodStart) / moodSpan, 0, 1);

        // A loaf settles quickly and holds; a stretch is a single 0..1..0 hump; washing eases in and out.
        float loafTarget = _mood == Mood.Loafing ? 1f : 0f;
        float stretchTarget = _mood == Mood.Stretching ? MathF.Sin(t * MathF.PI) : 0f;
        float groomTarget = _mood == Mood.Grooming ? Math.Min(1f, t * 4f) * Math.Min(1f, (1f - t) * 4f) : 0f;
        _loaf += (loafTarget - _loaf) * Math.Min(1f, dt * 2.2f);
        _stretch += (stretchTarget - _stretch) * Math.Min(1f, dt * 9f);
        _groom += (groomTarget - _groom) * Math.Min(1f, dt * 5f);

        // An occasional short glance over his shoulder; never a stare, never while busy playing.
        if (now >= _nextGlance && _mood is Mood.Sitting or Mood.Loafing)
        {
            _glanceStart = now;
            _nextGlance = now + 13 + _rng.NextDouble() * 17;
        }
        var glanceAge = (now - _glanceStart) / 1.9;
        _glance = glanceAge is >= 0 and < 1 ? MathF.Sin((float)glanceAge * MathF.PI) : 0f;

        _earIn -= dt;
        if (_earIn <= 0f)
        {
            _earFlick = 1f;
            _earIn = 4f + (float)_rng.NextDouble() * 6f;
        }
        _earFlick = Math.Max(0f, _earFlick - dt * 3.4f);

        // The tail lifts when the bass hits or he is washing, wraps around when he loafs, otherwise swishes.
        float liftTarget = frame.KickEnv > 0.6f ? -70f : _mood == Mood.Loafing ? 26f : 0f;
        _tailLift += (liftTarget - _tailLift) * Math.Min(1f, dt * 4.5f);
        float swaySpeed = 1.3f + energy * 3.1f;
        float swayTarget = MathF.Sin((float)now * swaySpeed) * (0.16f + energy * 0.42f) * (1f - _loaf * 0.5f);
        swayTarget -= frame.KickEnv * 0.10f;
        _tailSway += (swayTarget - _tailSway) * Math.Min(1f, dt * 9f);

        float bobTarget = -frame.KickEnv * 2.4f + MathF.Sin((float)now * 2.1f) * energy * 1.2f
            + 4f * _groom + 3f * _stretch + 5f * _loaf;
        _headBob += (bobTarget - _headBob) * Math.Min(1f, dt * 12f);
        // Watching the picture, washing a shoulder, or glancing back: slow tilts rather than a fixed pose.
        float tiltTarget = MathF.Sin((float)now * 0.42f) * 5.5f + energy * 2f + _groom * 12f + _glance * 24f;
        _headTilt += (tiltTarget - _headTilt) * Math.Min(1f, dt * 3f);

        _noteIn -= dt;
        if (_noteIn <= 0f && energy > 0.45f)
        {
            _noteIn = 1.6f + (float)_rng.NextDouble() * 2.2f;
            if (_notes.Count < 5)
                _notes.Add(new Note
                {
                    X = 84f + (float)_rng.NextDouble() * 16f,
                    Y = 34f,
                    Life = 3.4f + (float)_rng.NextDouble() * 1.8f,
                    Drift = -8f + (float)_rng.NextDouble() * 16f,
                    Hue = 0.52f + (float)_rng.NextDouble() * 0.35f,
                });
        }
        for (int i = _notes.Count - 1; i >= 0; i--)
        {
            var note = _notes[i];
            note.Age += dt;
            note.Y -= dt * 20f;
            note.X += MathF.Sin(note.Age * 1.7f) * note.Drift * dt;
            if (note.Age >= note.Life) _notes.RemoveAt(i);
        }
    }

    private void UpdateMood(double now, float energy)
    {
        if (now < _moodEnd) return;

        // A cat that has been curled up usually stretches before it walks off.
        if (_mood == Mood.Loafing && _rng.NextDouble() < 0.55)
        {
            StartMood(Mood.Stretching, now);
            return;
        }

        _mood = Mood.Sitting;
        if (now < _nextMood) return;

        var roll = _rng.NextDouble();
        Mood pick;
        if (energy < 0.3f) pick = roll < 0.44 ? Mood.Loafing : roll < 0.72 ? Mood.Grooming : roll < 0.9 ? Mood.Sitting : Mood.Stretching;
        else pick = roll < 0.4 ? Mood.Sitting : roll < 0.66 ? Mood.Grooming : roll < 0.85 ? Mood.Loafing : Mood.Stretching;
        StartMood(pick, now);
    }

    private void StartMood(Mood mood, double now)
    {
        _mood = mood;
        _moodStart = now;
        _moodEnd = now + mood switch
        {
            Mood.Loafing => 9 + _rng.NextDouble() * 7,
            Mood.Grooming => 2.8 + _rng.NextDouble() * 1.6,
            Mood.Stretching => 2.3,
            _ => 7 + _rng.NextDouble() * 9,
        };
        _nextMood = Math.Max(now + 5, _moodEnd + 5 + _rng.NextDouble() * 9);
    }

    private void DrawTail(SKCanvas canvas, SKColor accent)
    {
        canvas.Save();
        canvas.RotateDegrees(_tailSway * 14f, 34, 142);

        using var tail = new SKPath();
        tail.MoveTo(38, 146);
        tail.CubicTo(16, 150, 4, 128, 9, 106);
        tail.CubicTo(12, 96, 18, 90, 23, 87);

        _rim.StrokeWidth = 13f;
        _rim.Color = accent.WithAlpha(160);
        canvas.DrawPath(tail, _rim);

        _line.StrokeWidth = 10f;
        _line.Color = Fur;
        canvas.DrawPath(tail, _line);

        _line.StrokeWidth = 2.2f;
        _line.Color = Sheen.WithAlpha(130);
        canvas.DrawPath(tail, _line);

        // A pale tail tip, like the reference black cat's, catches the card light at the very end.
        _soft.Color = Sock;
        canvas.DrawOval(new SKRect(17.6f, 84.4f, 25.4f, 92.2f), _soft);
        _line.StrokeWidth = 0.9f;
        _line.Color = new SKColor(170, 160, 190, 120);
        canvas.DrawArc(new SKRect(17.6f, 84.4f, 25.4f, 92.2f), 190, 160, false, _line);

        canvas.Restore();
    }

    private void DrawBack(SKCanvas canvas, SKColor accent)
    {
        // Sitting pear from behind: shoulders narrow at the top, haunches wide at the floor. A loaf is caught by
        // the whole-cat scale in Draw, so the same shape reads as a different posture.
        using var body = new SKPath();
        body.MoveTo(60, 66);
        body.CubicTo(44, 66, 34, 78, 30, 96);
        body.CubicTo(26, 116, 24, 135, 31, 145);
        body.CubicTo(38, 153, 49, 155, 60, 155);
        body.CubicTo(71, 155, 82, 153, 89, 145);
        body.CubicTo(96, 135, 94, 116, 90, 96);
        body.CubicTo(86, 78, 76, 66, 60, 66);
        body.Close();

        using (var shade = SKShader.CreateRadialGradient(
                   new SKPoint(58, 98), 58f,
                   [new SKColor(44, 42, 68), new SKColor(17, 17, 28), new SKColor(5, 5, 9)],
                   [0f, 0.55f, 1f], SKShaderTileMode.Clamp))
        using (var fill = new SKPaint { Shader = shade, IsAntialias = true })
            canvas.DrawPath(body, fill);

        _rim.StrokeWidth = 2.6f;
        _rim.Color = accent.WithAlpha(175);
        canvas.DrawPath(body, _rim);

        // Haunch shadows either side of the spine.
        _soft.Color = new SKColor(26, 25, 42, 120);
        canvas.DrawOval(new SKRect(27, 112, 57, 156), _soft);
        canvas.DrawOval(new SKRect(63, 112, 93, 156), _soft);

        // Spine and shoulder blades, just enough to read as a back.
        _line.StrokeWidth = 1.1f;
        _line.Color = Sheen.WithAlpha(120);
        using (var spine = new SKPath())
        {
            spine.MoveTo(60, 80);
            spine.QuadTo(59, 110, 60, 146);
            canvas.DrawPath(spine, _line);
        }
        canvas.DrawLine(48, 84, 43, 104, _line);
        canvas.DrawLine(72, 84, 77, 104, _line);

        // Fur strokes down the haunches.
        _line.StrokeWidth = 0.9f;
        _line.Color = new SKColor(86, 80, 116, 90);
        for (int i = 0; i < 7; i++)
        {
            float f = i / 6f;
            float y = 104 + f * 44;
            canvas.DrawLine(30 + f * 4, y, 26 + f * 4, y + 6, _line);
            canvas.DrawLine(90 - f * 4, y, 94 - f * 4, y + 6, _line);
        }
    }

    /// <summary>Hind paws under the haunches: pale sock tips and pink toe beans, the reference black cat's feet.</summary>
    private void DrawPaws(SKCanvas canvas, SKColor accent)
    {
        float tuck = _loaf * 2.6f + _stretch * 1.2f;
        float wide = 1f + _stretch * 0.06f;
        for (int side = 0; side < 2; side++)
        {
            float cx = side == 0 ? 38f : 82f;
            // Drawn before the body, so only the hind toes peek out under the haunches.
            var paw = new SKRect(cx - 8.4f * wide, 147f - tuck, cx + 8.4f * wide, 160.5f - tuck);

            _fur.Color = new SKColor(12, 10, 20);
            canvas.DrawOval(paw, _fur);
            _rim.StrokeWidth = 1.1f;
            _rim.Color = accent.WithAlpha(150);
            canvas.DrawOval(paw, _rim);

            // The sock: pale toes catch the light under the belly.
            _soft.Color = Sock.WithAlpha((byte)(230 - _loaf * 40));
            canvas.DrawOval(new SKRect(cx - 7.6f * wide, 154.4f - tuck, cx + 7.6f * wide, 160.4f - tuck), _soft);

            // Two toe seams and three beans on the visible tips.
            _line.StrokeWidth = 0.55f;
            _line.Color = new SKColor(120, 224, 240, 100);
            canvas.DrawLine(cx - 2.4f, 154.8f - tuck, cx - 2.4f, 159.6f - tuck, _line);
            canvas.DrawLine(cx + 2.4f, 154.8f - tuck, cx + 2.4f, 159.6f - tuck, _line);

            _soft.Color = Bean.WithAlpha(220);
            canvas.DrawCircle(cx - 3.9f, 157.8f - tuck, 1f, _soft);
            canvas.DrawCircle(cx, 157.4f - tuck, 1f, _soft);
            canvas.DrawCircle(cx + 3.9f, 157.8f - tuck, 1f, _soft);
        }
    }

    private void DrawHead(SKCanvas canvas, SKColor accent)
    {
        canvas.Save();
        canvas.Translate(_glance * 5f, _headBob + 4f * _loaf + 2f * _stretch);
        canvas.RotateDegrees(_headTilt, 60, 58);

        DrawEar(canvas, accent, left: true);
        DrawEar(canvas, accent, left: false);

        _fur.Color = Fur;
        canvas.DrawOval(new SKRect(36, 22, 84, 70), _fur);

        _rim.StrokeWidth = 2.3f;
        _rim.Color = accent.WithAlpha(160);
        canvas.DrawOval(new SKRect(36, 22, 84, 70), _rim);

        // A soft crown sheen and the fur parting on the back of the head.
        _line.StrokeWidth = 1.8f;
        _line.Color = Sheen.WithAlpha(130);
        using (var crown = new SKPath())
        {
            crown.MoveTo(42, 34);
            crown.QuadTo(60, 26, 78, 34);
            canvas.DrawPath(crown, _line);
        }
        _line.StrokeWidth = 1f;
        _line.Color = Sheen.WithAlpha(80);
        canvas.DrawLine(60, 30, 60, 58, _line);

        DrawGlance(canvas);

        // Collar across the back of the neck, with the HUD tag sitting on the spine.
        _rim.StrokeWidth = 2.6f;
        _rim.Color = new SKColor(0, 229, 255, 225);
        using (var collar = new SKPath())
        {
            collar.MoveTo(44, 64);
            collar.QuadTo(60, 70, 76, 64);
            canvas.DrawPath(collar, _rim);
        }
        _soft.Color = new SKColor(140, 248, 255);
        canvas.DrawCircle(60, 72, 2.4f, _soft);
        _soft.Color = new SKColor(10, 40, 50);
        canvas.DrawCircle(60, 72, 1f, _soft);

        canvas.Restore();
    }

    /// <summary>
    /// The one moment a face shows: he turns his head over his shoulder for under two seconds, one amber eye and a
    /// pale chin catching the light, then looks back at the picture. It never turns into a stare.
    /// </summary>
    private void DrawGlance(SKCanvas canvas)
    {
        if (_glance < 0.2f) return;
        float a = Math.Clamp(_glance * 1.4f, 0f, 1f);

        // Pale chin under the muzzle.
        _soft.Color = Sock.WithAlpha((byte)(205 * a));
        canvas.DrawOval(new SKRect(63.5f, 56.6f, 75.5f, 62.4f), _soft);

        // Amber eye with a dark slit pupil, set toward the cheek.
        using (var amber = SKShader.CreateRadialGradient(
                   new SKPoint(72.4f, 44.8f), 4.4f,
                   [EyeAmber.WithAlpha((byte)(255 * a)), new SKColor(214, 140, 20, (byte)(255 * a))],
                   [0f, 1f], SKShaderTileMode.Clamp))
        using (var eyePaint = new SKPaint { Shader = amber, IsAntialias = true })
            canvas.DrawOval(new SKRect(68.4f, 41.6f, 76.4f, 48.4f), eyePaint);
        _soft.Color = new SKColor(12, 10, 16, (byte)(235 * a));
        canvas.DrawOval(new SKRect(71.4f, 42.4f, 73.4f, 47.6f), _soft);

        // A few whisker hints curling toward the light.
        _line.StrokeWidth = 0.6f;
        _line.Color = new SKColor(255, 236, 246, (byte)(150 * a));
        canvas.DrawLine(74.5f, 56.4f, 83.5f, 54.4f, _line);
        canvas.DrawLine(74.5f, 58.2f, 84f, 58.6f, _line);
        canvas.DrawLine(74.5f, 60f, 82f, 63.2f, _line);
    }

    private void DrawEar(SKCanvas canvas, SKColor accent, bool left)
    {
        float tilt = left ? -_earFlick * 7f : _earFlick * 3f;
        float pivot = left ? 46 : 74;
        canvas.Save();
        canvas.RotateDegrees(tilt, pivot, 34);

        using var outer = new SKPath();
        using var inner = new SKPath();
        if (left)
        {
            outer.MoveTo(38, 36);
            outer.QuadTo(36, 14, 42, 4);
            outer.QuadTo(54, 16, 58, 32);
            inner.MoveTo(42, 32);
            inner.QuadTo(42, 19, 44, 12);
            inner.QuadTo(51, 20, 53, 31);
        }
        else
        {
            outer.MoveTo(62, 32);
            outer.QuadTo(66, 16, 78, 4);
            outer.QuadTo(84, 14, 82, 36);
            inner.MoveTo(67, 31);
            inner.QuadTo(70, 20, 77, 12);
            inner.QuadTo(79, 19, 79, 32);
        }
        outer.Close();
        inner.Close();

        _fur.Color = Fur;
        canvas.DrawPath(outer, _fur);
        _rim.StrokeWidth = 1.8f;
        _rim.Color = accent.WithAlpha(140);
        canvas.DrawPath(outer, _rim);

        // From behind, only a sliver of the pink inner ear catches the light.
        _soft.Color = InnerEar.WithAlpha(80);
        canvas.DrawPath(inner, _soft);
        canvas.Restore();
    }

    private void DrawNotes(SKCanvas canvas, SKColor accent)
    {
        foreach (var note in _notes)
        {
            float t = note.Age / note.Life;
            byte alpha = (byte)(Math.Clamp(1f - t, 0f, 1f) * 180);
            var color = Rgb(note.Hue, 0.55f, 0.95f, alpha);
            _soft.Color = color;
            _soft.BlendMode = SKBlendMode.Plus;
            canvas.DrawOval(new SKRect(note.X - 2.2f, note.Y - 1.4f, note.X + 2.2f, note.Y + 1.4f), _soft);

            _line.StrokeWidth = 1f;
            _line.Color = color;
            _line.BlendMode = SKBlendMode.Plus;
            canvas.DrawLine(note.X + 1.9f, note.Y - 0.5f, note.X + 1.9f, note.Y - 7.4f, _line);
            using var flag = new SKPath();
            flag.MoveTo(note.X + 1.9f, note.Y - 7.4f);
            flag.QuadTo(note.X + 5.8f, note.Y - 6.5f, note.X + 4.8f, note.Y - 3f);
            canvas.DrawPath(flag, _line);
            _soft.BlendMode = SKBlendMode.SrcOver;
            _line.BlendMode = SKBlendMode.SrcOver;
        }
    }

    private static SKColor Rgb(float hue, float saturation, float value, byte alpha)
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
}
