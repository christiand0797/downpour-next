using SkiaSharp;

namespace Downpour_Desktop.Visuals;

// Original scene studies inspired by games. Everything is drawn from primitives; no game art, logos or other
// assets are reproduced.
internal static class GameProps
{
    private static SKColor Lighten(SKColor c, int amount) =>
        new((byte)Math.Min(255, c.Red + amount), (byte)Math.Min(255, c.Green + amount), (byte)Math.Min(255, c.Blue + amount), c.Alpha);

    private static SKColor Darken(SKColor c, int amount) =>
        new((byte)Math.Max(0, c.Red - amount), (byte)Math.Max(0, c.Green - amount), (byte)Math.Max(0, c.Blue - amount), c.Alpha);

    /// <summary>A low, wide car silhouette with chrome rims and an underglow, drawn in design units.</summary>
    public static void Car(SKCanvas canvas, float cx, float cy, float scale, SKColor body,
        SKColor glow, float wheelPhase, float glowAlpha = 150f)
    {
        float w = 154f * scale, h = 34f * scale;
        using var paint = new SKPaint { IsAntialias = true };
        VisualTheme.Glow(canvas, new SKPoint(cx, cy + h * 0.75f), 92f * scale,
            glow.WithAlpha((byte)Math.Clamp(glowAlpha, 0f, 255f)));
        paint.Color = new SKColor(0, 0, 0, 150);
        canvas.DrawOval(SKRect.Create(cx - w * 0.56f, cy + h * 0.55f, w * 1.12f, h * 0.55f), paint);

        using (var shell = new SKPath())
        {
            shell.MoveTo(cx - w * 0.5f, cy + h * 0.25f);
            shell.LineTo(cx - w * 0.44f, cy);
            shell.LineTo(cx + w * 0.42f, cy);
            shell.LineTo(cx + w * 0.5f, cy + h * 0.3f);
            shell.LineTo(cx + w * 0.46f, cy + h * 0.72f);
            shell.LineTo(cx - w * 0.46f, cy + h * 0.72f);
            shell.Close();
            paint.Color = body;
            canvas.DrawPath(shell, paint);
            paint.Style = SKPaintStyle.Stroke;
            paint.StrokeWidth = 1.2f * scale;
            paint.Color = Lighten(body, 60);
            canvas.DrawPath(shell, paint);
            paint.Style = SKPaintStyle.Fill;
        }

        paint.Color = Darken(body, 55).WithAlpha(235);
        canvas.DrawRoundRect(SKRect.Create(cx - w * 0.28f, cy - 16f * scale, w * 0.56f, 19f * scale), 5f * scale, 5f * scale, paint);
        paint.Color = new SKColor(16, 20, 36, 235);
        canvas.DrawRoundRect(SKRect.Create(cx - w * 0.24f, cy - 13f * scale, w * 0.2f, 12f * scale), 3f * scale, 3f * scale, paint);
        canvas.DrawRoundRect(SKRect.Create(cx + w * 0.04f, cy - 13f * scale, w * 0.2f, 12f * scale), 3f * scale, 3f * scale, paint);

        for (int side = -1; side <= 1; side += 2)
        {
            float wx = cx + side * w * 0.3f, wy = cy + h * 0.66f, r = 15f * scale;
            paint.Color = new SKColor(8, 8, 12, 255);
            canvas.DrawCircle(wx, wy, r, paint);
            paint.Style = SKPaintStyle.Stroke;
            paint.StrokeWidth = 2.2f * scale;
            paint.Color = new SKColor(218, 224, 240, 230);
            canvas.DrawCircle(wx, wy, r * 0.72f, paint);
            paint.StrokeWidth = 1.1f * scale;
            paint.Color = new SKColor(180, 190, 215, 190);
            for (int spoke = 0; spoke < 6; spoke++)
            {
                float a = wheelPhase + spoke * MathF.PI / 3f;
                canvas.DrawLine(wx, wy,
                    wx + MathF.Cos(a) * r * 0.66f, wy + MathF.Sin(a) * r * 0.66f, paint);
            }
            paint.Style = SKPaintStyle.Fill;
            paint.Color = new SKColor(255, 250, 235, 240);
            canvas.DrawCircle(wx, wy, 2.4f * scale, paint);
        }
    }
}

/// <summary>Lowrider culture: three lowriders under chrome light on a wet neon street.</summary>
internal sealed class SlabCityVisual : VisualTheme
{
    public override string Name => "slab-city";
    public override string Title => "SLAB CITY";
    public override SKColor Accent => new(255, 196, 90);

    public override void Draw(SKCanvas canvas, VisualFrame frame, float width, float height)
    {
        FillVertical(canvas, width, height, new SKColor(8, 5, 20), new SKColor(28, 10, 42));
        float t = (float)frame.Clock;

        using (var glow = new SKPaint
               {
                   Shader = SKShader.CreateRadialGradient(
                       new SKPoint(width * 0.5f, height * 0.74f), width * 0.55f,
                       new[] { Rgb(0.83f, 0.85f, 0.9f, (byte)Math.Clamp(26 + frame.Bass * 50, 0f, 255f)), SKColors.Transparent },
                       null, SKShaderTileMode.Clamp),
               })
            canvas.DrawRect(0, 0, width, height, glow);

        // Skyline and signs.
        using var block = new SKPaint { IsAntialias = true };
        for (int i = 0; i < 22; i++)
        {
            float bw = 26f + Hash(i, 1.2f, 3f) * 56f;
            float bh = 50f + Hash(i, 2.4f, 5f) * 170f;
            float bx = i / 22f * width;
            block.Color = new SKColor(12, 10, 30, 245);
            canvas.DrawRect(bx, height * 0.52f - bh, bw, bh, block);
            block.Color = Rgb(0.53f + Hash(i, 3.1f, 7f) * 0.3f, 0.6f, 0.85f,
                (byte)Math.Clamp(30 + Hash(i, 4.2f, 9f) * 90 * (0.6f + frame.Pulse * 0.6f), 0f, 255f));
            for (int row = 0; row < 5; row++)
                canvas.DrawRect(bx + 6f, height * 0.52f - bh + 10f + row * 14f, bw - 12f, 2f, block);
        }
        for (int i = 0; i < 8; i++)
        {
            float x = 40f + i * 124f;
            float h = 44f + Hash(i, 6.1f, 2f) * 54f;
            block.Color = Rgb(i % 2 == 0 ? 0.84f : 0.52f, 0.85f, 0.95f,
                (byte)Math.Clamp(50 + frame.BandAt(i / 8f) * 170, 0f, 255f));
            canvas.DrawRoundRect(SKRect.Create(x, height * 0.2f, 7f, h), 3f, 3f, block);
        }

        // Wet asphalt.
        using (var road = new SKPaint
               {
                   Shader = SKShader.CreateLinearGradient(
                       new SKPoint(0, height * 0.52f), new SKPoint(0, height),
                       new[] { new SKColor(12, 10, 24, 255), new SKColor(5, 4, 12, 255) },
                       null, SKShaderTileMode.Clamp),
               })
            canvas.DrawRect(0, height * 0.52f, width, height * 0.48f, road);
        using (var reflect = new SKPaint
               {
                   BlendMode = SKBlendMode.Plus,
                   Shader = SKShader.CreateLinearGradient(
                       new SKPoint(0, height * 0.52f), new SKPoint(0, height * 0.82f),
                       new[] { new SKColor(90, 60, 140, 50), new SKColor(0, 0, 0, 0) },
                       null, SKShaderTileMode.Clamp),
               })
            canvas.DrawRect(0, height * 0.52f, width, height * 0.3f, reflect);

        float drive = MathF.Sin(t * 0.7f) * 6f;
        GameProps.Car(canvas, width * 0.3f, height * 0.74f + drive, 0.94f,
            new SKColor(84, 44, 140), new SKColor(190, 90, 255), t * 2.2f, 150f + frame.Bass * 80f);
        GameProps.Car(canvas, width * 0.5f, height * 0.8f, 1.12f,
            new SKColor(22, 20, 30), new SKColor(255, 170, 60), -t * 2.6f, 190f + frame.Bass * 60f);
        GameProps.Car(canvas, width * 0.71f, height * 0.76f + drive * 0.6f, 0.9f,
            new SKColor(30, 86, 120), new SKColor(80, 220, 255), t * 2f, 140f + frame.KickEnv * 100f);
    }
}

/// <summary>Tuner-garage neon: light tubes, a lit bay and one tuned coupe.</summary>
internal sealed class NightGarageVisual : VisualTheme
{
    public override string Name => "night-garage";
    public override string Title => "NIGHT GARAGE";
    public override SKColor Accent => new(120, 255, 235);

    public override void Draw(SKCanvas canvas, VisualFrame frame, float width, float height)
    {
        FillVertical(canvas, width, height, new SKColor(4, 2, 12), new SKColor(16, 4, 26));
        float t = (float)frame.Clock;
        float bayLeft = width * 0.16f, bayRight = width * 0.84f, bayTop = height * 0.16f, bayBottom = height * 0.66f;

        using var neon = new SKPaint
        {
            IsAntialias = true,
            Style = SKPaintStyle.Stroke,
            StrokeCap = SKStrokeCap.Round,
            BlendMode = SKBlendMode.Plus,
        };
        using var fill = new SKPaint { IsAntialias = true };
        fill.Color = new SKColor(10, 8, 26, 255);
        canvas.DrawRect(bayLeft, bayTop, bayRight - bayLeft, bayBottom - bayTop, fill);
        neon.StrokeWidth = 2.2f;
        neon.Color = Rgb(0.5f, 0.85f, 1f, (byte)Math.Clamp(120 + frame.BandAt(0.5f) * 120, 0f, 255f));
        canvas.DrawRect(bayLeft, bayTop, bayRight - bayLeft, bayBottom - bayTop, neon);

        // Ring light behind the car.
        float ringY = bayTop + (bayBottom - bayTop) * 0.52f;
        neon.StrokeWidth = 5f;
        neon.Color = Rgb(0.55f, 0.75f, 0.95f, (byte)Math.Clamp(50 + frame.Level * 150, 0f, 255f));
        canvas.DrawCircle(width * 0.5f, ringY, 92f + frame.Bass * 10f, neon);
        neon.StrokeWidth = 1.4f;
        neon.Color = new SKColor(190, 240, 255, 220);
        canvas.DrawCircle(width * 0.5f, ringY, 92f + frame.Bass * 10f, neon);

        // Side tubes.
        for (int side = 0; side < 2; side++)
        {
            float x = side == 0 ? width * 0.1f : width * 0.9f;
            for (int i = 0; i < 4; i++)
            {
                float hue = side == 0 ? 0.52f : 0.86f;
                neon.StrokeWidth = 3f;
                neon.Color = Rgb(hue, 0.8f, 0.95f,
                    (byte)Math.Clamp(60 + frame.BandAt(i / 4f) * 170 * (0.7f + frame.Pulse * 0.4f), 0f, 255f));
                float y0 = height * (0.1f + i * 0.2f);
                canvas.DrawLine(x, y0, x, y0 + height * 0.16f, neon);
            }
        }

        // Floor grid in perspective.
        fill.Color = new SKColor(7, 5, 18, 255);
        canvas.DrawRect(0, bayBottom, width, height - bayBottom, fill);
        neon.StrokeWidth = 1.2f;
        for (int i = 1; i <= 7; i++)
        {
            float f = i / 7f;
            float y = bayBottom + MathF.Pow(f, 1.6f) * (height - bayBottom);
            neon.Color = Rgb(0.52f, 0.7f, 0.9f, (byte)(20 + 80 * frame.BandAt(1f - f)));
            canvas.DrawLine(0, y, width, y, neon);
        }
        for (int i = -6; i <= 6; i++)
        {
            neon.Color = new SKColor(70, 120, 180, 40);
            canvas.DrawLine(width * 0.5f + i * 26f, bayBottom, width * 0.5f + i * 90f, height, neon);
        }

        // Glow wash and the car.
        using (var wash = new SKPaint
               {
                   BlendMode = SKBlendMode.Plus,
                   Shader = SKShader.CreateRadialGradient(
                       new SKPoint(width * 0.5f, bayBottom), width * 0.36f,
                       new[] { new SKColor(120, 60, 200, (byte)Math.Clamp(30 + frame.Bass * 50, 0f, 255f)), SKColors.Transparent },
                       null, SKShaderTileMode.Clamp),
               })
            canvas.DrawRect(0, bayTop, width, height * 0.7f, wash);

        GameProps.Car(canvas, width * 0.5f + MathF.Sin(t * 0.5f) * 3f, height * 0.7f, 1.35f,
            new SKColor(26, 34, 68), new SKColor(190, 70, 255), t * 1.8f, 190f + frame.KickEnv * 60f);
    }
}

/// <summary>Night pursuit: a highway lit by alternating red and blue light bars.</summary>
internal sealed class HeatPursuitVisual : VisualTheme
{
    public override string Name => "heat-pursuit";
    public override string Title => "HEAT PURSUIT";
    public override SKColor Accent => new(255, 110, 110);

    public override void Draw(SKCanvas canvas, VisualFrame frame, float width, float height)
    {
        FillVertical(canvas, width, height, new SKColor(3, 6, 16), new SKColor(10, 18, 40));
        float t = (float)frame.Clock;
        float horizon = height * 0.5f;
        float vx = width * 0.5f + MathF.Sin(t * 0.4f) * 40f;

        using (var haze = new SKPaint
               {
                   Shader = SKShader.CreateRadialGradient(
                       new SKPoint(vx, horizon), width * 0.5f,
                       new[] { new SKColor(70, 110, 180, (byte)Math.Clamp(20 + frame.Level * 40, 0f, 255f)), SKColors.Transparent },
                       null, SKShaderTileMode.Clamp),
               })
            canvas.DrawRect(0, 0, width, height, haze);

        // Pursuit light cones sweeping across the scene, red left and blue right.
        float swing = MathF.Sin(t * 1.3f) * 0.5f + MathF.Sin(t * 0.47f) * 0.18f;
        DrawCone(canvas, 0, height * 0.1f, width * (0.42f + swing * 0.18f), new SKColor(255, 50, 70), frame.Level);
        DrawCone(canvas, width, height * 0.1f, width * (0.42f - swing * 0.18f), new SKColor(60, 120, 255), frame.Level);

        // Road.
        using (var road = new SKPaint { IsAntialias = true })
        {
            road.Color = new SKColor(17, 21, 38, 255);
            using var path = new SKPath();
            path.MoveTo(vx - 26f, horizon);
            path.LineTo(vx + 26f, horizon);
            path.LineTo(width * 1.16f, height);
            path.LineTo(-width * 0.16f, height);
            path.Close();
            canvas.DrawPath(path, road);
        }
        using (var edge = new SKPaint
               {
                   IsAntialias = true,
                   Style = SKPaintStyle.Stroke,
                   BlendMode = SKBlendMode.Plus,
                   StrokeWidth = 2f,
               })
        {
            for (int side = -1; side <= 1; side += 2)
            {
                edge.Color = new SKColor(200, 220, 255, 90);
                canvas.DrawLine(vx + side * 26f, horizon, vx + side * width * 0.58f, height, edge);
            }
            edge.Color = new SKColor(255, 220, 130, (byte)Math.Clamp(90 + frame.Level * 100, 0f, 255f));
            for (int i = 0; i < 9; i++)
            {
                float f0 = (i + (t * 0.9f) % 1f) / 9f;
                float f1 = f0 + 0.045f;
                if (f1 >= 1f) continue;
                float y0 = horizon + MathF.Pow(f0, 2.1f) * height;
                float y1 = horizon + MathF.Pow(f1, 2.1f) * height;
                float w0 = 1f + f0 * 7f, w1 = 1f + f1 * 7f;
                using var dash = new SKPath();
                dash.MoveTo(vx - w0, y0); dash.LineTo(vx + w0, y0);
                dash.LineTo(vx + w1, y1); dash.LineTo(vx - w1, y1);
                dash.Close();
                using var lane = new SKPaint
                {
                    IsAntialias = true,
                    Color = new SKColor(255, 220, 130, (byte)Math.Clamp(90 + frame.Level * 100, 0f, 255f)),
                };
                canvas.DrawPath(dash, lane);
            }
        }

        // Speed streaks.
        using (var streak = new SKPaint { IsAntialias = true, BlendMode = SKBlendMode.Plus, StrokeCap = SKStrokeCap.Round })
        {
            for (int i = 0; i < 46; i++)
            {
                float y = Hash(i, 1.3f, 4f) * height;
                float speed = 120f + Hash(i, 2.6f, 6f) * 340f;
                float len = 30f + Hash(i, 3.8f, 8f) * 150f;
                float x = width - ((t * speed + Hash(i, 4.1f, 9f) * width) % (width + len));
                byte alpha = (byte)Math.Clamp(20 + Hash(i, 5.2f, 11f) * 90 + frame.Level * 70, 0f, 255f);
                streak.Color = new SKColor(190, 220, 255, alpha);
                streak.StrokeWidth = 1f + Hash(i, 6.4f, 13f) * 1.8f;
                canvas.DrawLine(x, y, x + len, y, streak);
            }
        }

        // Quarry ahead: tail lights and a low silhouette.
        float carY = height * 0.72f;
        using (var body = new SKPaint { IsAntialias = true })
        {
            body.Color = new SKColor(5, 6, 10, 255);
            canvas.DrawRoundRect(SKRect.Create(vx - 92f, carY - 30f, 184f, 46f), 10f, 10f, body);
            body.Color = new SKColor(8, 9, 14, 255);
            canvas.DrawRoundRect(SKRect.Create(vx - 54f, carY - 54f, 108f, 30f), 7f, 7f, body);
        }
        using (var rim = new SKPaint { IsAntialias = true, Style = SKPaintStyle.Stroke, StrokeWidth = 1.6f, Color = new SKColor(95, 150, 235, 170) })
        {
            canvas.DrawRoundRect(SKRect.Create(vx - 92f, carY - 30f, 184f, 46f), 10f, 10f, rim);
            canvas.DrawRoundRect(SKRect.Create(vx - 54f, carY - 54f, 108f, 30f), 7f, 7f, rim);
        }
        using (var tail = new SKPaint { IsAntialias = true, BlendMode = SKBlendMode.Plus })
        {
            float pulse = 0.5f + frame.Pulse * 0.5f;
            for (int side = -1; side <= 1; side += 2)
            {
                tail.Color = new SKColor(255, 40, 50, (byte)Math.Clamp(150 + pulse * 105, 0f, 255f));
                canvas.DrawRoundRect(SKRect.Create(vx + side * 62f - 18f, carY - 8f, 36f, 10f), 5f, 5f, tail);
                tail.Color = new SKColor(255, 30, 40, 26);
                canvas.DrawCircle(vx + side * 62f, carY - 3f, 46f + pulse * 10f, tail);
            }
        }
    }

    private static void DrawCone(SKCanvas canvas, float x, float y, float targetX, SKColor color, float level)
    {
        using var cone = new SKPaint { IsAntialias = true, BlendMode = SKBlendMode.Plus };
        using var path = new SKPath();
        path.MoveTo(x, y - 26f);
        path.LineTo(targetX - 150f, 540f);
        path.LineTo(targetX + 150f, 540f);
        path.LineTo(x, y + 26f);
        path.Close();
        using var shader = SKShader.CreateLinearGradient(
            new SKPoint(x, y), new SKPoint(targetX, 540f),
            new[] { color.WithAlpha((byte)Math.Clamp(40 + level * 70, 0f, 255f)), color.WithAlpha(0) },
            null, SKShaderTileMode.Clamp);
        cone.Shader = shader;
        canvas.DrawPath(path, cone);
    }
}

/// <summary>Canyon dusk: ridges, a winding road and drift smoke in the valley.</summary>
internal sealed class CanyonVisual : VisualTheme
{
    public override string Name => "canyon";
    public override string Title => "CANYON RUN";
    public override SKColor Accent => new(255, 150, 80);

    public override void Draw(SKCanvas canvas, VisualFrame frame, float width, float height)
    {
        float t = (float)frame.Clock;
        float horizon = height * 0.58f;
        using (var sky = new SKPaint
               {
                   Shader = SKShader.CreateLinearGradient(new SKPoint(0, 0), new SKPoint(0, horizon),
                       new[] { new SKColor(18, 10, 38), new SKColor(122, 42, 62), new SKColor(238, 128, 70) },
                       new[] { 0f, 0.55f, 1f }, SKShaderTileMode.Clamp),
               })
            canvas.DrawRect(0, 0, width, horizon, sky);

        float sunX = width * 0.62f, sunY = horizon - 42f;
        Glow(canvas, new SKPoint(sunX, sunY), 150f, new SKColor(255, 170, 90, 70));
        using (var sun = new SKPaint { IsAntialias = true, Color = new SKColor(255, 214, 150, 235) })
            canvas.DrawCircle(sunX, sunY, 36f, sun);

        // Layered ridgelines with a flat pass in the middle for the road.
        SKColor[] ridgeColors = [new(122, 74, 108), new(78, 44, 82), new(44, 24, 46), new(20, 12, 24)];
        for (int layer = 0; layer < ridgeColors.Length; layer++)
        {
            float baseY = horizon + 2f - layer * 3f;
            float amp = 96f - layer * 20f;
            using var path = new SKPath();
            path.MoveTo(-10f, baseY + 8f);
            for (int i = 0; i <= 32; i++)
            {
                float x = i / 32f * width;
                float centreGap = MathF.Min(1f, MathF.Max(0f, (MathF.Abs(x - width * 0.5f) - width * 0.04f) / (width * 0.12f)));
                float ridge = 0.35f + 0.65f * Hash(i / 3, layer * 5.1f, 3f);
                float y = baseY - amp * ridge * centreGap - amp * 0.12f;
                path.LineTo(x, y);
            }
            path.LineTo(width + 10f, baseY + 8f);
            path.Close();
            using var paint = new SKPaint { IsAntialias = true, Color = ridgeColors[layer] };
            canvas.DrawPath(path, paint);
        }

        using (var ground = new SKPaint { IsAntialias = true, Color = new SKColor(16, 10, 20, 255) })
            canvas.DrawRect(0, horizon + 2f, width, height - horizon, ground);

        // The road: a curved band from the pass to the bottom, with moving dashes.
        float RoadX(float f) => width * 0.5f - width * 0.13f * f * f;
        float RoadW(float f) => 4f + width * 0.15f * MathF.Pow(f, 1.55f);
        float RoadY(float f) => horizon + 4f + (height - horizon) * f;
        using (var road = new SKPaint { IsAntialias = true, Color = new SKColor(10, 7, 14, 255) })
        using (var band = new SKPath())
        {
            for (int i = 0; i <= 24; i++)
            {
                float f = i / 24f;
                if (i == 0) band.MoveTo(RoadX(f) - RoadW(f), RoadY(f));
                else band.LineTo(RoadX(f) - RoadW(f), RoadY(f));
            }
            for (int i = 24; i >= 0; i--)
            {
                float f = i / 24f;
                band.LineTo(RoadX(f) + RoadW(f), RoadY(f));
            }
            band.Close();
            canvas.DrawPath(band, road);
        }
        using (var edge = new SKPaint { IsAntialias = true, Style = SKPaintStyle.Stroke, StrokeWidth = 1.8f, Color = new SKColor(255, 190, 120, 150) })
            for (int side = -1; side <= 1; side += 2)
            {
                using var line = new SKPath();
                for (int i = 0; i <= 24; i++)
                {
                    float f = i / 24f;
                    if (i == 0) line.MoveTo(RoadX(f) + side * RoadW(f), RoadY(f));
                    else line.LineTo(RoadX(f) + side * RoadW(f), RoadY(f));
                }
                canvas.DrawPath(line, edge);
            }
        using (var dash = new SKPaint { IsAntialias = true, Color = new SKColor(255, 220, 150, 210) })
            for (int i = 0; i < 9; i++)
            {
                float f0 = (i + (t * 0.45f) % 1f) / 9f, f1 = MathF.Min(0.98f, f0 + 0.035f);
                float x0 = RoadX(f0), y0 = RoadY(f0), x1 = RoadX(f1), y1 = RoadY(f1);
                float w0 = RoadW(f0) * 0.075f, w1 = RoadW(f1) * 0.075f;
                using var quad = new SKPath();
                quad.MoveTo(x0 - w0, y0); quad.LineTo(x0 + w0, y0);
                quad.LineTo(x1 + w1, y1); quad.LineTo(x1 - w1, y1);
                quad.Close();
                canvas.DrawPath(quad, dash);
            }

        // Drift smoke drifting across the bend.
        using (var smoke = new SKPaint { IsAntialias = true })
            for (int i = 0; i < 12; i++)
            {
                float life = (t * 0.18f + Hash(i, 2.2f, 7f)) % 1f;
                float sx = RoadX(0.72f) - 10f - life * 90f + MathF.Sin(t + i) * 12f;
                float sy = RoadY(0.75f) - life * 40f;
                smoke.Color = new SKColor(220, 205, 220, (byte)((1f - life) * (22 + frame.Level * 34)));
                canvas.DrawCircle(sx, sy, 18f + life * 54f, smoke);
            }
    }
}

/// <summary>Festival stage: truss, laser fans, confetti and a sunset crowd.</summary>
internal sealed class FestivalRunVisual : VisualTheme
{
    public override string Name => "festival-run";
    public override string Title => "FESTIVAL RUN";
    public override SKColor Accent => new(255, 205, 90);

    public override void Draw(SKCanvas canvas, VisualFrame frame, float width, float height)
    {
        float t = (float)frame.Clock;
        using (var sky = new SKPaint
               {
                   Shader = SKShader.CreateLinearGradient(new SKPoint(0, 0), new SKPoint(0, height * 0.72f),
                       new[] { new SKColor(28, 10, 58), new SKColor(150, 40, 90), new SKColor(255, 138, 74) },
                       new[] { 0f, 0.58f, 1f }, SKShaderTileMode.Clamp),
               })
            canvas.DrawRect(0, 0, width, height * 0.72f, sky);

        float sunX = width * 0.5f, sunY = height * 0.56f, sunR = 74f;
        Glow(canvas, new SKPoint(sunX, sunY), 210f, new SKColor(255, 170, 100, (byte)Math.Clamp(46 + frame.Bass * 40, 0f, 255f)));
        using (var sun = new SKPaint { IsAntialias = true, Color = new SKColor(255, 226, 150, 245) })
            canvas.DrawCircle(sunX, sunY, sunR, sun);
        using (var cut = new SKPaint { IsAntialias = true, Color = new SKColor(255, 138, 74, 255) })
            for (int i = 0; i < 4; i++)
                canvas.DrawRect(sunX - sunR - 2f, sunY - sunR + 22f + i * 18f, sunR * 2f + 4f, 3f + i * 2.4f, cut);

        using (var city = new SKPaint { IsAntialias = true, Color = new SKColor(40, 18, 52, 235) })
            for (int i = 0; i < 26; i++)
            {
                float bh = 18f + Hash(i, 1.7f, 5f) * 70f;
                canvas.DrawRect(i / 26f * width, height * 0.72f - bh, width / 26f + 2f, bh, city);
            }

        float stageY = height * 0.78f;
        using (var stage = new SKPaint { IsAntialias = true, Color = new SKColor(18, 14, 32, 255) })
        {
            canvas.DrawRect(width * 0.22f, stageY, width * 0.56f, height - stageY, stage);
            for (int i = 0; i < 5; i++) canvas.DrawRect(width * (0.3f + i * 0.1f), stageY - 58f, 5f, height - stageY, stage);
        }
        using (var truss = new SKPaint { IsAntialias = true, Color = new SKColor(150, 140, 190, 210) })
        {
            canvas.DrawRect(width * 0.28f, stageY - 66f, width * 0.44f, 5f, truss);
            for (int i = 0; i < 9; i++)
            {
                truss.Color = new SKColor(255, (byte)(120 + i * 10), 190, 230);
                canvas.DrawCircle(width * (0.29f + i * 0.055f), stageY - 63f, 2.4f, truss);
            }
        }

        using (var beam = new SKPaint { IsAntialias = true, BlendMode = SKBlendMode.Plus, StrokeCap = SKStrokeCap.Round })
        {
            float fan = MathF.Sin(t * 0.65f) * 0.55f;
            for (int i = 0; i < 7; i++)
            {
                float a = -1.95f + fan + i * 0.19f;
                beam.Color = Rgb(0.55f + i * 0.05f, 0.7f, 1f,
                    (byte)Math.Clamp(22 + frame.BandAt(i / 7f) * 100, 0f, 255f));
                beam.StrokeWidth = 3f + frame.Bass * 2f;
                canvas.DrawLine(width * 0.5f, stageY - 50f, width * 0.5f + MathF.Cos(a) * width * 0.55f,
                    stageY - 50f + MathF.Sin(a) * width * 0.4f, beam);
            }
            for (int i = 0; i < 4; i++)
            {
                float a = -2.5f + i * 0.28f + MathF.Sin(t * 0.9f + i) * 0.2f;
                beam.Color = Rgb(0.95f, 0.7f + i * 0.05f, 0.45f, (byte)Math.Clamp(18 + frame.Level * 70, 0f, 255f));
                beam.StrokeWidth = 2f;
                canvas.DrawLine(width * 0.5f, stageY - 50f, width * 0.5f + MathF.Cos(a) * width * 0.6f,
                    stageY - 50f + MathF.Sin(a) * width * 0.42f, beam);
            }
        }

        using (var confetti = new SKPaint { IsAntialias = true })
            for (int i = 0; i < 60; i++)
            {
                float y = (Hash(i, 4.4f, 5f) * height + t * (26f + Hash(i, 3.3f, 9f) * 44f)) % height;
                float x = Hash(i, 5.5f, 7f) * width + MathF.Sin(t * 0.9f + i) * 26f;
                confetti.Color = Rgb((i * 0.137f) % 1f, 0.85f, 0.95f, (byte)(70 + 130 * Hash(i, 6.6f, 3f)));
                canvas.DrawRect(x, y, 4f + Hash(i, 7.7f, 2f) * 4f, 2f, confetti);
            }

        using (var crowd = new SKPaint { IsAntialias = true, Color = new SKColor(6, 4, 12, 255) })
        using (var rim = new SKPaint { IsAntialias = true, Style = SKPaintStyle.Stroke, StrokeWidth = 1.6f, Color = new SKColor(255, 90, 190, 90) })
            for (int i = 0; i < 60; i++)
            {
                float x = i / 59f * width;
                float bob = MathF.Abs(MathF.Sin(t * 2.1f + i * 0.6f)) * (10f + frame.Bass * 16f);
                float headY = height - 22f - bob;
                canvas.DrawCircle(x, headY, 15f, crowd);
                canvas.DrawCircle(x, headY, 15.5f, rim);
                canvas.DrawRect(x - 17f, headY, 34f, 32f, crowd);
            }
    }
}
/// <summary>Crash lab: a deforming wireframe chassis, shockwaves and debris.</summary>
internal sealed class CrashLabVisual : VisualTheme
{
    public override string Name => "crash-lab";
    public override string Title => "CRASH LAB";
    public override SKColor Accent => new(255, 140, 60);

    public override void Draw(SKCanvas canvas, VisualFrame frame, float width, float height)
    {
        FillVertical(canvas, width, height, new SKColor(5, 8, 12), new SKColor(12, 20, 30));
        float t = (float)frame.Clock;
        float horizon = height * 0.58f;

        using (var grid = new SKPaint
               {
                   IsAntialias = true,
                   Style = SKPaintStyle.Stroke,
                   StrokeWidth = 1f,
                   Color = new SKColor(60, 120, 170, 55),
               })
        {
            for (int i = 1; i <= 12; i++)
            {
                float f = i / 12f;
                float y = horizon + MathF.Pow(f, 1.8f) * (height - horizon);
                grid.Color = new SKColor(60, 120, 170, (byte)(20 + 50 * f));
                canvas.DrawLine(0, y, width, y, grid);
            }
            for (int i = -8; i <= 8; i++)
                canvas.DrawLine(width * 0.5f + i * 24f, horizon, width * 0.5f + i * 110f, height, grid);
        }

        float cx = width * 0.5f, cy = height * 0.68f;
        using (var shock = new SKPaint
               {
                   Style = SKPaintStyle.Stroke,
                   IsAntialias = true,
                   BlendMode = SKBlendMode.Plus,
               })
            for (int i = 0; i < 3; i++)
            {
                float phase = (t * 0.5f + i / 3f) % 1f;
                shock.Color = new SKColor(255, 150, 60, (byte)((1f - phase) * (60 + frame.Level * 90)));
                shock.StrokeWidth = 1.5f + (1f - phase) * 2f;
                canvas.DrawOval(SKRect.Create(cx - phase * width * 0.36f, cy - phase * height * 0.16f,
                    phase * width * 0.72f, phase * height * 0.32f), shock);
            }

        // Wireframe chassis with a springy hit on the kick.
        float bend = frame.KickEnv * 14f + MathF.Sin(t * 7f) * 1.6f;
        SKPoint[] points =
        [
            new(cx - 150f, cy - 4f), new(cx - 108f, cy - 40f - bend), new(cx + 96f, cy - 44f - bend * 0.6f),
            new(cx + 152f, cy - 8f), new(cx + 140f, cy + 18f), new(cx - 140f, cy + 20f), new(cx - 150f, cy - 4f),
        ];
        using (var wire = new SKPaint
               {
                   IsAntialias = true,
                   Style = SKPaintStyle.Stroke,
                   StrokeWidth = 2.2f,
                   BlendMode = SKBlendMode.Plus,
                   Color = new SKColor(255, 170, 80, 235),
               })
        {
            using var shell = new SKPath();
            shell.MoveTo(points[0]);
            for (int i = 1; i < points.Length; i++) shell.LineTo(points[i]);
            canvas.DrawPath(shell, wire);
            wire.Color = new SKColor(160, 220, 255, 180);
            wire.StrokeWidth = 1.2f;
            canvas.DrawLine(points[1], points[5], wire);
            canvas.DrawLine(points[2], points[5], wire);
            canvas.DrawLine(points[1], points[2], wire);
            for (int side = -1; side <= 1; side += 2)
            {
                float wx = cx + side * 92f, wy = cy + 20f;
                canvas.DrawCircle(wx, wy, 22f, wire);
                for (int spoke = 0; spoke < 4; spoke++)
                {
                    float a = spoke * MathF.PI / 4f + t * 1.4f;
                    canvas.DrawLine(wx - MathF.Cos(a) * 22f, wy - MathF.Sin(a) * 22f,
                        wx + MathF.Cos(a) * 22f, wy + MathF.Sin(a) * 22f, wire);
                }
            }
        }

        // A second test chassis and a crash barrier fill out the lab.
        using (var ghost = new SKPaint
               {
                   IsAntialias = true,
                   Style = SKPaintStyle.Stroke,
                   StrokeWidth = 1.2f,
                   Color = new SKColor(90, 160, 220, 90),
               })
        {
            canvas.DrawRoundRect(SKRect.Create(cx - 360f, cy - 24f, 96f, 30f), 8f, 8f, ghost);
            canvas.DrawCircle(cx - 330f, cy + 8f, 11f, ghost);
            canvas.DrawCircle(cx - 296f, cy + 8f, 11f, ghost);
        }
        using (var barrier = new SKPaint { IsAntialias = true })
            for (int i = 0; i < 4; i++)
            {
                barrier.Color = i % 2 == 0 ? new SKColor(200, 90, 40, 215) : new SKColor(30, 26, 30, 225);
                canvas.DrawRect(width * 0.8f + i * 26f, cy - 40f, 26f, 80f, barrier);
            }

        using (var debris = new SKPaint { IsAntialias = true })
            for (int i = 0; i < 24; i++)
            {
                float life = (t * 0.4f + Hash(i, 1.8f, 5f)) % 1f;
                float dx = cx + (Hash(i, 2.9f, 7f) - 0.5f) * width * 0.9f * life;
                float dy = cy - MathF.Sin(life * MathF.PI) * (60f + Hash(i, 3.7f, 3f) * 130f) + life * 90f;
                debris.Color = new SKColor(255, 190, 120, (byte)((1f - life) * 190));
                canvas.DrawRect(dx, dy, 3f + Hash(i, 4.8f, 2f) * 5f, 2f, debris);
            }
    }
}
/// <summary>Loop track: an orange track, one comet car and a shower of sparks.</summary>
internal sealed class LoopTrackVisual : VisualTheme
{
    public override string Name => "loop-track";
    public override string Title => "LOOP TRACK";
    public override SKColor Accent => new(255, 120, 30);

    public override void Draw(SKCanvas canvas, VisualFrame frame, float width, float height)
    {
        FillVertical(canvas, width, height, new SKColor(12, 6, 4), new SKColor(40, 12, 6));
        float t = (float)frame.Clock;
        float cx = width * 0.5f, cy = height * 0.52f, rx = width * 0.3f, ry = height * 0.34f;
        Glow(canvas, new SKPoint(cx, cy), width * 0.42f, new SKColor(255, 90, 20, (byte)Math.Clamp(18 + frame.Bass * 40, 0f, 255f)));

        canvas.Save();
        canvas.Translate(cx, cy);
        canvas.RotateDegrees(-10f + MathF.Sin(t * 0.3f) * 2f);
        using (var track = new SKPaint { Style = SKPaintStyle.Stroke, IsAntialias = true, StrokeCap = SKStrokeCap.Round })
        {
            track.StrokeWidth = 16f;
            track.Color = new SKColor(255, 110, 20, 255);
            canvas.DrawOval(new SKRect(-rx, -ry, rx, ry), track);
            track.StrokeWidth = 3f;
            track.Color = new SKColor(255, 220, 150, 220);
            canvas.DrawOval(new SKRect(-rx, -ry, rx, ry), track);
        }
        // A second, smaller loop tucked into the right side.
        using (var small = new SKPaint { Style = SKPaintStyle.Stroke, IsAntialias = true })
        {
            small.StrokeWidth = 9f;
            small.Color = new SKColor(255, 150, 40, 235);
            canvas.DrawOval(new SKRect(rx * 0.55f, -ry * 0.12f, rx * 1.32f, ry * 0.86f), small);
            small.StrokeWidth = 2f;
            small.Color = new SKColor(255, 225, 160, 200);
            canvas.DrawOval(new SKRect(rx * 0.55f, -ry * 0.12f, rx * 1.32f, ry * 0.86f), small);
        }
        using (var strut = new SKPaint { Style = SKPaintStyle.Stroke, IsAntialias = true, StrokeWidth = 3f, Color = new SKColor(120, 70, 40, 200) })
            for (int i = 0; i < 8; i++)
            {
                float a = i / 8f * MathF.PI * 2f;
                canvas.DrawLine(MathF.Cos(a) * rx * 0.98f, MathF.Sin(a) * ry * 0.98f, MathF.Cos(a) * rx * 0.55f, 0f, strut);
            }

        float angle = t * 2.1f;
        using (var car = new SKPaint { IsAntialias = true })
        {
            for (int i = 1; i <= 12; i++)
            {
                float trail = angle - i * 0.06f;
                car.Color = new SKColor(255, 150, 40, (byte)(210 - i * 16));
                canvas.DrawCircle(MathF.Cos(trail) * rx, MathF.Sin(trail) * ry, Math.Max(1f, 7f - i * 0.4f), car);
            }
            car.Color = new SKColor(255, 245, 210, 255);
            canvas.DrawCircle(MathF.Cos(angle) * rx, MathF.Sin(angle) * ry, 8f, car);
        }
        using (var spark = new SKPaint { IsAntialias = true, BlendMode = SKBlendMode.Plus, StrokeCap = SKStrokeCap.Round })
            for (int i = 0; i < 20; i++)
            {
                float life = (t * 1.6f + Hash(i, 2.4f, 6f)) % 1f;
                float a = Hash(i, 3.5f, 8f) * MathF.PI * 2f;
                spark.Color = new SKColor(255, 170, 60, (byte)((1f - life) * 190));
                spark.StrokeWidth = 1.6f;
                float sx = MathF.Cos(angle) * rx, sy = MathF.Sin(angle) * ry;
                canvas.DrawLine(sx, sy, sx + MathF.Cos(a) * life * 52f, sy + MathF.Sin(a) * life * 52f, spark);
            }
        canvas.Restore();
    }
}
/// <summary>Wasteland: mesas, dust devils and cracked earth under a huge desert sky.</summary>
internal sealed class WastelandVisual : VisualTheme
{
    public override string Name => "wasteland";
    public override string Title => "WASTELAND";
    public override SKColor Accent => new(226, 178, 120);

    public override void Draw(SKCanvas canvas, VisualFrame frame, float width, float height)
    {
        float t = (float)frame.Clock;
        float horizon = height * 0.62f;
        using (var sky = new SKPaint
               {
                   Shader = SKShader.CreateLinearGradient(new SKPoint(0, 0), new SKPoint(0, horizon),
                       new[] { new SKColor(26, 40, 62), new SKColor(120, 110, 110), new SKColor(236, 170, 112) },
                       new[] { 0f, 0.6f, 1f }, SKShaderTileMode.Clamp),
               })
            canvas.DrawRect(0, 0, width, horizon, sky);
        Glow(canvas, new SKPoint(width * 0.74f, horizon - 70f), 150f, new SKColor(255, 220, 160, 60));
        using (var sun = new SKPaint { IsAntialias = true, Color = new SKColor(255, 240, 210, 230) })
            canvas.DrawCircle(width * 0.74f, horizon - 70f, 22f, sun);

        using (var far = new SKPaint { IsAntialias = true, Color = new SKColor(140, 108, 118, 130) })
        using (var backdrop = new SKPath())
        {
            backdrop.MoveTo(-10f, horizon);
            for (int i = 0; i <= 10; i++)
            {
                float x = i / 10f * width;
                float peak = 26f + Hash(i, 11.2f, 4f) * 54f;
                backdrop.LineTo(x, horizon - peak);
            }
            backdrop.LineTo(width + 10f, horizon);
            backdrop.Close();
            canvas.DrawPath(backdrop, far);
        }
        for (int layer = 0; layer < 3; layer++)
        {
            float baseY = horizon - 6f + layer * 12f;
            using var mesa = new SKPaint { IsAntialias = true, Color = new SKColor(84, 62, 66).WithAlpha((byte)(210 - layer * 30)) };
            for (int i = 0; i < 4; i++)
            {
                float mw = 90f + Hash(i, layer, 2f) * 160f;
                float mh = 26f + Hash(i, layer, 4f) * 74f;
                float mx = Hash(i, layer, 6f) * width;
                using var shape = new SKPath();
                shape.MoveTo(mx, baseY);
                shape.LineTo(mx + mw * 0.12f, baseY - mh);
                shape.LineTo(mx + mw * 0.88f, baseY - mh);
                shape.LineTo(mx + mw, baseY);
                shape.Close();
                canvas.DrawPath(shape, mesa);
            }
        }

        using (var ground = new SKPaint
               {
                   Shader = SKShader.CreateLinearGradient(new SKPoint(0, horizon), new SKPoint(0, height),
                       new[] { new SKColor(160, 104, 64), new SKColor(58, 36, 28) }, null, SKShaderTileMode.Clamp),
               })
            canvas.DrawRect(0, horizon, width, height - horizon, ground);
        using (var crack = new SKPaint
               {
                   IsAntialias = true,
                   Style = SKPaintStyle.Stroke,
                   StrokeWidth = 1f,
                   Color = new SKColor(40, 24, 18, 150),
               })
            for (int i = 0; i < 16; i++)
            {
                float x = Hash(i, 1.3f, 5f) * width;
                float y = horizon + 8f + Hash(i, 2.6f, 7f) * (height - horizon - 16f);
                using var path = new SKPath();
                path.MoveTo(x, y);
                for (int j = 1; j <= 4; j++)
                    path.LineTo(x + j * (8f + Hash(i, j, 3f) * 26f) * (Hash(i, j, 9f) > 0.5f ? 1 : -1),
                        y + j * (4f + Hash(i, j, 4f) * 10f));
                canvas.DrawPath(path, crack);
            }

        // Dust devils.
        using (var dust = new SKPaint { IsAntialias = true })
            for (int devil = 0; devil < 2; devil++)
            {
                float bx = width * (0.28f + devil * 0.42f) + MathF.Sin(t * 0.3f + devil) * 30f;
                for (int i = 0; i < 24; i++)
                {
                    float f = i / 24f;
                    float y = horizon + (height - horizon) * (0.15f + f * 0.7f);
                    float spiral = f * 9f + t * (1.2f + devil * 0.3f);
                    float r = 8f + f * 58f;
                    dust.Color = new SKColor(224, 184, 136, (byte)((1f - f) * 165));
                    canvas.DrawCircle(bx + MathF.Cos(spiral) * r, y, 2.2f + f * 5f, dust);
                }
            }

        using (var haze = new SKPaint
               {
                   BlendMode = SKBlendMode.Plus,
                   Shader = SKShader.CreateLinearGradient(new SKPoint(0, horizon - 40f), new SKPoint(0, height),
                       new[] { new SKColor(255, 160, 80, 30), new SKColor(0, 0, 0, 0) }, null, SKShaderTileMode.Clamp),
               })
            canvas.DrawRect(0, horizon - 40f, width, height - horizon + 40f, haze);
    }
}
/// <summary>80s sunset: a striped sun, palms and a neon grid over a shimmering ocean.</summary>
internal sealed class PalmSunsetVisual : VisualTheme
{
    public override string Name => "palm-sunset";
    public override string Title => "PALM SUNSET";
    public override SKColor Accent => new(255, 92, 184);

    public override void Draw(SKCanvas canvas, VisualFrame frame, float width, float height)
    {
        float t = (float)frame.Clock;
        float horizon = height * 0.56f;
        using (var sky = new SKPaint
               {
                   Shader = SKShader.CreateLinearGradient(new SKPoint(0, 0), new SKPoint(0, horizon),
                       new[] { new SKColor(26, 8, 52), new SKColor(168, 30, 110), new SKColor(255, 120, 68) },
                       new[] { 0f, 0.62f, 1f }, SKShaderTileMode.Clamp),
               })
            canvas.DrawRect(0, 0, width, horizon, sky);

        float sunX = width * 0.5f, sunY = horizon - 38f, sunR = 86f;
        Glow(canvas, new SKPoint(sunX, sunY), 200f, new SKColor(255, 100, 150, (byte)Math.Clamp(40 + frame.Bass * 40, 0f, 255f)));
        using (var sun = new SKPaint
               {
                   IsAntialias = true,
                   Shader = SKShader.CreateLinearGradient(new SKPoint(0, sunY - sunR), new SKPoint(0, sunY + sunR),
                       new[] { new SKColor(255, 236, 150), new SKColor(255, 92, 150) }, null, SKShaderTileMode.Clamp),
               })
            canvas.DrawCircle(sunX, sunY, sunR, sun);
        using (var cut = new SKPaint { IsAntialias = true, Color = new SKColor(150, 30, 110, 255) })
            for (int i = 0; i < 5; i++)
                canvas.DrawRect(sunX - sunR - 2f, sunY - sunR + 28f + i * 17f, sunR * 2f + 4f, 2f + i * 1.8f, cut);

        // Ocean and its reflection.
        using (var sea = new SKPaint
               {
                   Shader = SKShader.CreateLinearGradient(new SKPoint(0, horizon), new SKPoint(0, height * 0.74f),
                       new[] { new SKColor(70, 16, 88), new SKColor(16, 6, 30) }, null, SKShaderTileMode.Clamp),
               })
            canvas.DrawRect(0, horizon, width, height * 0.74f - horizon, sea);
        using (var shimmer = new SKPaint { IsAntialias = true, BlendMode = SKBlendMode.Plus })
            for (int i = 0; i < 14; i++)
            {
                float y = horizon + 6f + i * 5f;
                float w = (30f + Hash(i, 1.6f, 3f) * 90f) * (0.6f + frame.Level * 0.7f);
                shimmer.Color = new SKColor(255, 130, 170, (byte)(40 + Hash(i, 2.7f, 5f) * 80));
                canvas.DrawRect(sunX - w * 0.5f + MathF.Sin(t + i) * 8f, y, w, 1.6f, shimmer);
            }

        // Palms.
        using (var palm = new SKPaint
               {
                   IsAntialias = true,
                   Style = SKPaintStyle.Stroke,
                   StrokeCap = SKStrokeCap.Round,
                   Color = new SKColor(12, 4, 22, 255),
               })
            for (int side = 0; side < 2; side++)
            {
                float px = side == 0 ? width * 0.14f : width * 0.86f;
                float baseY = horizon + 30f, topY = height * 0.26f;
                palm.StrokeWidth = 5f;
                using var trunk = new SKPath();
                trunk.MoveTo(px, baseY);
                trunk.QuadTo(px + (side == 0 ? 18f : -18f), (baseY + topY) * 0.5f, px + (side == 0 ? 6f : -6f), topY);
                canvas.DrawPath(trunk, palm);
                palm.StrokeWidth = 3f;
                for (int i = 0; i < 7; i++)
                {
                    float a = -2.7f + i * 0.42f;
                    canvas.DrawLine(px + (side == 0 ? 6f : -6f), topY,
                        px + (side == 0 ? 6f : -6f) + MathF.Cos(a) * 62f,
                        topY + MathF.Sin(a) * 34f + 16f, palm);
                }
            }

        // Neon grid floor.
        using (var grid = new SKPaint { IsAntialias = true, Style = SKPaintStyle.Stroke })
        {
            grid.StrokeWidth = 1.4f;
            for (int i = 0; i <= 12; i++)
            {
                grid.Color = new SKColor(255, 70, 190, (byte)Math.Clamp(50 + frame.BandAt(i / 12f) * 120, 0f, 255f));
                canvas.DrawLine(width * 0.5f + (i - 6) * 8f, height * 0.74f,
                    width * 0.5f + (i - 6) * width * 0.14f, height, grid);
            }
            for (int i = 1; i <= 7; i++)
            {
                float f = i / 7f;
                grid.Color = new SKColor(80, 220, 255, (byte)(30 + f * 80));
                canvas.DrawLine(0, height * 0.74f + MathF.Pow(f, 2.2f) * height * 0.26f, width,
                    height * 0.74f + MathF.Pow(f, 2.2f) * height * 0.26f, grid);
            }
        }
    }
}
/// <summary>Drift night: a sideways coupe, twin skid arcs, tire smoke and sparks.</summary>
internal sealed class DriftSmokeVisual : VisualTheme
{
    public override string Name => "drift-smoke";
    public override string Title => "DRIFT SMOKE";
    public override SKColor Accent => new(255, 150, 80);

    public override void Draw(SKCanvas canvas, VisualFrame frame, float width, float height)
    {
        FillVertical(canvas, width, height, new SKColor(6, 8, 12), new SKColor(14, 18, 26));
        float t = (float)frame.Clock;
        Glow(canvas, new SKPoint(width * 0.62f, height * 0.72f), 260f,
            new SKColor(255, 120, 50, (byte)Math.Clamp(26 + frame.Bass * 40, 0f, 255f)));

        // Skid arcs sweeping in from the left.
        using (var skid = new SKPaint
               {
                   IsAntialias = true,
                   Style = SKPaintStyle.Stroke,
                   StrokeCap = SKStrokeCap.Round,
                   StrokeWidth = 8f,
                   Color = new SKColor(4, 4, 8, 220),
               })
            for (int i = 0; i < 2; i++)
            {
                using var path = new SKPath();
                path.MoveTo(-40f, height * (0.9f + i * 0.03f));
                path.CubicTo(width * 0.3f, height * (0.82f + i * 0.03f), width * 0.42f, height * 0.72f,
                    width * 0.52f, height * (0.7f + i * 0.02f));
                canvas.DrawPath(path, skid);
            }

        // Tire smoke rolling off the rear.
        using (var smoke = new SKPaint { IsAntialias = true })
            for (int i = 0; i < 18; i++)
            {
                float life = (t * 0.32f + Hash(i, 1.4f, 5f)) % 1f;
                float sx = width * 0.46f - life * 260f + MathF.Sin(t * 0.8f + i) * 18f;
                float sy = height * 0.68f + Hash(i, 2.3f, 7f) * 60f - life * 80f;
                float r = 16f + life * 96f;
                smoke.Color = new SKColor(210, 216, 230, (byte)((1f - life) * (22 + frame.Level * 46)));
                canvas.DrawCircle(sx, sy, r, smoke);
            }

        // The car, kicked sideways.
        canvas.Save();
        canvas.Translate(width * 0.62f, height * 0.66f);
        canvas.RotateDegrees(-13f + MathF.Sin(t * 0.9f) * 2f);
        GameProps.Car(canvas, 0, 0, 1.25f, new SKColor(34, 44, 62), new SKColor(255, 120, 40),
            t * 3.2f, 170f + frame.KickEnv * 70f);
        canvas.Restore();

        // Sparks from the rear wheel.
        using (var spark = new SKPaint { IsAntialias = true, BlendMode = SKBlendMode.Plus, StrokeCap = SKStrokeCap.Round })
            for (int i = 0; i < 26; i++)
            {
                float life = (t * 1.9f + Hash(i, 3.1f, 9f)) % 1f;
                float a = Hash(i, 4.2f, 3f) * MathF.PI * 2f;
                spark.Color = new SKColor(255, 190, 90, (byte)((1f - life) * 220));
                spark.StrokeWidth = 1.4f;
                float bx = width * 0.44f, by = height * 0.78f;
                canvas.DrawLine(bx, by, bx + MathF.Cos(a) * life * 70f, by + MathF.Sin(a) * life * 44f, spark);
            }

        // Headlight wedge fading out toward the right edge.
        using (var beam = new SKPaint
               {
                   IsAntialias = true,
                   BlendMode = SKBlendMode.Plus,
                   Shader = SKShader.CreateLinearGradient(new SKPoint(width * 0.72f, height * 0.68f),
                       new SKPoint(width, height * 0.82f),
                       new[] { new SKColor(255, 210, 150, (byte)Math.Clamp(26 + frame.Level * 34, 0f, 255f)), new SKColor(0, 0, 0, 0) },
                       null, SKShaderTileMode.Clamp),
               })
        using (var wedge = new SKPath())
        {
            wedge.MoveTo(width * 0.72f, height * 0.67f);
            wedge.LineTo(width, height * 0.6f);
            wedge.LineTo(width, height * 0.97f);
            wedge.Close();
            canvas.DrawPath(wedge, beam);
        }
    }
}
/// <summary>Voxel world: blocky hills, drifting cubes and a square sun.</summary>
internal sealed class VoxelWorldVisual : VisualTheme
{
    public override string Name => "voxel-world";
    public override string Title => "VOXEL WORLD";
    public override SKColor Accent => new(110, 220, 100);

    public override void Draw(SKCanvas canvas, VisualFrame frame, float width, float height)
    {
        float t = (float)frame.Clock;
        using (var sky = new SKPaint
               {
                   Shader = SKShader.CreateLinearGradient(new SKPoint(0, 0), new SKPoint(0, height),
                       new[] { new SKColor(48, 120, 210), new SKColor(178, 224, 255) }, null, SKShaderTileMode.Clamp),
               })
            canvas.DrawRect(0, 0, width, height, sky);
        using (var sun = new SKPaint { IsAntialias = false, Color = new SKColor(255, 244, 160, 245) })
            canvas.DrawRect(width * 0.76f, height * 0.12f, 74f, 74f, sun);

        using (var cloud = new SKPaint { IsAntialias = false, Color = new SKColor(240, 250, 255, 210) })
            for (int i = 0; i < 5; i++)
            {
                float cx = ((Hash(i, 1.2f, 3f) * width + t * (8f + i * 2f)) % (width + 160f)) - 80f;
                float cy = height * (0.1f + Hash(i, 2.4f, 5f) * 0.22f);
                canvas.DrawRect(cx, cy, 60f, 20f, cloud);
                canvas.DrawRect(cx + 20f, cy - 16f, 42f, 20f, cloud);
                canvas.DrawRect(cx + 56f, cy + 4f, 30f, 16f, cloud);
            }

        // Terrain columns.
        float block = 64f;
        float ground = height * 0.66f;
        using (var grass = new SKPaint { IsAntialias = false, Color = new SKColor(86, 176, 76, 255) })
        using (var grassTop = new SKPaint { IsAntialias = false, Color = new SKColor(126, 214, 106, 255) })
        using (var dirt = new SKPaint { IsAntialias = false, Color = new SKColor(118, 82, 54, 255) })
        using (var dirtDark = new SKPaint { IsAntialias = false, Color = new SKColor(88, 60, 40, 255) })
            for (int col = 0; col < 18; col++)
            {
                float x = col * block;
                int cols = 1 + (int)(Hash(col, 1.9f, 4f) * 4f);
                float top = ground - (cols - 1) * block * 0.5f;
                canvas.DrawRect(x, top + 18f, block, height - top, dirt);
                canvas.DrawRect(x, top, block, 20f, grass);
                canvas.DrawRect(x, top - 6f, block, 8f, grassTop);
                canvas.DrawRect(x + block - 3f, top + 18f, 3f, height - top, dirtDark);
                for (int layer = 1; layer < cols; layer++)
                    canvas.DrawRect(x, top + 18f + layer * block * 0.6f, block, 2f, dirtDark);
            }

        // Floating blocks.
        using (var cubeTop = new SKPaint { IsAntialias = false, Color = new SKColor(150, 220, 130, 255) })
        using (var cubeSide = new SKPaint { IsAntialias = false, Color = new SKColor(100, 172, 88, 255) })
        using (var cubeFront = new SKPaint { IsAntialias = false, Color = new SKColor(128, 96, 64, 255) })
            for (int i = 0; i < 6; i++)
            {
                float s = 26f + Hash(i, 3.3f, 6f) * 22f;
                float x = width * (0.08f + Hash(i, 4.4f, 8f) * 0.84f);
                float y = height * (0.18f + Hash(i, 5.5f, 9f) * 0.28f) + MathF.Sin(t * 0.9f + i) * 10f;
                canvas.DrawRect(x, y, s, s, cubeFront);
                canvas.DrawRect(x + s, y + 6f, s * 0.3f, s * 0.9f, cubeSide);
                canvas.DrawRect(x, y - 6f, s, 8f, cubeTop);
            }

        using (var haze = new SKPaint
               {
                   Shader = SKShader.CreateLinearGradient(new SKPoint(0, ground - 80f), new SKPoint(0, height),
                       new[] { new SKColor(255, 255, 255, 0), new SKColor(160, 210, 240, 26) }, null, SKShaderTileMode.Clamp),
               })
            canvas.DrawRect(0, ground - 80f, width, height - ground + 80f, haze);
    }
}
/// <summary>Rally stage: headlights through a night forest, dust in the beams and rain.</summary>
internal sealed class RallyStageVisual : VisualTheme
{
    public override string Name => "rally-stage";
    public override string Title => "RALLY STAGE";
    public override SKColor Accent => new(255, 214, 120);

    public override void Draw(SKCanvas canvas, VisualFrame frame, float width, float height)
    {
        float t = (float)frame.Clock;
        float horizon = height * 0.5f;
        using (var sky = new SKPaint
               {
                   Shader = SKShader.CreateLinearGradient(new SKPoint(0, 0), new SKPoint(0, horizon),
                       new[] { new SKColor(6, 12, 24), new SKColor(20, 44, 60) }, null, SKShaderTileMode.Clamp),
               })
            canvas.DrawRect(0, 0, width, horizon, sky);
        Glow(canvas, new SKPoint(width * 0.7f, height * 0.18f), 120f, new SKColor(190, 230, 255, 50));
        using (var moon = new SKPaint { IsAntialias = true, Color = new SKColor(222, 240, 255, 220) })
            canvas.DrawCircle(width * 0.7f, height * 0.18f, 26f, moon);

        // Layered pines.
        using (var pine = new SKPaint { IsAntialias = true })
            for (int layer = 0; layer < 3; layer++)
            {
                pine.Color = new SKColor(8, 20, 26).WithAlpha((byte)(235 - layer * 20));
                for (int i = 0; i < 12; i++)
                {
                    float x = hashX(i, layer, width);
                    float baseY = horizon + layer * 12f;
                    float h = 110f - layer * 22f + Hash(i, layer, 3f) * 70f;
                    float w = h * 0.36f;
                    using var tree = new SKPath();
                    tree.MoveTo(x, baseY - h);
                    tree.LineTo(x - w, baseY);
                    tree.LineTo(x + w, baseY);
                    tree.Close();
                    canvas.DrawPath(tree, pine);
                }
            }

        // Dirt road and headlight cones.
        using (var road = new SKPaint
               {
                   Shader = SKShader.CreateLinearGradient(new SKPoint(0, horizon), new SKPoint(0, height),
                       new[] { new SKColor(28, 24, 22), new SKColor(56, 42, 32) }, null, SKShaderTileMode.Clamp),
               })
        {
            using var path = new SKPath();
            path.MoveTo(width * 0.5f - 22f, horizon);
            path.LineTo(width * 0.5f + 22f, horizon);
            path.LineTo(width * 0.92f, height);
            path.LineTo(width * 0.08f, height);
            path.Close();
            canvas.DrawPath(path, road);
        }
        using (var light = new SKPaint { IsAntialias = true, BlendMode = SKBlendMode.Plus })
            for (int side = -1; side <= 1; side += 2)
            {
                float ox = width * 0.5f + side * 56f;
                using var cone = new SKPath();
                cone.MoveTo(ox, height * 0.84f);
                cone.LineTo(width * 0.5f + side * width * 0.3f, horizon + 20f);
                cone.LineTo(width * 0.5f + side * width * 0.1f, horizon + 20f);
                cone.Close();
                light.Shader = SKShader.CreateLinearGradient(new SKPoint(ox, height * 0.84f),
                    new SKPoint(width * 0.5f + side * width * 0.2f, horizon),
                    new[] { new SKColor(255, 230, 170, (byte)Math.Clamp(46 + frame.Level * 50, 0f, 255f)), new SKColor(255, 230, 170, 0) },
                    null, SKShaderTileMode.Clamp);
                canvas.DrawPath(cone, light);
            }

        // Dust motes and rain.
        using (var dust = new SKPaint { IsAntialias = true, BlendMode = SKBlendMode.Plus })
            for (int i = 0; i < 60; i++)
            {
                float life = (t * 0.3f + Hash(i, 1.6f, 4f)) % 1f;
                float x = width * 0.5f + (Hash(i, 2.7f, 6f) - 0.5f) * width * 0.5f * (0.3f + life);
                float y = height * 0.8f - life * height * 0.4f + MathF.Sin(t + i) * 10f;
                dust.Color = new SKColor(255, 220, 150, (byte)((1f - life) * 60));
                canvas.DrawCircle(x, y, 1.4f + life * 2f, dust);
            }
        using (var rain = new SKPaint { IsAntialias = true, StrokeWidth = 1f })
            for (int i = 0; i < 70; i++)
            {
                float x = (Hash(i, 3.8f, 9f) * width + t * 40f) % width;
                float y = (Hash(i, 4.9f, 2f) * height + t * 300f) % height;
                rain.Color = new SKColor(170, 210, 240, (byte)(30 + Hash(i, 5.1f, 5f) * 50));
                canvas.DrawLine(x, y, x - 5f, y + 18f, rain);
            }
    }

    private static float hashX(int i, int layer, float width) => (i + 0.5f) / 12f * width + Hash(i, layer, 7f) * 40f - 20f;
}
