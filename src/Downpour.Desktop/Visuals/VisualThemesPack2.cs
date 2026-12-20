using SkiaSharp;

namespace Downpour_Desktop.Visuals;

// --------------------------------------------------------------------------- datamosh

internal sealed class DatamoshVisual : PackTheme
{
    public override string Name => "datamosh";
    public override string Title => "DATAMOSH";
    public override SKColor Accent => new(120, 255, 220);

    public override void Draw(SKCanvas canvas, VisualFrame frame, float width, float height)
    {
        canvas.Clear(new SKColor(4, 3, 8));
        float t = (float)frame.Clock;
        int seed = (int)(t * 6f);
        for (int row = 0; row < 14; row++)
        {
            float y = row / 14f * height;
            float h = height / 14f * (0.6f + Hash(row, seed, 2.2f) * 0.9f);
            float dx = (Hash(row, seed, 6.6f) - 0.5f) * (frame.Pulse * 160f + 40f);
            for (int block = 0; block < 9; block++)
            {
                float x = block / 9f * width + dx;
                float w = width / 9f * (0.5f + Hash(block, row, 4.4f) * 0.8f);
                float energy = frame.Bands[(block * 5 + row * 3) % VisualFrame.BandCount];
                var colour = Rgb(0.45f + Hash(block, row, 1.1f) * 0.5f, 0.55f, 0.3f + energy * 0.7f,
                    (byte)(20 + energy * 80));
                canvas.DrawRect(x, y, w, h, Fill(colour));
            }
            canvas.DrawRect(0, y, width, 1f, Fill(new SKColor(255, 255, 255, 18)));
        }
        for (int i = 0; i < 90; i++)
        {
            float x = Hash(i, seed, 3.9f) * width;
            float y = Hash(i, seed, 8.3f) * height;
            canvas.DrawRect(x, y, 2f + Hash(i, seed, 5.5f) * 22f, 1.2f,
                Fill(new SKColor(160, 255, 230, (byte)(30 + Hash(i, seed, 7.7f) * 90))));
        }
        using var paint = new SKPaint { IsAntialias = true, Color = new SKColor(140, 255, 225, 190) };
        canvas.DrawText("MOTION  VECTOR  LOST", 28, height - 26, SKTextAlign.Left, Micro7, paint);
    }
}

// --------------------------------------------------------------------------- fibre optic

internal sealed class FiberOpticVisual : PackTheme
{
    public override string Name => "fiber-optic";
    public override string Title => "FIBER OPTIC";
    public override SKColor Accent => new(120, 230, 255);

    public override void Draw(SKCanvas canvas, VisualFrame frame, float width, float height)
    {
        canvas.Clear(new SKColor(2, 5, 10));
        float t = (float)frame.Clock;
        int strands = 90;
        for (int i = 0; i < strands; i++)
        {
            float phase = Hash(i, 1, 2.4f) * MathF.PI * 2f;
            float hue = 0.45f + Hash(i, 2, 5.8f) * 0.35f;
            float amp = 16f + frame.Bands[i % VisualFrame.BandCount] * 40f;
            float y0 = height * (0.2f + Hash(i, 3, 7.1f) * 0.6f);
            using var path = new SKPath();
            path.MoveTo(-20f, y0);
            for (int x = 0; x <= 40; x++)
            {
                float px = x / 40f * (width + 40f) - 20f;
                float py = y0 + MathF.Sin(x * 0.22f + t * (0.8f + i % 5 * 0.2f) + phase) * amp;
                py += MathF.Sin(x * 0.07f - t * 0.4f) * 30f;
                path.LineTo(px, py);
            }
            var colour = Rgb(hue, 0.65f, 0.95f, (byte)(40 + Hash(i, 4, 1.3f) * 80));
            canvas.DrawPath(path, Stroke(colour, 0.9f));
            if (i % 4 == 0)
            {
                float tipX = width * (0.2f + Hash(i, 6, 3.3f) * 0.7f);
                float tipY = y0 + MathF.Sin(tipX * 0.02f + t) * amp;
                GlowDot(canvas, tipX, tipY, 14f, Rgb(hue, 0.5f, 1f, 120));
            }
        }
        Glow(canvas, new SKPoint(width * 0.5f, height * 0.5f), width * 0.4f, new SKColor(40, 140, 220, 24));
    }
}

// --------------------------------------------------------------------------- magnetar

internal sealed class MagnetarVisual : PackTheme
{
    public override string Name => "magnetar";
    public override string Title => "MAGNETAR";
    public override SKColor Accent => new(150, 180, 255);

    public override void Draw(SKCanvas canvas, VisualFrame frame, float width, float height)
    {
        canvas.Clear(new SKColor(1, 2, 8));
        float t = (float)frame.Clock;
        var core = new SKPoint(width * 0.5f, height * 0.5f);
        for (int i = 0; i < 120; i++)
            canvas.DrawCircle(Hash(i, 2, 3.3f) * width, Hash(i, 7, 6.1f) * height, 0.5f + Hash(i, 1, 9.2f),
                Fill(new SKColor(190, 210, 255, 90)));

        float bass = Math.Clamp(frame.Bass, 0f, 1f);
        // Dipole field lines: nested loops, tilted and slowly turning.
        for (int loop = 0; loop < 9; loop++)
        {
            float size = 46f + loop * 30f + bass * 22f;
            float tilt = t * 0.18f;
            for (int side = -1; side <= 1; side += 2)
            {
                using var path = new SKPath();
                for (int s = 0; s <= 60; s++)
                {
                    float f = s / 60f;
                    float angle = MathF.PI * f;
                    float r = size * (1f - 0.55f * MathF.Sin(angle));
                    float x = core.X + MathF.Cos(angle + tilt) * r * side;
                    float y = core.Y + MathF.Sin(angle + tilt) * r * 0.72f;
                    if (s == 0) path.MoveTo(x, y);
                    else path.LineTo(x, y);
                }
                var colour = Rgb(0.55f + loop * 0.02f, 0.6f, 1f, (byte)(70 - loop * 5));
                canvas.DrawPath(path, Stroke(colour.WithAlpha((byte)(colour.Alpha / 2)), 6f));
                canvas.DrawPath(path, Stroke(colour, 1.2f));
            }
        }

        // Particles trapped along the field.
        for (int i = 0; i < 40; i++)
        {
            float f = (t * 0.25f + i / 40f) % 1f;
            float angle = MathF.PI * f;
            float size = 120f + bass * 20f;
            float x = core.X + MathF.Cos(angle) * size;
            float y = core.Y + MathF.Sin(angle) * size * 0.72f;
            canvas.DrawCircle(x, y, 1.6f, Fill(new SKColor(210, 230, 255, 200)));
        }

        using (var shader = SKShader.CreateRadialGradient(core, 60f,
                   [new SKColor(235, 245, 255, 240), new SKColor(120, 160, 255, 170), new SKColor(20, 40, 120, 0)],
                   [0f, 0.45f, 1f], SKShaderTileMode.Clamp))
        using (var paint = new SKPaint { Shader = shader, IsAntialias = true })
            canvas.DrawCircle(core, 60f, paint);
        canvas.DrawCircle(core, 10f, Fill(new SKColor(255, 255, 255, 245)));
    }
}

// --------------------------------------------------------------------------- quasar

internal sealed class QuasarVisual : PackTheme
{
    public override string Name => "quasar";
    public override string Title => "QUASAR";
    public override SKColor Accent => new(255, 190, 120);

    public override void Draw(SKCanvas canvas, VisualFrame frame, float width, float height)
    {
        canvas.Clear(new SKColor(2, 2, 7));
        float t = (float)frame.Clock;
        var core = new SKPoint(width * 0.5f, height * 0.5f);
        for (int i = 0; i < 150; i++)
            canvas.DrawCircle(Hash(i, 3, 1.1f) * width, Hash(i, 8, 4.7f) * height, 0.5f + Hash(i, 2, 8.2f) * 1.4f,
                Fill(new SKColor(220, 210, 255, 70)));

        // Accretion disk.
        for (int i = 0; i < 5; i++)
            canvas.DrawOval(new SKRect(core.X - 130f - i * 20f, core.Y - 34f - i * 6f,
                core.X + 130f + i * 20f, core.Y + 34f + i * 6f),
                Stroke(new SKColor(255, 190, 120, (byte)(110 - i * 18)), 1.4f));
        using (var disk = SKShader.CreateLinearGradient(
                   new SKPoint(core.X - 150, core.Y), new SKPoint(core.X + 150, core.Y),
                   [new SKColor(255, 120, 60, 0), new SKColor(255, 200, 130, 150), new SKColor(255, 120, 60, 0)],
                   null, SKShaderTileMode.Clamp))
        using (var paint = new SKPaint { Shader = disk })
            canvas.DrawOval(new SKRect(core.X - 150, core.Y - 26, core.X + 150, core.Y + 26), paint);

        // Twin jets with rising knots.
        float jet = height * 0.42f + frame.Bass * height * 0.06f;
        for (int side = -1; side <= 1; side += 2)
        {
            using var cone = new SKPath();
            cone.MoveTo(core.X - 12f, core.Y);
            cone.LineTo(core.X - 60f, core.Y + side * jet);
            cone.LineTo(core.X + 60f, core.Y + side * jet);
            cone.LineTo(core.X + 12f, core.Y);
            cone.Close();
            canvas.DrawPath(cone, Fill(new SKColor(120, 200, 255, 26)));
            for (int k = 0; k < 14; k++)
            {
                float f = (k / 14f + t * 0.12f) % 1f;
                float y = core.Y + side * f * jet;
                float x = core.X + MathF.Sin(k * 2.1f + t) * (6f + f * 22f);
                canvas.DrawCircle(x, y, 2.4f - f * 1.2f, Fill(new SKColor(210, 240, 255, (byte)(190 - f * 140))));
            }
        }

        using (var shader = SKShader.CreateRadialGradient(core, 44f,
                   [new SKColor(255, 255, 250, 255), new SKColor(255, 210, 140, 200), new SKColor(255, 120, 40, 0)],
                   [0f, 0.4f, 1f], SKShaderTileMode.Clamp))
        using (var paint = new SKPaint { Shader = shader, IsAntialias = true })
            canvas.DrawCircle(core, 44f, paint);
    }
}

// --------------------------------------------------------------------------- pulsar

internal sealed class PulsarVisual : PackTheme
{
    public override string Name => "pulsar";
    public override string Title => "PULSAR";
    public override SKColor Accent => new(140, 255, 235);

    public override void Draw(SKCanvas canvas, VisualFrame frame, float width, float height)
    {
        canvas.Clear(new SKColor(1, 4, 7));
        float t = (float)frame.Clock;
        var core = new SKPoint(width * 0.5f, height * 0.5f);
        for (int i = 0; i < 170; i++)
            canvas.DrawCircle(Hash(i, 4, 2.1f) * width, Hash(i, 9, 5.5f) * height, 0.5f + Hash(i, 6, 7.7f) * 1.3f,
                Fill(new SKColor(180, 240, 255, 80)));

        float spin = t * 0.9f;
        for (int side = 0; side < 2; side++)
        {
            float angle = spin + side * MathF.PI;
            float beamLength = MathF.Min(width, height) * 0.72f + frame.Bass * 40f;
            var tip = Polar(core, angle, beamLength);
            using var beam = new SKPath();
            beam.MoveTo(core.X, core.Y);
            beam.LineTo(Polar(core, angle - 0.10f, beamLength).X, Polar(core, angle - 0.10f, beamLength).Y);
            beam.LineTo(tip);
            beam.LineTo(Polar(core, angle + 0.10f, beamLength).X, Polar(core, angle + 0.10f, beamLength).Y);
            beam.Close();
            canvas.DrawPath(beam, Fill(new SKColor(120, 255, 235, 30)));
            canvas.DrawLine(core.X, core.Y, tip.X, tip.Y, Stroke(new SKColor(170, 255, 245, 150), 2.2f));
        }

        for (int i = 1; i <= 4; i++)
        {
            float r = 60f + i * 42f + MathF.Sin(t * 0.7f + i) * 6f;
            canvas.DrawCircle(core, r, Stroke(new SKColor(90, 240, 220, (byte)(46 - i * 7)), 1.2f));
        }
        Glow(canvas, core, 70f, new SKColor(100, 255, 240, 90));
        canvas.DrawCircle(core, 8f, Fill(new SKColor(235, 255, 255, 245)));
        using var paint = new SKPaint { IsAntialias = true, Color = new SKColor(140, 240, 230, 160) };
        canvas.DrawText("PULSE  PERIOD  " + (0.7 + frame.Bass * 0.1f).ToString("0.00") + " s", 28, height - 26,
            SKTextAlign.Left, Micro7, paint);
    }
}

// --------------------------------------------------------------------------- gravity well

internal sealed class GravityWellVisual : PackTheme
{
    public override string Name => "gravity-well";
    public override string Title => "GRAVITY WELL";
    public override SKColor Accent => new(180, 160, 255);

    public override void Draw(SKCanvas canvas, VisualFrame frame, float width, float height)
    {
        canvas.Clear(new SKColor(2, 2, 7));
        float t = (float)frame.Clock;
        var mass = new SKPoint(width * 0.5f, height * 0.56f);
        float pull = 90f + frame.Bass * 40f;

        for (int i = 0; i < 110; i++)
            canvas.DrawCircle(Hash(i, 1, 4.4f) * width, Hash(i, 6, 2.8f) * height, 0.5f + Hash(i, 8, 6.3f),
                Fill(new SKColor(200, 200, 255, 70)));

        // Grid: straight lines bent toward the mass.
        for (int i = 0; i <= 24; i++)
        {
            float x = i / 24f * width;
            using var path = new SKPath();
            for (int s = 0; s <= 24; s++)
            {
                float y = s / 24f * height;
                float dx = x - mass.X, dy = y - mass.Y;
                float d = MathF.Sqrt(dx * dx + dy * dy);
                float bend = pull * pull / (d + 40f);
                float nx = x - dx / (d + 1f) * bend * 0.5f;
                float ny = y - dy / (d + 1f) * bend * 0.5f;
                if (s == 0) path.MoveTo(nx, ny);
                else path.LineTo(nx, ny);
            }
            canvas.DrawPath(path, Stroke(new SKColor(110, 120, 220, 34), 0.9f));
        }
        for (int i = 0; i <= 14; i++)
        {
            float y = i / 14f * height;
            using var path = new SKPath();
            for (int s = 0; s <= 33; s++)
            {
                float x = s / 33f * width;
                float dx = x - mass.X, dy = y - mass.Y;
                float d = MathF.Sqrt(dx * dx + dy * dy);
                float bend = pull * pull / (d + 40f);
                float nx = x - dx / (d + 1f) * bend * 0.5f;
                float ny = y - dy / (d + 1f) * bend * 0.5f;
                if (s == 0) path.MoveTo(nx, ny);
                else path.LineTo(nx, ny);
            }
            canvas.DrawPath(path, Stroke(new SKColor(90, 100, 200, 26), 0.9f));
        }

        // Orbiting matter.
        for (int i = 0; i < 60; i++)
        {
            float orbit = 40f + Hash(i, 2, 3.1f) * 220f;
            float speed = 1.6f / (0.4f + orbit / 220f);
            float a = t * speed + Hash(i, 5, 7.2f) * MathF.PI * 2f;
            var p = Polar(mass, a, orbit);
            canvas.DrawCircle(p.X, p.Y, 1f + Hash(i, 9, 1.4f) * 1.8f,
                Fill(new SKColor(200, 190, 255, (byte)(80 + Hash(i, 3, 5.9f) * 120))));
        }
        Glow(canvas, mass, 120f, new SKColor(120, 90, 255, 60));
        canvas.DrawCircle(mass, 12f, Fill(new SKColor(6, 4, 12, 255)));
        canvas.DrawCircle(mass, 13.5f, Stroke(new SKColor(200, 170, 255, 160), 1.4f));
    }
}

// --------------------------------------------------------------------------- satellite

internal sealed class SatelliteVisual : PackTheme
{
    public override string Name => "satellite";
    public override string Title => "SATELLITE";
    public override SKColor Accent => new(140, 220, 255);

    public override void Draw(SKCanvas canvas, VisualFrame frame, float width, float height)
    {
        canvas.Clear(new SKColor(1, 3, 9));
        float t = (float)frame.Clock;
        for (int i = 0; i < 180; i++)
            canvas.DrawCircle(Hash(i, 2, 6.6f) * width, Hash(i, 7, 3.2f) * height * 0.8f,
                0.4f + Hash(i, 1, 8.1f) * 1.5f, Fill(new SKColor(220, 235, 255, 90)));

        float horizon = height * 0.74f;
        using (var planet = SKShader.CreateLinearGradient(
                   new SKPoint(0, horizon), new SKPoint(0, height),
                   [new SKColor(38, 96, 140), new SKColor(8, 26, 46)], null, SKShaderTileMode.Clamp))
        using (var paint = new SKPaint { Shader = planet })
            canvas.DrawRect(0, horizon, width, height - horizon, paint);
        canvas.DrawLine(0, horizon, width, horizon, Stroke(new SKColor(140, 230, 255, 170), 2f));
        Glow(canvas, new SKPoint(width * 0.5f, horizon), width * 0.6f, new SKColor(70, 180, 255, 40));

        // Satellite body with panels, drifting slowly.
        float sx = width * 0.42f + MathF.Sin(t * 0.12f) * 26f;
        float sy = height * 0.34f + MathF.Cos(t * 0.16f) * 8f;
        canvas.Save();
        canvas.RotateDegrees(MathF.Sin(t * 0.2f) * 6f, sx, sy);
        canvas.DrawRoundRect(new SKRect(sx - 14, sy - 12, sx + 14, sy + 12), 3, 3, Fill(new SKColor(190, 205, 225, 230)));
        for (int side = -1; side <= 1; side += 2)
        {
            float px = sx + side * 16;
            canvas.DrawRect(new SKRect(px, sy - 20, px + side * 46, sy + 12), Fill(new SKColor(40, 70, 130, 235)));
            for (int cell = 0; cell < 5; cell++)
            {
                float gx = px + side * (cell * 9f + 1f);
                canvas.DrawRect(new SKRect(gx, sy - 19, gx + side * 8f, sy + 11),
                    Stroke(new SKColor(110, 190, 255, 90), 0.8f));
            }
        }
        canvas.DrawLine(sx, sy - 12, sx, sy - 30, Stroke(new SKColor(200, 220, 240, 200), 1.6f));
        canvas.Restore();
        GlowDot(canvas, sx, sy - 30, 8f, new SKColor(160, 240, 255, 140));

        // Signal arcs down to the planet.
        for (int i = 0; i < 3; i++)
        {
            float r = 40f + i * 26f + (t * 20f + i * 14f) % 22f;
            canvas.DrawCircle(sx, sy, r, Stroke(new SKColor(120, 220, 255, (byte)(70 - i * 18)), 1f));
        }
        using var paint2 = new SKPaint { IsAntialias = true, Color = new SKColor(150, 225, 255, 170) };
        canvas.DrawText($"LINK  {MathF.Round(60 + frame.Level * 39):0}%   ORBIT  LEO", 28, height - 26,
            SKTextAlign.Left, Micro7, paint2);
    }
}

// --------------------------------------------------------------------------- meteor shower

internal sealed class MeteorShowerVisual : PackTheme
{
    public override string Name => "meteor-shower";
    public override string Title => "METEOR SHOWER";
    public override SKColor Accent => new(180, 210, 255);

    public override void Draw(SKCanvas canvas, VisualFrame frame, float width, float height)
    {
        using (var sky = SKShader.CreateLinearGradient(
                   new SKPoint(0, 0), new SKPoint(0, height),
                   [new SKColor(4, 6, 20), new SKColor(10, 14, 38), new SKColor(26, 20, 40)],
                   null, SKShaderTileMode.Clamp))
        using (var paint = new SKPaint { Shader = sky })
            canvas.DrawRect(0, 0, width, height, paint);
        float t = (float)frame.Clock;
        for (int i = 0; i < 220; i++)
            canvas.DrawCircle(Hash(i, 2, 1.9f) * width, Hash(i, 7, 6.4f) * height * 0.9f,
                0.4f + Hash(i, 3, 8.8f) * 1.4f, Fill(new SKColor(220, 230, 255, 100)));

        for (int i = 0; i < 16; i++)
        {
            float speed = 220f + Hash(i, 4, 3.3f) * 260f;
            float life = 1.6f;
            float age = (t * (0.7f + Hash(i, 9, 2.7f)) + i * 0.73f) % life;
            float x = width * (0.1f + Hash(i, 1, 5.1f) * 1.1f) - age * speed * 0.7f + t * 20f;
            float y = -20f + age * speed + Hash(i, 6, 7.9f) * height * 0.2f;
            float len = 40f + speed * 0.16f;
            var a = new SKPoint(x, y);
            var b = new SKPoint(x + len * 0.62f, y - len);
            canvas.DrawLine(a, b, Stroke(new SKColor(220, 235, 255, (byte)(180 - age * 90)), 1.6f));
            GlowDot(canvas, b.X, b.Y, 12f, new SKColor(200, 225, 255, 90));
        }

        // Ridge silhouette.
        using (var ridge = new SKPath())
        {
            ridge.MoveTo(0, height);
            for (int i = 0; i <= 40; i++)
            {
                float x = i / 40f * width;
                float y = height * 0.82f - Hash(i, 2, 4.2f) * 40f - MathF.Sin(i * 0.5f) * 12f;
                ridge.LineTo(x, y);
            }
            ridge.LineTo(width, height);
            ridge.Close();
            canvas.DrawPath(ridge, Fill(new SKColor(6, 8, 16, 245)));
        }
        Glow(canvas, new SKPoint(width * 0.82f, height * 0.18f), 60f, new SKColor(220, 230, 255, 40));
        canvas.DrawCircle(width * 0.82f, height * 0.18f, 18f, Fill(new SKColor(235, 240, 255, 220)));
    }
}

// --------------------------------------------------------------------------- dune sea

internal sealed class DuneSeaVisual : PackTheme
{
    public override string Name => "dune-sea";
    public override string Title => "DUNE SEA";
    public override SKColor Accent => new(255, 190, 130);

    public override void Draw(SKCanvas canvas, VisualFrame frame, float width, float height)
    {
        using (var sky = SKShader.CreateLinearGradient(
                   new SKPoint(0, 0), new SKPoint(0, height),
                   [new SKColor(26, 14, 34), new SKColor(94, 44, 52), new SKColor(226, 142, 96)],
                   [0f, 0.55f, 1f], SKShaderTileMode.Clamp))
        using (var paint = new SKPaint { Shader = sky })
            canvas.DrawRect(0, 0, width, height, paint);
        float t = (float)frame.Clock;

        for (int moon = 0; moon < 2; moon++)
        {
            float x = width * (0.72f + moon * 0.09f);
            float y = height * (0.20f + moon * 0.05f);
            float r = moon == 0 ? 30f : 14f;
            Glow(canvas, new SKPoint(x, y), r * 4f, new SKColor(255, 216, 180, 40));
            canvas.DrawCircle(x, y, r, Fill(new SKColor(255, 226, 196, 235)));
        }

        for (int layer = 0; layer < 4; layer++)
        {
            float baseY = height * (0.52f + layer * 0.13f);
            using var dune = new SKPath();
            dune.MoveTo(0, height);
            for (int i = 0; i <= 60; i++)
            {
                float x = i / 60f * width;
                float energy = frame.Bands[(i + layer * 9) % VisualFrame.BandCount];
                float y = baseY + MathF.Sin(x * 0.008f + layer * 1.7f + t * (0.1f + layer * 0.03f)) * (16f + layer * 8f)
                    - energy * 12f;
                dune.LineTo(x, y);
            }
            dune.LineTo(width, height);
            dune.Close();
            var shade = (byte)(70 + layer * 30);
            canvas.DrawPath(dune, Fill(new SKColor(shade, (byte)(40 + layer * 12), (byte)(44 + layer * 10), 255)));
            canvas.DrawPath(dune, Stroke(new SKColor(255, 200, 160, 40), 1f));
        }

        for (int i = 0; i < 50; i++)
        {
            float x = (Hash(i, 3, 3.7f) * width + t * 26f) % width;
            float y = height * (0.55f + Hash(i, 5, 8.1f) * 0.35f) + MathF.Sin(t + i) * 4f;
            canvas.DrawRect(x, y, 3f + Hash(i, 7, 2.2f) * 9f, 1f, Fill(new SKColor(255, 220, 180, 60)));
        }
    }
}

// --------------------------------------------------------------------------- monolith

internal sealed class MonolithVisual : PackTheme
{
    public override string Name => "monolith";
    public override string Title => "MONOLITH";
    public override SKColor Accent => new(160, 200, 255);

    public override void Draw(SKCanvas canvas, VisualFrame frame, float width, float height)
    {
        canvas.Clear(new SKColor(1, 2, 6));
        float t = (float)frame.Clock;
        for (int i = 0; i < 200; i++)
            canvas.DrawCircle(Hash(i, 1, 3.9f) * width, Hash(i, 6, 7.2f) * height,
                0.4f + Hash(i, 4, 2.6f) * 1.5f, Fill(new SKColor(220, 230, 255, 100)));

        // Aurora curtains over the plain.
        for (int band = 0; band < 3; band++)
        {
            using var curtain = new SKPath();
            curtain.MoveTo(0, height * 0.16f);
            for (int i = 0; i <= 40; i++)
            {
                float x = i / 40f * width;
                float y = height * 0.12f + band * 18f
                    + MathF.Sin(x * 0.006f + t * 0.3f + band) * 26f
                    + frame.Bands[(i + band * 7) % VisualFrame.BandCount] * 18f;
                curtain.LineTo(x, y);
            }
            curtain.LineTo(width, height * 0.12f + band * 20f);
            curtain.Close();
            canvas.DrawPath(curtain, Fill(Rgb(0.42f + band * 0.09f, 0.6f, 0.7f, (byte)(26 - band * 5))));
        }

        // Plain and monolith.
        float ground = height * 0.80f;
        canvas.DrawRect(0, ground, width, height - ground, Fill(new SKColor(6, 7, 12, 255)));
        canvas.DrawLine(0, ground, width, ground, Stroke(new SKColor(140, 170, 230, 60), 1f));
        float mx = width * 0.5f;
        float mw = 54f;
        float mh = 190f + frame.Bass * 14f;
        var slab = new SKRect(mx - mw / 2, ground - mh, mx + mw / 2, ground);
        using (var face = SKShader.CreateLinearGradient(
                   new SKPoint(slab.Left, 0), new SKPoint(slab.Right, 0),
                   [new SKColor(14, 16, 24), new SKColor(4, 4, 8), new SKColor(20, 24, 34)],
                   null, SKShaderTileMode.Clamp))
        using (var paint = new SKPaint { Shader = face })
            canvas.DrawRect(slab, paint);
        canvas.DrawRect(slab, Stroke(new SKColor(150, 200, 255, 130), 1.4f));
        canvas.DrawRect(new SKRect(slab.Left - 3, slab.Top - 3, slab.Right + 3, slab.Bottom),
            Stroke(new SKColor(90, 140, 220, 50), 3f));
        Glow(canvas, new SKPoint(mx, ground), 90f, new SKColor(90, 140, 220, 40));

        for (int i = 0; i < 30; i++)
        {
            float x = Hash(i, 8, 4.4f) * width;
            float y = ground + Hash(i, 2, 6.8f) * (height - ground);
            canvas.DrawCircle(x, y, 0.8f, Fill(new SKColor(180, 200, 255, 80)));
        }
    }
}

// --------------------------------------------------------------------------- tesseract

internal sealed class TesseractVisual : PackTheme
{
    private static readonly (float X, float Y, float Z, float W)[] Corners =
    [
        (-1, -1, -1, -1), (1, -1, -1, -1), (1, 1, -1, -1), (-1, 1, -1, -1),
        (-1, -1, 1, -1), (1, -1, 1, -1), (1, 1, 1, -1), (-1, 1, 1, -1),
        (-1, -1, -1, 1), (1, -1, -1, 1), (1, 1, -1, 1), (-1, 1, -1, 1),
        (-1, -1, 1, 1), (1, -1, 1, 1), (1, 1, 1, 1), (-1, 1, 1, 1),
    ];

    public override string Name => "tesseract";
    public override string Title => "TESSERACT";
    public override SKColor Accent => new(130, 220, 255);

    public override void Draw(SKCanvas canvas, VisualFrame frame, float width, float height)
    {
        canvas.Clear(new SKColor(1, 3, 8));
        float t = (float)frame.Clock;
        float scale = MathF.Min(width, height) * 0.22f * (1f + frame.Bass * 0.08f);
        var centre = new SKPoint(width * 0.5f, height * 0.5f);
        var pts = new SKPoint[16];
        float a = t * 0.35f, b = t * 0.23f;
        for (int i = 0; i < 16; i++)
        {
            var (x, y, z, w) = Corners[i];
            float k = 2.4f / (2.4f + w);
            float px = x * MathF.Cos(a) - w * MathF.Sin(a);
            float pw = x * MathF.Sin(a) + w * MathF.Cos(a);
            float py = y * MathF.Cos(b) - z * MathF.Sin(b);
            float pz = y * MathF.Sin(b) + z * MathF.Cos(b);
            pts[i] = new SKPoint(centre.X + px * k * scale, centre.Y + py * k * scale - pw * 6f);
        }

        for (int i = 0; i < 16; i++)
        for (int j = i + 1; j < 16; j++)
        {
            int diff = 0;
            if (((i >> 0) & 1) != ((j >> 0) & 1)) diff++;
            if (((i >> 1) & 1) != ((j >> 1) & 1)) diff++;
            if (((i >> 2) & 1) != ((j >> 2) & 1)) diff++;
            if (((i >> 3) & 1) != ((j >> 3) & 1)) diff++;
            if (diff != 1) continue;
            bool inner = i < 8 && j < 8;
            var colour = inner ? new SKColor(80, 240, 255, 120) : new SKColor(180, 120, 255, 140);
            canvas.DrawLine(pts[i], pts[j], Stroke(colour, inner ? 1f : 1.6f));
        }
        for (int i = 0; i < 16; i++)
        {
            float energy = frame.Bands[i * 4 % VisualFrame.BandCount];
            GlowDot(canvas, pts[i].X, pts[i].Y, 8f + energy * 10f, Rgb(0.55f, 0.5f, 1f, 110));
            canvas.DrawCircle(pts[i], 1.8f + energy * 1.6f, Fill(new SKColor(230, 245, 255, 220)));
        }
        Glow(canvas, centre, scale * 1.2f, new SKColor(60, 160, 255, 30));
    }
}

// --------------------------------------------------------------------------- fractal tree

internal sealed class FractalTreeVisual : PackTheme
{
    public override string Name => "fractal-tree";
    public override string Title => "FRACTAL TREE";
    public override SKColor Accent => new(150, 255, 190);

    public override void Draw(SKCanvas canvas, VisualFrame frame, float width, float height)
    {
        canvas.Clear(new SKColor(2, 5, 8));
        float t = (float)frame.Clock;
        Glow(canvas, new SKPoint(width * 0.5f, height * 0.2f), width * 0.5f, new SKColor(40, 120, 90, 26));
        for (int i = 0; i < 100; i++)
            canvas.DrawCircle(Hash(i, 2, 5.7f) * width, Hash(i, 7, 1.4f) * height * 0.7f,
                0.5f + Hash(i, 3, 9.1f) * 1.4f, Fill(new SKColor(160, 230, 200, 70)));

        Branch(canvas, width * 0.5f, height + 4f, -MathF.PI / 2f, height * 0.20f, 7, 1.1f, t);
        canvas.DrawRect(0, height - 4, width, 4, Fill(new SKColor(60, 120, 90, 80)));
    }

    private void Branch(SKCanvas canvas, float x, float y, float angle, float length, int depth, float seed, float t)
    {
        if (depth <= 0) return;
        float sway = MathF.Sin(t * 0.6f + seed * 2.1f) * 0.03f * (8 - depth);
        float ex = x + MathF.Cos(angle + sway) * length;
        float ey = y + MathF.Sin(angle + sway) * length;
        float width = depth * 0.9f + 0.6f;
        var colour = depth > 3
            ? new SKColor(80, 160, 120, 200)
            : Rgb(0.35f + depth * 0.03f, 0.55f, 0.9f, 200);
        canvas.DrawLine(x, y, ex, ey, Stroke(colour, width));
        if (depth <= 2)
        {
            GlowDot(canvas, ex, ey, 10f + depth * 4f, Rgb(0.35f, 0.55f, 1f, 90));
            return;
        }
        Branch(canvas, ex, ey, angle - 0.42f - seed * 0.02f, length * 0.70f, depth - 1, seed + 0.37f, t);
        Branch(canvas, ex, ey, angle + 0.38f + seed * 0.02f, length * 0.66f, depth - 1, seed + 0.71f, t);
        if (depth % 3 == 0)
            Branch(canvas, ex, ey, angle + 0.05f, length * 0.5f, depth - 2, seed + 1.1f, t);
    }
}

// --------------------------------------------------------------------------- solar flare

internal sealed class SolarFlareVisual : PackTheme
{
    public override string Name => "solar-flare";
    public override string Title => "SOLAR FLARE";
    public override SKColor Accent => new(255, 180, 90);

    public override void Draw(SKCanvas canvas, VisualFrame frame, float width, float height)
    {
        canvas.Clear(new SKColor(6, 2, 4));
        float t = (float)frame.Clock;
        var sun = new SKPoint(width * 0.5f, height * 0.86f);
        float radius = height * 0.30f;

        for (int i = 0; i < 90; i++)
            canvas.DrawCircle(Hash(i, 4, 2.2f) * width, Hash(i, 9, 5.8f) * height * 0.6f,
                0.5f + Hash(i, 1, 7.4f) * 1.2f, Fill(new SKColor(255, 220, 190, 70)));

        Glow(canvas, sun, radius * 3.2f, new SKColor(255, 120, 40, 50));
        using (var shader = SKShader.CreateRadialGradient(sun, radius,
                   [new SKColor(255, 250, 220, 255), new SKColor(255, 180, 70, 240), new SKColor(200, 60, 20, 180)],
                   [0f, 0.62f, 1f], SKShaderTileMode.Clamp))
        using (var paint = new SKPaint { Shader = shader, IsAntialias = true })
            canvas.DrawCircle(sun, radius, paint);

        // Prominence loops above the limb.
        for (int i = 0; i < 14; i++)
        {
            float baseAngle = -MathF.PI * (0.12f + i / 18f);
            float heightBoost = 26f + frame.Bands[i * 4 % VisualFrame.BandCount] * 90f;
            var p0 = Polar(sun, baseAngle, radius * 0.98f);
            var p1 = Polar(sun, baseAngle + 0.12f, radius * 0.98f);
            using var loop = new SKPath();
            loop.MoveTo(p0);
            loop.CubicTo(
                p0.X + MathF.Cos(baseAngle) * heightBoost, p0.Y + MathF.Sin(baseAngle) * heightBoost - 40f,
                p1.X + MathF.Cos(baseAngle) * heightBoost, p1.Y + MathF.Sin(baseAngle) * heightBoost - 40f,
                p1.X, p1.Y);
            canvas.DrawPath(loop, Stroke(new SKColor(255, 140, 60, 90), 2.2f));
        }

        for (int i = 0; i < 40; i++)
        {
            float a = -MathF.PI + Hash(i, 3, 6.6f) * MathF.PI;
            float dist = radius + Hash(i, 6, 2.9f) * 220f + (t * 12f + i * 7f) % 40f;
            var p = Polar(sun, a, dist);
            canvas.DrawCircle(p.X, p.Y, 1f + Hash(i, 8, 4.4f) * 2f,
                Fill(new SKColor(255, 190, 120, (byte)(90 - Hash(i, 2, 1.1f) * 60))));
        }

        using var label = new SKPaint { IsAntialias = true, Color = new SKColor(255, 220, 180, 150) };
        canvas.DrawText("CORONA  " + MathF.Round(1 + frame.Level * 8f).ToString("0.0") + " MK", 28, 40,
            SKTextAlign.Left, Micro7, label);
    }
}

// --------------------------------------------------------------------------- abyss

internal sealed class AbyssVisual : PackTheme
{
    public override string Name => "abyss";
    public override string Title => "ABYSS";
    public override SKColor Accent => new(90, 220, 240);

    public override void Draw(SKCanvas canvas, VisualFrame frame, float width, float height)
    {
        using (var sea = SKShader.CreateLinearGradient(
                   new SKPoint(0, 0), new SKPoint(0, height),
                   [new SKColor(10, 40, 60), new SKColor(4, 14, 26), new SKColor(1, 3, 8)],
                   [0f, 0.45f, 1f], SKShaderTileMode.Clamp))
        using (var paint = new SKPaint { Shader = sea })
            canvas.DrawRect(0, 0, width, height, paint);
        float t = (float)frame.Clock;

        // Light shafts from the surface.
        for (int i = 0; i < 8; i++)
        {
            float x = width * (0.1f + i * 0.11f);
            using var ray = new SKPath();
            ray.MoveTo(x, 0);
            ray.LineTo(x + 40f, 0);
            ray.LineTo(x + 150f + i * 6f, height * 0.8f);
            ray.LineTo(x + 60f, height * 0.8f);
            ray.Close();
            canvas.DrawPath(ray, Fill(new SKColor(120, 220, 240, (byte)(8 + i % 3 * 4))));
        }

        // Jellyfish drifting upward.
        for (int i = 0; i < 7; i++)
        {
            float x = width * (0.12f + Hash(i, 2, 4.4f) * 0.76f) + MathF.Sin(t * 0.3f + i) * 14f;
            float y = height * (0.25f + Hash(i, 7, 8.7f) * 0.6f) - (t * 6f + i * 20f) % 60f;
            float r = 14f + Hash(i, 4, 1.3f) * 16f;
            Glow(canvas, new SKPoint(x, y), r * 3f, new SKColor(90, 230, 240, 40));
            canvas.DrawOval(new SKRect(x - r, y - r * 0.6f, x + r, y + r * 0.6f), Fill(new SKColor(140, 240, 245, 60)));
            for (int tentacle = 0; tentacle < 7; tentacle++)
            {
                float tx = x + (tentacle - 3) * r * 0.22f;
                using var path = new SKPath();
                path.MoveTo(tx, y + r * 0.4f);
                path.QuadTo(tx + MathF.Sin(t + tentacle) * 8f, y + r * 1.4f, tx + MathF.Sin(t * 0.7f + tentacle) * 12f,
                    y + r * 2.4f);
                canvas.DrawPath(path, Stroke(new SKColor(110, 235, 245, 60), 0.9f));
            }
        }

        for (int i = 0; i < 90; i++)
        {
            float x = Hash(i, 6, 3.2f) * width;
            float y = height - ((t * 5f + i * 17f) % height);
            canvas.DrawCircle(x, y, 0.6f + Hash(i, 3, 9.8f) * 1.4f, Fill(new SKColor(140, 245, 255, 90)));
        }
        Glow(canvas, new SKPoint(width * 0.5f, height * 0.9f), width * 0.5f, new SKColor(20, 120, 160, 24));
    }
}

// --------------------------------------------------------------------------- mandala family

internal sealed class MandalaVisual : PackTheme
{
    private readonly string _name;
    private readonly string _title;
    private readonly int _petals;
    private readonly float _hue;
    private readonly float _speed;

    public MandalaVisual(string name, string title, int petals, float hue, float speed)
    {
        _name = name;
        _title = title;
        _petals = petals;
        _hue = hue;
        _speed = speed;
    }

    public override string Name => _name;
    public override string Title => _title;
    public override SKColor Accent => Rgb(_hue, 0.6f, 1f);

    public override void Draw(SKCanvas canvas, VisualFrame frame, float width, float height)
    {
        canvas.Clear(new SKColor(3, 3, 9));
        float t = (float)frame.Clock;
        var centre = new SKPoint(width * 0.5f, height * 0.5f);
        float unit = MathF.Min(width, height) * 0.44f;
        float bass = Math.Clamp(frame.Bass, 0f, 1f);
        float breathe = 1f + bass * 0.065f;

        // Deep field and concentric guide rings give the flower a place to sit, even in a quiet passage.
        Glow(canvas, centre, unit * 0.52f, Rgb(_hue + 0.08f, 0.65f, 1f, 30));
        for (int ring = 0; ring < 4; ring++)
        {
            float guide = unit * (0.22f + ring * 0.19f);
            canvas.DrawCircle(centre, guide, Stroke(Rgb(_hue, 0.45f, 1f, (byte)(16 + ring * 4)), 0.8f));
        }

        // Faint radial rays tie the petal rings together and add fine detail at 960 x 540.
        for (int i = 0; i < _petals * 2; i++)
        {
            float a = i / (_petals * 2f) * MathF.PI * 2f + t * _speed * 0.12f;
            canvas.DrawLine(
                Polar(centre, a, unit * 0.12f),
                Polar(centre, a, unit * (0.92f + bass * 0.025f)),
                Stroke(Rgb(_hue, 0.4f, 0.9f, 13), 0.7f));
        }

        for (int ring = 0; ring < 4; ring++)
        {
            int petals = _petals + ring * 4;
            float radius = unit * (0.24f + ring * 0.19f) * breathe;
            float rotation = t * _speed * (ring % 2 == 0 ? 1f : -0.8f) + ring * 0.2f;
            for (int p = 0; p < petals; p++)
            {
                float a = p / (float)petals * MathF.PI * 2f + rotation;
                float len = radius * (0.42f + frame.Bands[(p * 3 + ring) % VisualFrame.BandCount] * 0.34f);
                var tip = Polar(centre, a, radius + len);
                var side1 = Polar(centre, a + 0.16f, radius + len * 0.25f);
                var side2 = Polar(centre, a - 0.16f, radius + len * 0.25f);
                using var petal = new SKPath();
                petal.MoveTo(Polar(centre, a, radius));
                petal.CubicTo(side1, tip, tip);
                petal.CubicTo(tip, side2, Polar(centre, a, radius));
                petal.Close();
                var colour = Rgb(_hue + ring * 0.03f + p * 0.004f, 0.62f, 0.95f, (byte)(70 + ring * 16));
                canvas.DrawPath(petal, Stroke(colour.WithAlpha(30), 3f));
                canvas.DrawPath(petal, Stroke(colour, 1f));
            }
        }

        for (int i = 0; i < _petals * 6; i++)
        {
            float a = i / (_petals * 6f) * MathF.PI * 2f - t * _speed * 0.4f;
            canvas.DrawCircle(Polar(centre, a, unit * 0.94f).X, Polar(centre, a, unit * 0.94f).Y,
                1f + frame.Bands[i % VisualFrame.BandCount] * 2.2f,
                Fill(Rgb(_hue, 0.4f, 1f, 150)));
        }
        for (int i = 0; i < _petals; i++)
        {
            float a = i / (float)_petals * MathF.PI * 2f + t * _speed * 0.55f;
            var bead = Polar(centre, a, unit * (1.01f + bass * 0.012f));
            canvas.DrawCircle(bead, 1.3f + frame.Bands[(i * 5) % VisualFrame.BandCount] * 2.1f,
                Fill(Rgb(_hue + 0.08f, 0.35f, 1f, 170)));
        }

        // Per-instance evolving crown: a rotating, bass-reactive polygon whose vertex count and
        // rotation direction come from this mandala's own petal count and speed, so each of the
        // five mandalas breathes with a different rhythm.
        {
            int crownVerts = Math.Max(3, _petals / 2);
            float crownR = unit * (1.05f + bass * 0.06f + MathF.Sin(t * _speed * 1.3f) * 0.04f);
            float crownRot = t * _speed * (_petals % 2 == 0 ? 1f : -1f) * 0.6f;
            using var crown = new SKPath();
            for (int i = 0; i <= crownVerts; i++)
            {
                float a = crownRot + i / (float)crownVerts * MathF.PI * 2f;
                float r = crownR + MathF.Sin(a * (_petals % 5 + 2) + t * _speed * 2f) * (4f + bass * 8f);
                var pt = Polar(centre, a, r);
                if (i == 0) crown.MoveTo(pt); else crown.LineTo(pt);
            }
            crown.Close();
            canvas.DrawPath(crown, Stroke(Rgb(_hue + 0.15f, 0.5f, 1f, (byte)(40 + bass * 40)), 1.2f));
            for (int i = 0; i < crownVerts; i++)
            {
                float a = crownRot + i / (float)crownVerts * MathF.PI * 2f;
                float r = crownR + MathF.Sin(a * (_petals % 5 + 2) + t * _speed * 2f) * (4f + bass * 8f);
                var pt = Polar(centre, a, r);
                GlowDot(canvas, pt.X, pt.Y, 3f + bass * 2f, Rgb(_hue + 0.15f, 0.5f, 1f, 150));
            }
        }

        // Layered core: a bright seed, two fine rings and six short inner petals.
        canvas.DrawCircle(centre, 10f + bass * 6f, Fill(Rgb(_hue, 0.35f, 1f, 220)));
        canvas.DrawCircle(centre, 17f + bass * 7f, Stroke(Rgb(_hue + 0.05f, 0.35f, 1f, 120), 1f));
        canvas.DrawCircle(centre, 25f + bass * 9f, Stroke(Rgb(_hue, 0.4f, 1f, 55), 0.8f));
        for (int i = 0; i < 6; i++)
        {
            float a = i / 6f * MathF.PI * 2f - t * _speed * 0.8f;
            canvas.DrawLine(Polar(centre, a, 12f), Polar(centre, a, 24f + bass * 8f),
                Stroke(Rgb(_hue + 0.1f, 0.3f, 1f, 95), 0.9f));
        }
    }
}

// --------------------------------------------------------------------------- constellation family

internal sealed class ConstellationVisual : PackTheme
{
    private readonly string _name;
    private readonly string _title;
    private readonly float _hue;
    private readonly float _seed;
    private readonly float _link;

    public ConstellationVisual(string name, string title, float hue, float seed, float link)
    {
        _name = name;
        _title = title;
        _hue = hue;
        _seed = seed;
        _link = link;
    }

    public override string Name => _name;
    public override string Title => _title;
    public override SKColor Accent => Rgb(_hue, 0.55f, 1f);

    public override void Draw(SKCanvas canvas, VisualFrame frame, float width, float height)
    {
        canvas.Clear(new SKColor(2, 3, 8));
        float t = (float)frame.Clock;
        int count = 46;
        var xs = new float[count];
        var ys = new float[count];
        for (int i = 0; i < count; i++)
        {
            xs[i] = width * (0.06f + Hash(i, _seed, 3.3f) * 0.88f);
            ys[i] = height * (0.08f + Hash(i, _seed + 2, 7.7f) * 0.84f);
        }
        float bass = Math.Clamp(frame.Bass, 0f, 1f);

        // A dust field and a soft centre wash: the sky should read as deep, not as a blank canvas.
        for (int i = 0; i < 60; i++)
        {
            float x = Hash(i, _seed + 11, 4.4f) * width;
            float y = Hash(i, _seed + 13, 8.8f) * height;
            float twinkle = 0.65f + MathF.Sin(t * 0.8f + i * 1.3f) * 0.35f;
            canvas.DrawCircle(x, y, 0.45f + Hash(i, _seed + 7, 2.2f) * 1.1f * twinkle,
                Fill(Rgb(_hue + 0.1f, 0.35f, 1f, (byte)(26 + Hash(i, _seed + 3, 5.5f) * 42))));
        }
        Glow(canvas, new SKPoint(width * 0.5f, height * 0.5f), width * 0.42f, Rgb(_hue, 0.6f, 1f, 18));

        for (int i = 0; i < count; i++)
        for (int j = i + 1; j < count; j++)
        {
            float dx = xs[i] - xs[j], dy = ys[i] - ys[j];
            float d = MathF.Sqrt(dx * dx + dy * dy);
            if (d > _link) continue;
            byte alpha = (byte)((1f - d / _link) * (62f + bass * 30f));
            canvas.DrawLine(xs[i], ys[i], xs[j], ys[j],
                Stroke(Rgb(_hue, 0.5f, 0.9f, alpha), 0.7f + bass * 0.35f));
        }
        for (int i = 0; i < count; i++)
        {
            float twinkle = 0.7f + MathF.Sin(t * 1.3f + i * 1.7f) * 0.3f;
            float r = (1.2f + Hash(i, _seed + 5, 2.1f) * 2.2f) * twinkle
                + frame.Bands[i % VisualFrame.BandCount] * 2.4f;
            SKColor star = i % 7 == 0
                ? new SKColor(255, 226, 184, 220)
                : new SKColor(232, 240, 255, 210);
            canvas.DrawCircle(xs[i], ys[i], r, Fill(star));
            Glow(canvas, new SKPoint(xs[i], ys[i]), r * 6f, Rgb(_hue, 0.4f, 1f, 40));
            if (i % 11 == 0)
            {
                float spike = r * 3.6f;
                canvas.DrawLine(xs[i] - spike, ys[i], xs[i] + spike, ys[i],
                    Stroke(new SKColor(235, 245, 255, 60), 0.7f));
                canvas.DrawLine(xs[i], ys[i] - spike, xs[i], ys[i] + spike,
                    Stroke(new SKColor(235, 245, 255, 60), 0.7f));
            }
        }

        // Per-instance evolving nebula: a drifting, bass-reactive cloud whose position, size and
        // hue phase come from this constellation's own seed and link distance, so each of the five
        // skies has its own weather.
        {
            float nebulaX = width * (0.25f + 0.5f * Hash(0, _seed + 17, 3.1f)) + MathF.Sin(t * 0.27f + _seed) * 40f;
            float nebulaY = height * (0.20f + 0.45f * Hash(1, _seed + 19, 7.3f)) + MathF.Cos(t * 0.21f + _seed * 1.3f) * 30f;
            float nebulaR = MathF.Min(width, height) * (0.16f + 0.10f * Hash(2, _seed + 23, 5.5f)) * (1f + bass * 0.35f);
            for (int i = 0; i < 6; i++)
            {
                float r = nebulaR * (0.4f + i * 0.12f);
                Glow(canvas, new SKPoint(nebulaX, nebulaY), r,
                    Rgb(_hue + i * 0.04f + t * 0.03f, 0.55f, 0.9f, (byte)(14 + bass * 16 - i * 2)));
            }
            using var ring = new SKPath();
            int verts = 7 + (int)(_seed * 3) % 5;
            float rot = t * 0.18f * (_seed > 5f ? -1f : 1f);
            for (int i = 0; i <= verts; i++)
            {
                float a = rot + i / (float)verts * MathF.PI * 2f;
                float r = nebulaR * (0.55f + MathF.Sin(a * 3f + t * 0.6f) * 0.18f);
                var pt = Polar(new SKPoint(nebulaX, nebulaY), a, r);
                if (i == 0) ring.MoveTo(pt); else ring.LineTo(pt);
            }
            ring.Close();
            canvas.DrawPath(ring, Stroke(Rgb(_hue + 0.08f, 0.4f, 1f, (byte)(30 + bass * 25)), 0.9f));
        }

        // A named hero asterism: a diamond of four companions around a bright core.
        var hero = new SKPoint(width * 0.5f + MathF.Sin(_seed) * 40f, height * 0.30f);
        var companions = new[]
        {
            Polar(hero, -2.55f, 23f + bass * 4f),
            Polar(hero, -0.9f, 34f + bass * 5f),
            Polar(hero, 1.05f, 27f + bass * 4f),
            Polar(hero, 2.35f, 31f + bass * 5f),
        };
        for (int i = 0; i < companions.Length; i++)
        {
            var a = companions[i];
            var b = companions[(i + 1) % companions.Length];
            canvas.DrawLine(a, b, Stroke(Rgb(_hue + 0.03f, 0.45f, 1f, 74), 0.9f));
            canvas.DrawLine(hero, a, Stroke(Rgb(_hue, 0.4f, 1f, 34), 0.7f));
            canvas.DrawCircle(a, 1.8f, Fill(new SKColor(255, 247, 226, 230)));
        }
        Glow(canvas, hero, 18f + bass * 5f, Rgb(_hue, 0.35f, 1f, 34));
        canvas.DrawCircle(hero, 3.2f, Fill(new SKColor(255, 255, 255, 245)));
        canvas.DrawLine(hero.X - 16, hero.Y, hero.X + 16, hero.Y, Stroke(new SKColor(230, 240, 255, 82), 0.8f));
        canvas.DrawLine(hero.X, hero.Y - 16, hero.X, hero.Y + 16, Stroke(new SKColor(230, 240, 255, 82), 0.8f));
    }
}

// --------------------------------------------------------------------------- ribbon family

internal sealed class RibbonVisual : PackTheme
{
    private readonly string _name;
    private readonly string _title;
    private readonly float _hue;
    private readonly float _twist;
    private readonly int _ribbons;

    public RibbonVisual(string name, string title, float hue, float twist, int ribbons)
    {
        _name = name;
        _title = title;
        _hue = hue;
        _twist = twist;
        _ribbons = ribbons;
    }

    public override string Name => _name;
    public override string Title => _title;
    public override SKColor Accent => Rgb(_hue, 0.6f, 1f);

    public override void Draw(SKCanvas canvas, VisualFrame frame, float width, float height)
    {
        canvas.Clear(new SKColor(2, 4, 10));
        float t = (float)frame.Clock;
        for (int r = 0; r < _ribbons; r++)
        {
            float offset = r / (float)_ribbons;
            float amp = height * (0.10f + offset * 0.10f) * (1f + frame.Bass * 0.4f);
            float yBase = height * (0.24f + offset * 0.52f);
            using var path = new SKPath();
            for (int i = 0; i <= 80; i++)
            {
                float x = i / 80f * width;
                float y = yBase + MathF.Sin(x * 0.009f + t * _twist + r * 1.2f) * amp
                    + MathF.Sin(x * 0.021f - t * _twist * 1.3f) * amp * 0.35f;
                if (i == 0) path.MoveTo(x, y);
                else path.LineTo(x, y);
            }
            var colour = Rgb(_hue + r * 0.035f, 0.62f, 0.95f, (byte)(120 - r * 10));
            canvas.DrawPath(path, Stroke(colour.WithAlpha(28), 18f));
            canvas.DrawPath(path, Stroke(colour, 2.2f));
        }
        // Per-instance evolving threads: thinner, faster ribbons that weave between the main
        // ones, with a phase and crossing count derived from this ribbon's twist and count, so
        // each of the five ribbons has its own weave.
        for (int r = 0; r < _ribbons + 2; r++)
        {
            float offset = r / (float)(_ribbons + 2);
            float amp = height * (0.04f + offset * 0.06f) * (1f + frame.Mid * 0.3f);
            float yBase = height * (0.18f + offset * 0.64f);
            using var path = new SKPath();
            for (int i = 0; i <= 60; i++)
            {
                float x = i / 60f * width;
                float y = yBase + MathF.Sin(x * 0.013f - t * _twist * 1.7f + r * 0.9f) * amp
                    + MathF.Cos(x * 0.031f + t * _twist * 0.9f + r * 2.1f) * amp * 0.4f;
                if (i == 0) path.MoveTo(x, y); else path.LineTo(x, y);
            }
            var colour = Rgb(_hue + 0.15f + r * 0.02f, 0.55f, 0.9f, (byte)(55 - r * 4));
            canvas.DrawPath(path, Stroke(colour, 0.9f));
        }

        for (int i = 0; i < 60; i++)
        {
            float x = Hash(i, 3, 4.1f) * width;
            float y = Hash(i, 7, 8.2f) * height;
            canvas.DrawCircle(x, y, 0.6f + Hash(i, 2, 1.9f) * 1.4f,
                Fill(Rgb(_hue + 0.1f, 0.4f, 1f, 80)));
        }
        Glow(canvas, new SKPoint(width * 0.5f, height * 0.5f), width * 0.5f, Rgb(_hue, 0.6f, 1f, 18));
    }
}

// --------------------------------------------------------------------------- pixel family

internal sealed class PixelVisual : PackTheme
{
    private readonly string _name;
    private readonly string _title;
    private readonly float _hue;
    private readonly int _block;
    private readonly float _fall;

    public PixelVisual(string name, string title, float hue, int block, float fall)
    {
        _name = name;
        _title = title;
        _hue = hue;
        _block = block;
        _fall = fall;
    }

    public override string Name => _name;
    public override string Title => _title;
    public override SKColor Accent => Rgb(_hue, 0.65f, 1f);

    public override void Draw(SKCanvas canvas, VisualFrame frame, float width, float height)
    {
        canvas.Clear(new SKColor(3, 3, 8));
        float t = (float)frame.Clock;
        int cols = (int)(width / _block);
        int rows = (int)(height / _block);
        for (int x = 0; x < cols; x++)
        {
            float energy = frame.Bands[x % VisualFrame.BandCount];
            float columnHeight = (2 + energy * (rows - 4)) * _block;
            float drift = (t * _fall * (0.4f + x % 5 * 0.15f)) % (height + _block * 4);
            for (int y = 0; y < rows; y++)
            {
                float py = y * _block;
                float lit = MathF.Max(0f, 1f - MathF.Abs(py - (height - columnHeight + drift % height)) / (height * 0.35f));
                if (lit <= 0.03f) continue;
                var colour = Rgb(_hue + x * 0.003f + y * 0.002f, 0.55f, 0.4f + lit * 0.6f, (byte)(lit * 180));
                canvas.DrawRect(x * _block + 1, py + 1, _block - 2, _block - 2, Fill(colour));
            }
        }
        // Per-instance evolving scan: a horizontal band that sweeps at a speed derived from this
        // pixel theme's fall rate and block size, so each of the five pixel scenes scans differently.
        {
            float scanY = (t * (_fall * 60f + _block * 2f)) % height;
            float scanH = _block * (2f + frame.Bass * 3f);
            using var shade = SKShader.CreateLinearGradient(
                new SKPoint(0, scanY - scanH), new SKPoint(0, scanY + scanH),
                new[] { SKColors.Transparent, Rgb(_hue + 0.2f, 0.6f, 1f, 90), SKColors.Transparent },
                null, SKShaderTileMode.Clamp);
            using var paint = new SKPaint { Shader = shade };
            canvas.DrawRect(0, scanY - scanH, width, scanH * 2f, paint);
        }

        // Per-instance evolving clusters: larger blocks that drift sideways, count and speed
        // derived from this theme's block size and hue.
        for (int i = 0; i < 12 + _block % 6; i++)
        {
            float x = (t * (8f + Hash(i, 9, 4.4f) * 16f) + i * (_block * 3f + 17f)) % (width + _block * 4) - _block * 2;
            float y = Hash(i, 2, 7.1f) * (height - _block * 4) + MathF.Sin(t * 0.4f + i) * 6f;
            canvas.DrawRect(x, y, _block * 2, _block * 2, Fill(Rgb(_hue + 0.15f + i * 0.04f, 0.5f, 0.7f + frame.Bands[i % VisualFrame.BandCount] * 0.3f, (byte)(60 + frame.Bands[i % VisualFrame.BandCount] * 120))));
        }

        for (int i = 0; i < 40; i++)
        {
            float x = Hash(i, 4, 2.7f) * width;
            float y = (t * (20f + Hash(i, 1, 6.3f) * 40f) + i * 30f) % height;
            canvas.DrawRect(x, y, _block, _block, Fill(Rgb(_hue + 0.3f, 0.5f, 1f, 90)));
        }
    }
}

// --------------------------------------------------------------------------- orbit family

internal sealed class OrbitVisual : PackTheme
{
    private readonly string _name;
    private readonly string _title;
    private readonly float _hue;
    private readonly int _planets;
    private readonly float _speed;

    public OrbitVisual(string name, string title, float hue, int planets, float speed)
    {
        _name = name;
        _title = title;
        _hue = hue;
        _planets = planets;
        _speed = speed;
    }

    public override string Name => _name;
    public override string Title => _title;
    public override SKColor Accent => Rgb(_hue, 0.55f, 1f);

    public override void Draw(SKCanvas canvas, VisualFrame frame, float width, float height)
    {
        canvas.Clear(new SKColor(2, 3, 8));
        float t = (float)frame.Clock;
        var centre = new SKPoint(width * 0.5f, height * 0.5f);
        for (int i = 0; i < 130; i++)
            canvas.DrawCircle(Hash(i, 3, 3.3f) * width, Hash(i, 8, 6.1f) * height,
                0.4f + Hash(i, 2, 9.7f) * 1.2f, Fill(new SKColor(200, 220, 255, 80)));

        Glow(canvas, centre, 100f, Rgb(_hue, 0.6f, 1f, 40));
        canvas.DrawCircle(centre, 12f + frame.Bass * 4f, Fill(new SKColor(255, 245, 215, 240)));

        for (int i = 0; i < _planets; i++)
        {
            float radius = 46f + i * 34f;
            float tilt = 0.6f + i * 0.05f;
            using (var orbit = new SKPath())
            {
                orbit.AddOval(new SKRect(centre.X - radius, centre.Y - radius * tilt,
                    centre.X + radius, centre.Y + radius * tilt));
                canvas.DrawPath(orbit, Stroke(Rgb(_hue, 0.4f, 0.9f, 36), 1f));
            }
            float a = t * _speed / (0.6f + i * 0.3f) + i * 1.4f;
            float x = centre.X + MathF.Cos(a) * radius;
            float y = centre.Y + MathF.Sin(a) * radius * tilt;
            float size = 3f + (i % 3) * 1.8f + frame.Bands[i * 5 % VisualFrame.BandCount] * 4f;
            canvas.DrawCircle(x, y, size, Fill(Rgb(_hue + i * 0.06f, 0.55f, 1f, 235)));
            if (i % 2 == 0)
                canvas.DrawOval(new SKRect(x - size * 2.2f, y - size * 0.5f, x + size * 2.2f, y + size * 0.5f),
                    Stroke(Rgb(_hue + i * 0.06f, 0.4f, 0.9f, 90), 0.9f));
        }

        // Per-instance evolving comets: trailing arcs that follow each planet at a speed and
        // length derived from this orbit's planet count and speed, so each of the five orbits
        // has its own resonance.
        for (int i = 0; i < _planets; i++)
        {
            float radius = 46f + i * 34f;
            float tilt = 0.6f + i * 0.05f;
            float a = t * _speed / (0.6f + i * 0.3f) + i * 1.4f;
            float x = centre.X + MathF.Cos(a) * radius;
            float y = centre.Y + MathF.Sin(a) * radius * tilt;
            using var trail = new SKPath();
            for (int s2 = 0; s2 <= 12; s2++)
            {
                float sa = a - s2 * 0.12f * (1f + i * 0.15f);
                float sx = centre.X + MathF.Cos(sa) * radius;
                float sy = centre.Y + MathF.Sin(sa) * radius * tilt;
                if (s2 == 0) trail.MoveTo(sx, sy); else trail.LineTo(sx, sy);
            }
            canvas.DrawPath(trail, Stroke(Rgb(_hue + i * 0.06f, 0.5f, 1f, (byte)(120 - i * 12)), 1.6f + frame.Bass * 1.2f));
            Glow(canvas, new SKPoint(x, y), 6f + frame.Bands[i * 5 % VisualFrame.BandCount] * 4f,
                Rgb(_hue + i * 0.06f, 0.5f, 1f, 60));
        }

        // Per-instance resonance ring: a slowly pulsing outer ellipse whose eccentricity and
        // rotation come from this orbit's speed.
        {
            float r = MathF.Min(width, height) * 0.42f * (1f + MathF.Sin(t * _speed * 0.5f) * 0.06f);
            float tilt = 0.35f + _speed * 0.08f;
            canvas.Save();
            canvas.RotateDegrees(t * _speed * 6f, centre.X, centre.Y);
            using var ring = new SKPath();
            ring.AddOval(new SKRect(centre.X - r, centre.Y - r * tilt, centre.X + r, centre.Y + r * tilt));
            canvas.DrawPath(ring, Stroke(Rgb(_hue + 0.2f, 0.45f, 0.9f, (byte)(24 + frame.Bass * 20)), 1.1f));
            canvas.Restore();
        }
    }
}
