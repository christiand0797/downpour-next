using System.Diagnostics;
using SkiaSharp;

namespace Downpour_Desktop.Visuals;

/// <summary>
/// The Visuals engine: owns the speaker taps, the analyzer and the theme show, and draws one frame at a time through
/// <see cref="VisualPresentation"/>. No console window and no external process: this is the same WinUI process as
/// Downpour, so the performance pages keep updating while the visuals run.
/// </summary>
internal sealed class NativeVisualsSession : IDisposable
{
    private readonly float[] _left = new float[2048];
    private readonly float[] _right = new float[2048];
    private readonly Stopwatch _clock = new();
    private readonly VisualPresentation _presentation = new();
    private IAudioSource? _source;
    private VisualAudioAnalyzer? _analyzer;
    private VisualShow? _show;
    private VisualFrame? _frame;
    private double _lastTick;
    private float _fps = 30f;

    public bool Running { get; private set; }
    public bool Demo { get; private set; }
    public string Title => _show?.CurrentTitle ?? "VISUALS";
    public string SourceLabel => Demo || _source is null ? "demo track" : _source.Label;

    /// <summary>Start capture and the show. Returns false with a reason when even the demo cannot run.</summary>
    public bool Start(IReadOnlyList<string>? themes, out string message)
    {
        Stop();
        var loopback = new LoopbackAudioSource();
        if (loopback.Start())
        {
            _source = loopback;
            Demo = false;
            message = $"Following {loopback.Label} ({loopback.OutputCount} outputs)";
        }
        else
        {
            var reason = loopback.Error ?? "loopback unavailable";
            loopback.Dispose();
            _source = new DemoAudioSource();
            _source.Start();
            Demo = true;
            message = $"Demo track · {reason}";
        }

        _analyzer = new VisualAudioAnalyzer(Math.Max(8000, _source.SampleRate));
        _show = new VisualShow(themes);
        _show.Resize(VisualLayout.Width, VisualLayout.Height);
        _clock.Restart();
        _lastTick = 0;
        _frame = null;
        _fps = 30f;
        Running = true;
        return true;
    }

    public void SetThemes(IReadOnlyList<string>? themes)
    {
        if (!Running) return;
        _show = new VisualShow(themes);
        _show.Resize(VisualLayout.Width, VisualLayout.Height);
    }

    public void Skip() => _show?.Skip();

    /// <summary>Advance audio analysis and the theme timer. Call from the UI thread before <see cref="Draw"/>.</summary>
    public void Tick()
    {
        if (!Running || _source is null || _analyzer is null || _show is null) return;
        double now = _clock.Elapsed.TotalSeconds;
        double dt = Math.Clamp(now - _lastTick, 1.0 / 240.0, 0.25);
        _lastTick = now;
        _fps += ((float)(1.0 / dt) - _fps) * 0.06f;
        _source.Read(_left, _right, now);
        _frame = _analyzer.Analyze(_left, _right, dt);
        _show.Tick((float)dt);
    }

    public void Draw(SKCanvas canvas, SKImageInfo info)
    {
        var frame = _frame;
        if (_show is null || frame is null)
        {
            canvas.Clear(new SKColor(3, 4, 10));
            return;
        }
        _presentation.Render(canvas, info, _show, frame, Title, SourceLabel, Demo, _fps);
    }

    /// <summary>Draw one frame scaled to a <paramref name="width"/> x <paramref name="height"/>
    /// fullscreen canvas. Used by the owned fullscreen window so the show keeps running when the panel is
    /// expanded to fill a separate borderless window.
    /// </summary>
    public void DrawFullscreen(SKCanvas canvas, SKImageInfo info, float width, float height)
    {
        var frame = _frame;
        if (_show is null || frame is null)
        {
            canvas.Clear(new SKColor(3, 4, 10));
            return;
        }
        var designW = VisualLayout.Width;
        var designH = VisualLayout.Height;
        try
        {
            _show.Resize(width, height);
            _presentation.Render(canvas, info, _show, frame, Title, SourceLabel, Demo, _fps);
        }
        finally
        {
            if (width != designW || height != designH)
                _show.Resize(designW, designH);
        }
    }

    public void Stop()
    {
        Running = false;
        _clock.Stop();
        _show = null;
        _analyzer = null;
        _frame = null;
        _source?.Dispose();
        _source = null;
    }

    public void Dispose() => Stop();
}
