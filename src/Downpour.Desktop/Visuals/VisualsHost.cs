using System.Diagnostics;
using System.Globalization;
using System.Runtime.InteropServices;
using System.Text;
using Windows.Graphics;

namespace Downpour_Desktop.Visuals;

/// <summary>
/// Runs the bundled audio-reactive visualizer (<c>tools\visuals\spotify_visuals.py</c>) and hosts its borderless
/// console window inside the Visuals tab.
///
/// The launch is a fixed, allow-listed argument list with a resolved Python path and no shell; every user choice is
/// validated against a constant set. The window is owned by the Downpour window, so it hides with Downpour instead of
/// floating over other applications, and it is moved to the tab's stage rectangle as the layout changes.
///
/// The visualizer only listens to the default speaker (WASAPI loopback) and draws; it changes nothing on the system.
/// </summary>
internal sealed class VisualsHost : IDisposable
{
    internal static readonly IReadOnlyList<string> Themes =
    [
        "night-city", "neon", "plasma", "eq", "scope", "aquarium", "shark-tank", "alien", "tunnel",
    ];

    private const int SwHide = 0;
    private const int SwShowNoActivate = 4;
    private const uint SwpNoActivate = 0x0010;
    private const uint SwpShowWindow = 0x0040;
    private const int GwlpHwndParent = -8;
    private const uint WmClose = 0x0010;

    private readonly string _scriptPath;
    private Process? _process;
    private IntPtr _window;
    private string _title = string.Empty;

    public VisualsHost()
    {
        _scriptPath = Path.Combine(AppContext.BaseDirectory, "tools", "visuals", "spotify_visuals.py");
    }

    public bool IsRunning => _process is { HasExited: false };

    public string ScriptPath => _scriptPath;

    internal static IReadOnlyList<string> BuildArgumentList(
        string scriptPath,
        RectInt32 stage,
        string? theme,
        bool shuffle,
        int fontSize,
        double fps,
        string title)
    {
        var args = new List<string>
        {
            scriptPath,
            "--here",
            "--monitor-rect", FormattableString.Invariant($"{stage.X},{stage.Y},{stage.X + stage.Width},{stage.Y + stage.Height}"),
            "--no-maximize",
            "--title", title,
            "--fps", fps.ToString("0.##", CultureInfo.InvariantCulture),
            "--font-size", Math.Clamp(fontSize, 10, 40).ToString(CultureInfo.InvariantCulture),
        };
        if (theme is not null && Themes.Contains(theme, StringComparer.Ordinal))
        {
            args.Add("--theme");
            args.Add(theme);
        }
        if (!shuffle) args.Add("--order");
        return args;
    }

    public async Task<(bool Started, string Message)> StartAsync(
        RectInt32 stage,
        string? theme,
        bool shuffle,
        int fontSize,
        double fps,
        IntPtr owner,
        CancellationToken cancellationToken = default)
    {
        Stop();
        if (!File.Exists(_scriptPath))
            return (false, @"The visualizer files are missing from tools\visuals.");
        if (!TryResolvePython(out var python, out var pythonError))
            return (false, pythonError);

        _title = $"DownpourVisuals-{Environment.ProcessId}-{Guid.NewGuid():N}";
        // Launch through conhost so the child always gets its own classic console window (the one we host in the tab),
        // even when the app is started from a build that already has a console attached.
        var conhost = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System), "conhost.exe");
        var useConhost = File.Exists(conhost);
        var startInfo = new ProcessStartInfo
        {
            FileName = useConhost ? conhost : python,
            UseShellExecute = false,
            CreateNoWindow = false,
            WorkingDirectory = Path.GetDirectoryName(_scriptPath) ?? AppContext.BaseDirectory,
        };
        if (useConhost)
        {
            startInfo.ArgumentList.Add("--");
            startInfo.ArgumentList.Add(python);
        }
        foreach (var argument in BuildArgumentList(_scriptPath, stage, theme, shuffle, fontSize, fps, _title))
            startInfo.ArgumentList.Add(argument);

        try
        {
            _process = Process.Start(startInfo);
        }
        catch (Exception ex)
        {
            return (false, $"Could not start Python: {ex.Message}");
        }
        if (_process is null) return (false, "Could not start Python.");

        var deadline = DateTime.UtcNow.AddSeconds(10);
        while (DateTime.UtcNow < deadline)
        {
            if (cancellationToken.IsCancellationRequested)
            {
                Stop();
                return (false, "Cancelled.");
            }
            if (_process.HasExited)
            {
                var code = _process.ExitCode;
                Stop();
                return (false, $"The visualizer stopped immediately (exit {code}). Run tools\\visuals\\spotify_visuals.py once to see why.");
            }
            _window = FindWindowByTitle(_title);
            if (_window != IntPtr.Zero) break;
            await Task.Delay(120, cancellationToken).ConfigureAwait(false);
        }

        if (_window == IntPtr.Zero)
        {
            Stop();
            return (false, "The visualizer window did not appear.");
        }

        if (owner != IntPtr.Zero) SetWindowLongPtr(_window, GwlpHwndParent, owner);
        MoveTo(stage);
        Show(true);
        return (true, "Live");
    }

    public void MoveTo(RectInt32 stage)
    {
        if (_window == IntPtr.Zero) return;
        SetWindowPos(
            _window,
            IntPtr.Zero,
            stage.X,
            stage.Y,
            Math.Max(1, stage.Width),
            Math.Max(1, stage.Height),
            SwpNoActivate | SwpShowWindow);
    }

    public void Show(bool visible)
    {
        if (_window == IntPtr.Zero) return;
        ShowWindow(_window, visible ? SwShowNoActivate : SwHide);
    }

    public void Stop()
    {
        var window = _window;
        _window = IntPtr.Zero;
        var process = _process;
        _process = null;
        if (window != IntPtr.Zero) PostMessage(window, WmClose, IntPtr.Zero, IntPtr.Zero);
        if (process is null) return;
        try
        {
            if (!process.WaitForExit(700)) process.Kill(entireProcessTree: true);
        }
        catch (Exception)
        {
            // Best effort: the tab reports the stopped state instead of failing.
        }
        process.Dispose();
    }

    public void Dispose() => Stop();

    private static bool TryResolvePython(out string path, out string error)
    {
        var configured = Environment.GetEnvironmentVariable("DOWNPOUR_PYTHON");
        if (!string.IsNullOrWhiteSpace(configured) && File.Exists(configured))
        {
            path = configured;
            error = "";
            return true;
        }

        var candidates = new List<string>();
        foreach (var directory in (Environment.GetEnvironmentVariable("PATH") ?? string.Empty)
                     .Split(Path.PathSeparator, StringSplitOptions.RemoveEmptyEntries))
        {
            try
            {
                candidates.Add(Path.Combine(directory.Trim().Trim('"'), "python.exe"));
            }
            catch (Exception)
            {
                // A malformed PATH entry is skipped, never fatal.
            }
        }
        foreach (var candidate in candidates)
        {
            if (File.Exists(candidate))
            {
                path = candidate;
                error = "";
                return true;
            }
        }

        path = string.Empty;
        error = "Python was not found on PATH. Install Python 3.11+ or set DOWNNPOUR_PYTHON.".Replace("DOWNNPOUR", "DOWNPOUR");
        return false;
    }

    private static IntPtr FindWindowByTitle(string title)
    {
        var found = IntPtr.Zero;
        EnumWindows((hwnd, _) =>
        {
            var text = new StringBuilder(256);
            GetWindowText(hwnd, text, text.Capacity);
            if (!string.Equals(text.ToString(), title, StringComparison.Ordinal)) return true;
            found = hwnd;
            return false;
        }, IntPtr.Zero);
        return found;
    }

    private delegate bool EnumWindowsProc(IntPtr hwnd, IntPtr lParam);

    [DllImport("user32.dll")]
    private static extern bool EnumWindows(EnumWindowsProc callback, IntPtr lParam);

    [DllImport("user32.dll", CharSet = CharSet.Unicode)]
    private static extern int GetWindowText(IntPtr hwnd, StringBuilder text, int count);

    [DllImport("user32.dll")]
    private static extern bool ShowWindow(IntPtr hwnd, int command);

    [DllImport("user32.dll")]
    private static extern bool SetWindowPos(IntPtr hwnd, IntPtr insertAfter, int x, int y, int width, int height, uint flags);

    [DllImport("user32.dll")]
    private static extern bool PostMessage(IntPtr hwnd, uint message, IntPtr wParam, IntPtr lParam);

    [DllImport("user32.dll", EntryPoint = "SetWindowLongPtrW")]
    private static extern IntPtr SetWindowLongPtr(IntPtr hwnd, int index, IntPtr value);
}
