using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Data;
using Microsoft.UI.Xaml.Input;
using Microsoft.UI.Xaml.Media;
using Microsoft.UI.Xaml.Navigation;

// To learn more about WinUI, the WinUI project structure,
// and more about our project templates, see: http://aka.ms/winui-project-info.

namespace Downpour_Desktop;

/// <summary>
/// Provides application-specific behavior to supplement the default Application class.
/// </summary>
public partial class App : Application
{
    private Window? _window;
    private SensorServiceProcess? _sensorService;
    private TrayIcon? _tray;
    private AlertNotifier? _notifier;
    private MinimizeWatcher? _minimizeWatcher;

    internal static string? NotificationsUnavailable => Current is App app ? app._notifier?.Unavailable : null;

    /// <summary>True when the app was launched straight into the Visuals route, so the show can start itself.</summary>
    internal static bool AutoStartVisuals { get; private set; }

    /// <summary>True once, when the launch also asked for the borderless Visuals overlay.</summary>
    internal static bool AutoStartVisualsFullscreen { get; private set; }

    /// <summary>True when a launch shortcut supplied --display, which keeps precedence over the saved display choice.</summary>
    internal static bool DisplayChosenOnLaunch { get; private set; }

    /// <summary>Reads and clears the one-shot overlay request so leaving and returning to the tab does not reopen it.</summary>
    internal static bool ConsumeAutoStartVisualsFullscreen()
    {
        var requested = AutoStartVisualsFullscreen;
        AutoStartVisualsFullscreen = false;
        return requested;
    }

    internal static string SensorServiceStatusHint { get; private set; } =
        "The desktop app is running; sensor-service startup has not completed.";

    internal static Task EnsureSensorServiceAsync() =>
        Current is App app && app._sensorService is not null
            ? app._sensorService.EnsureRunningAsync()
            : Task.CompletedTask;

    /// <summary>Raised as the main window closes so overlays can shut down with it.</summary>
    internal static event Action? MainWindowClosing;

    /// <summary>Bring the main window back after an overlay closes, so the next F11 reaches the page.</summary>
    internal static void FocusMainWindow()
    {
        if (Current is App app) app.RestoreMainWindow();
    }

    internal static void CloseMainWindow()
    {
        if (Current is App app) app._window?.Close();
    }

    internal static bool NavigateToRoute(string routeId, object? parameter = null)
    {
        if (Current is App app && app._window is MainWindow mainWindow)
        {
            return mainWindow.ShowRoute(routeId, parameter);
        }
        return false;
    }

    /// <summary>False while the window is hidden in the tray or minimized, so live refresh can pause.</summary>
    internal static bool IsMainWindowVisible =>
        Current is App { _window.AppWindow: { IsVisible: true } appWindow } &&
        appWindow.Presenter is not Microsoft.UI.Windowing.OverlappedPresenter { State: Microsoft.UI.Windowing.OverlappedPresenterState.Minimized };

    internal static IntPtr MainWindowHandle =>
        Current is App app && app._window is not null
            ? WinRT.Interop.WindowNative.GetWindowHandle(app._window)
            : IntPtr.Zero;

    private void HideToTrayIfMinimized()
    {
        if (_window is null || !AppPreferences.MinimizeToTray || _tray?.IsVisible != true || !_window.AppWindow.IsVisible) return;
        if (_window.AppWindow.Presenter is Microsoft.UI.Windowing.OverlappedPresenter { State: Microsoft.UI.Windowing.OverlappedPresenterState.Minimized })
            _window.AppWindow.Hide();
    }

    private void RestoreMainWindow()
    {
        if (_window is null) return;
        _window.AppWindow.Show();
        if (_window.AppWindow.Presenter is Microsoft.UI.Windowing.OverlappedPresenter { State: Microsoft.UI.Windowing.OverlappedPresenterState.Minimized } presenter)
            presenter.Restore();
        _window.Activate();
    }

    internal static void MarkSensorServiceConnected() =>
        SensorServiceStatusHint = "The desktop app is running and connected to the local sensor service.";
    
    /// <summary>
    /// Initializes the singleton application object.  This is the first line of authored code
    /// executed, and as such is the logical equivalent of main() or WinMain().
    /// </summary>
    public App()
    {
        InitializeComponent();
        // Record unhandled UI exceptions locally so a crash on a test machine can be diagnosed. The process still
        // terminates as before; only the exception type, message, and stack are written (no user data).
        UnhandledException += (_, args) => WriteCrashLog(args.Exception);
        AppDomain.CurrentDomain.UnhandledException += (_, args) => WriteCrashLog(args.ExceptionObject as Exception);
        AppPreferences.Load();
    }

    private static void WriteCrashLog(Exception? exception)
    {
        try
        {
            var folder = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "DownpourNext", "logs");
            Directory.CreateDirectory(folder);
            var path = Path.Combine(folder, "desktop-crash.log");
            if (File.Exists(path) && new FileInfo(path).Length > 1024 * 1024) File.Move(path, path + ".1", overwrite: true);
            File.AppendAllText(path, $"{DateTimeOffset.Now:O} v{DesktopRelease.CurrentVersion}{Environment.NewLine}{exception}{Environment.NewLine}{Environment.NewLine}");
        }
        catch (Exception logError) when (logError is IOException or UnauthorizedAccessException)
        {
            // Logging must never mask the original failure.
        }
    }

    /// <summary>
    /// Invoked when the application is launched.
    /// </summary>
    /// <param name="args">Details about the launch request and process.</param>
    protected override void OnLaunched(Microsoft.UI.Xaml.LaunchActivatedEventArgs args)
    {
        _window = new MainWindow();
        var sensorService = new SensorServiceProcess(message => SensorServiceStatusHint = message);
        _sensorService = sensorService;
        _window.Closed += (_, _) =>
        {
            // A fullscreen overlay is a separate top-level window; without this it would keep the
            // process alive after Downpour is closed.
            MainWindowClosing?.Invoke();
            _notifier?.Dispose();
            _tray?.Dispose();
            sensorService.Dispose();
        };

        var dispatcher = Microsoft.UI.Dispatching.DispatcherQueue.GetForCurrentThread();
        _tray = new TrayIcon(System.IO.Path.Combine(AppContext.BaseDirectory, "Assets", "AppIcon.ico"), "Downpour Next");
        _tray.ShowRequested += RestoreMainWindow;
        _tray.ExitRequested += () => _window?.Close();
        _notifier = new AlertNotifier(dispatcher);
        _notifier.RouteRequested += route =>
        {
            RestoreMainWindow();
            (_window as MainWindow)?.ShowRoute(route);
        };
        // v29 _on_minimize: a minimized window is withdrawn to the tray when minimize_to_tray is on (default).
        // AppWindow.Changed does not fire for a plain minimize, so watch WM_SIZE / SIZE_MINIMIZED instead.
        _minimizeWatcher = new MinimizeWatcher(MainWindowHandle, () => dispatcher.TryEnqueue(HideToTrayIfMinimized));
        _window.Closed += (_, _) => _minimizeWatcher?.Dispose();
        // Start at the monitor's usable size while retaining the ordinary Windows restore/resize behavior.
        if (_window.AppWindow.Presenter is Microsoft.UI.Windowing.OverlappedPresenter presenter)
        {
            presenter.IsResizable = true;
            presenter.IsMaximizable = true;
            presenter.IsMinimizable = true;
            presenter.Maximize();
        }
        _window.Activate();
        _ = _sensorService.EnsureRunningAsync();
        // A shortcut may open a registered route. ShowRoute resolves only catalogued pages;
        // arguments never become commands, paths, or service operations.
        var launch = Downpour.Core.DesktopLaunchOptions.Parse(Environment.GetCommandLineArgs());
        if (launch.RouteId is { } route)
        {
            AutoStartVisuals = route.Equals("visuals", StringComparison.OrdinalIgnoreCase);
            AutoStartVisualsFullscreen = launch.VisualsFullscreen;
            if (launch.DisplayIndex is { } display)
            {
                DisplayChosenOnLaunch = true;
                (_window as MainWindow)?.PlaceOnDisplay(display);
            }
            NavigateToRoute(route);
        }
    }
}
