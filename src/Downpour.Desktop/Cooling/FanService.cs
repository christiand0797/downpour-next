using System.Collections.ObjectModel;
using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.Principal;
using LibreHardwareMonitor.Hardware;
using Microsoft.UI.Dispatching;
using Microsoft.Win32;
using Microsoft.Win32.SafeHandles;

namespace Downpour_Desktop.Cooling;

/// <summary>Immutable copy of the last hardware tick, read by the UI thread.</summary>
public sealed class Snapshot
{
    public Dictionary<string, double?> Temps { get; init; } = new();

    public Dictionary<string, string> TempLabels { get; init; } = new();

    public Dictionary<string, double?> Rpm { get; init; } = new();

    public Dictionary<string, double?> Applied { get; init; } = new();

    public Dictionary<string, string> Status { get; init; } = new();

    public string StatusLine { get; init; } = string.Empty;

    /// <summary>True once at least one low-level temperature is readable (needs PawnIO + elevation).</summary>
    public bool LowLevelActive { get; init; }

    public bool MotherboardVisible { get; init; }
}

/// <summary>
/// Owns LibreHardwareMonitor's <see cref="Computer"/> on a single background thread: refreshes
/// sensors, evaluates every fan's mode/curve and pushes the result to the hardware.
/// </summary>
public sealed class FanService : IDisposable
{
    private const int TickMilliseconds = 1000;
    private static readonly TimeSpan SaveInterval = TimeSpan.FromSeconds(2);

    private readonly object _gate = new();
    private readonly Dictionary<string, ISensor> _controlSensors = new(StringComparer.Ordinal);
    private readonly Dictionary<string, ISensor> _rpmSensors = new(StringComparer.Ordinal);
    private readonly Dictionary<string, ISensor> _tempSensors = new(StringComparer.Ordinal);
    private readonly List<FanChannelState> _channels = new();
    private readonly UpdateVisitor _visitor = new();
    private readonly SettingsStore _store = new();

    private Computer? _computer;
    private DispatcherQueue? _ui;
    private CancellationTokenSource? _cts;
    private Task? _loop;
    private Snapshot _snapshot = new();
    private bool _dirty;
    private bool _firstTickLogged;
    private int _writeLogBudget = 30;
    private readonly HashSet<string> _loggedOnce = new(StringComparer.Ordinal);

    private void LogOnce(string message)
    {
        if (_loggedOnce.Add(message))
        {
            CoolingLog.Log(message);
        }
    }
    private DateTime _lastSaveUtc = DateTime.MinValue;

    public FanService()
    {
        Settings = _store.Load();
        IsElevated = ComputeElevated();
        PawnIoInstalled = ComputePawnIoInstalled();
        CoolingLog.Log($"Cooling: service created (elevated={IsElevated}, pawnio={PawnIoInstalled}, channels in profile={Settings.Channels.Count})");
    }

    public AppSettings Settings { get; }

    /// <summary>Mirror of <see cref="_channels"/> for the UI; same object instances.</summary>
    public ObservableCollection<FanChannelState> Channels { get; } = new();

    public bool IsElevated { get; }

    public bool PawnIoInstalled { get; }

    public string PawnIoUrl => "https://pawnio.eu/";

    public Snapshot Snapshot => Volatile.Read(ref _snapshot);

    public event EventHandler? Tick;

    public event EventHandler? ChannelsChanged;

    public void Start()
    {
        _ui = DispatcherQueue.GetForCurrentThread();
        _cts = new CancellationTokenSource();
        _loop = Task.Run(() => RunAsync(_cts.Token));
    }

    private async Task RunAsync(CancellationToken token)
    {
        try
        {
            lock (_gate)
            {
                OpenComputer();
            }
        }
        catch (Exception ex)
        {
            Publish(new Snapshot { StatusLine = "Hardware initialisation failed: " + ex.Message });
            return;
        }

        try
        {
            using var timer = new PeriodicTimer(TimeSpan.FromMilliseconds(TickMilliseconds));
            do
            {
                lock (_gate)
                {
                    RefreshAndApply();
                    FlushIfDirty();
                }

                _ui?.TryEnqueue(() => Tick?.Invoke(this, EventArgs.Empty));
            }
            while (await timer.WaitForNextTickAsync(token).ConfigureAwait(false));
        }
        catch (OperationCanceledException)
        {
            // Normal shutdown.
        }
        catch (Exception ex)
        {
            CoolingLog.Log("Sampling loop stopped: " + ex);
            Publish(new Snapshot { StatusLine = "Sampling stopped: " + ex.Message });
        }
    }

    private void OpenComputer()
    {
        _computer = new Computer
        {
            IsCpuEnabled = true,
            IsGpuEnabled = true,
            IsMotherboardEnabled = true,
            IsControllerEnabled = true,
            IsStorageEnabled = true,
            IsMemoryEnabled = false,
            IsPsuEnabled = false,
            IsBatteryEnabled = false,
            IsNetworkEnabled = false
        };

        _computer.Open();

        // LHM swallows driver errors and returns zeros, which shows up as "0 °C" and no fan headers.
        // Record the real reason so the log explains itself.
        CoolingLog.Log("PawnIO device: " + DescribePawnIoDevice());

        foreach (IHardware hardware in AllHardware())
        {
            hardware.Update();
        }

        DiscoverChannels();

        if (CoolingLog.DiagnosticMode)
        {
            RunDiagnosticSweep();
        }
    }

    /// <summary>
    /// Diagnostic mode (FANCONTROL_DIAG=1): drives every motherboard header down to 30% and up to
    /// 100%, logging the tachometer response. Used to find headers the firmware will not release.
    /// </summary>
    private void RunDiagnosticSweep()
    {
        CoolingLog.Log("DIAG: sweep begin");

        foreach (FanChannelState channel in _channels)
        {
            if (channel.Group != "Motherboard")
            {
                continue;
            }

            if (!_controlSensors.TryGetValue(channel.Key, out ISensor? sensor) || sensor.Control is null)
            {
                continue;
            }

            ISensor? rpm = _rpmSensors.TryGetValue(channel.Key, out ISensor? rpmSensor) ? rpmSensor : null;
            if ((rpm?.Value ?? 0) <= 0)
            {
                CoolingLog.Log($"DIAG {channel.Name}: no tachometer signal, skipped");
                continue;
            }

            try
            {
                sensor.Control.SetSoftware(30f);
                Thread.Sleep(4000);
                sensor.Hardware.Update();
                CoolingLog.Log($"DIAG {channel.Name} @30%: duty={sensor.Value:F0} rpm={rpm?.Value:F0}");

                sensor.Control.SetSoftware(100f);
                Thread.Sleep(4000);
                sensor.Hardware.Update();
                CoolingLog.Log($"DIAG {channel.Name} @100%: duty={sensor.Value:F0} rpm={rpm?.Value:F0}");

                sensor.Control.SetDefault();
                Thread.Sleep(1200);
                sensor.Hardware.Update();
                CoolingLog.Log($"DIAG {channel.Name} restored: duty={sensor.Value:F0} rpm={rpm?.Value:F0}");
            }
            catch (Exception ex)
            {
                CoolingLog.Log($"DIAG {channel.Name} failed: {ex.GetType().Name}: {ex.Message}");
            }
        }

        CoolingLog.Log("DIAG: sweep end");
    }

    private IEnumerable<IHardware> AllHardware()
    {
        if (_computer is null)
        {
            yield break;
        }

        foreach (IHardware hardware in _computer.Hardware)
        {
            foreach (IHardware item in Flatten(hardware))
            {
                yield return item;
            }
        }
    }

    private static IEnumerable<IHardware> Flatten(IHardware hardware)
    {
        yield return hardware;

        foreach (IHardware sub in hardware.SubHardware)
        {
            foreach (IHardware item in Flatten(sub))
            {
                yield return item;
            }
        }
    }

    private void DiscoverChannels()
    {
        _controlSensors.Clear();
        _rpmSensors.Clear();
        _tempSensors.Clear();
        _channels.Clear();

        Action<Action>? dispatch = CreateDispatch();

        foreach (IHardware hardware in AllHardware())
        {
            foreach (ISensor sensor in hardware.Sensors)
            {
                if (sensor.SensorType == SensorType.Temperature)
                {
                    _tempSensors[sensor.Identifier.ToString()] = sensor;
                }
            }

            foreach (ISensor sensor in hardware.Sensors)
            {
                if (sensor.SensorType != SensorType.Control || sensor.Control is null)
                {
                    continue;
                }

                string key = sensor.Identifier.ToString();
                _controlSensors[key] = sensor;

                ISensor? rpm = hardware.Sensors.FirstOrDefault(s => s.SensorType == SensorType.Fan && s.Index == sensor.Index)
                               ?? hardware.Sensors.FirstOrDefault(s => s.SensorType == SensorType.Fan);

                if (rpm is not null)
                {
                    _rpmSensors[key] = rpm;
                }

                _channels.Add(new FanChannelState
                {
                    Dispatch = dispatch,
                    Key = key,
                    Name = sensor.Name,
                    HardwareName = hardware.Name,
                    Group = GroupName(hardware),
                    MinPercent = sensor.Control.MinSoftwareValue,
                    MaxPercent = sensor.Control.MaxSoftwareValue <= 0 ? 100 : sensor.Control.MaxSoftwareValue,
                    CanControl = sensor.Control.MaxSoftwareValue > 0
                });
            }
        }

        ApplySavedSettings();

        CoolingLog.Log("Hardware: " + string.Join(", ", AllHardware().Select(h => $"{h.HardwareType}/{h.Name}")));
        CoolingLog.Log($"Temperatures: {_tempSensors.Count}, tachometers: {_rpmSensors.Count}");
        CoolingLog.Log("Discovered " + _channels.Count + " control channels: "
            + string.Join(", ", _channels.Select(c => $"{c.Group}/{c.Name} [{c.MinPercent:F0}-{c.MaxPercent:F0}%]")));

        _ui?.TryEnqueue(() =>
        {
            Channels.Clear();
            foreach (FanChannelState channel in _channels)
            {
                Channels.Add(channel);
            }

            ChannelsChanged?.Invoke(this, EventArgs.Empty);
        });
    }

    /// <summary>
    /// WinUI bindings only accept notifications on the thread that owns them; raising
    /// PropertyChanged from the sampling thread throws COMException (wrong thread) inside the
    /// setter, which used to abort every fan update.
    /// </summary>
    private Action<Action>? CreateDispatch()
    {
        DispatcherQueue? ui = _ui;
        if (ui is null)
        {
            return null;
        }

        return action =>
        {
            if (ui.HasThreadAccess)
            {
                action();
                return;
            }

            ui.TryEnqueue(() =>
            {
                try
                {
                    action();
                }
                catch (Exception ex)
                {
                    LogOnce("ui notification failed: " + ex.GetType().Name + ": " + ex.Message);
                }
            });
        };
    }

    private static string GroupName(IHardware hardware)
    {
        return hardware.HardwareType switch
        {
            HardwareType.Motherboard => "Motherboard",
            HardwareType.SuperIO => "Motherboard",
            HardwareType.Cpu => "CPU",
            HardwareType.EmbeddedController => hardware.Name,
            HardwareType.GpuNvidia => hardware.Name,
            HardwareType.GpuAmd => hardware.Name,
            HardwareType.GpuIntel => hardware.Name,
            _ => hardware.Name
        };
    }

    private void ApplySavedSettings()
    {
        foreach (FanChannelState channel in _channels)
        {
            ChannelSetting? saved = Settings.Channels.FirstOrDefault(c => c.Key == channel.Key);
            if (saved is not null)
            {
                channel.ManualPercent = saved.ManualPercent;
                channel.Points = saved.Points is { Count: >= 2 } pts
                    ? pts.Select(p => new CurvePoint(p.Temp, p.Percent)).ToList()
                    : FanCurve.CreateDefault();
                channel.TempSourceKey = ResolveTempKey(saved.TempSourceKey, channel);
                channel.Mode = saved.Mode;
            }
            else
            {
                channel.TempSourceKey = PickDefaultTempKey(channel);
                channel.Mode = FanMode.Bios;
            }
        }
    }

    private string? ResolveTempKey(string? key, FanChannelState channel)
    {
        return !string.IsNullOrEmpty(key) && _tempSensors.ContainsKey(key)
            ? key
            : PickDefaultTempKey(channel);
    }

    private string? PickDefaultTempKey(FanChannelState channel)
    {
        ISensor? cpu = _tempSensors.Values.FirstOrDefault(s => IsCpu(s.Hardware) && s.Name.Contains("Package", StringComparison.OrdinalIgnoreCase))
                       ?? _tempSensors.Values.FirstOrDefault(s => IsCpu(s.Hardware));

        ISensor? gpu = _tempSensors.Values.FirstOrDefault(s => IsGpu(s.Hardware) && s.Name.Contains("Core", StringComparison.OrdinalIgnoreCase))
                       ?? _tempSensors.Values.FirstOrDefault(s => IsGpu(s.Hardware));

        bool gpuChannel = channel.Group.Contains("nvidia", StringComparison.OrdinalIgnoreCase)
                          || channel.Group.Contains("radeon", StringComparison.OrdinalIgnoreCase)
                          || channel.Group.Contains("geforce", StringComparison.OrdinalIgnoreCase)
                          || channel.Group.Contains("arc", StringComparison.OrdinalIgnoreCase);

        ISensor? pick = gpuChannel ? gpu ?? cpu : cpu ?? gpu;
        pick ??= _tempSensors.Values.FirstOrDefault();
        return pick?.Identifier.ToString();
    }

    private static bool IsCpu(IHardware? hardware) => hardware?.HardwareType == HardwareType.Cpu;

    private static bool IsGpu(IHardware? hardware) =>
        hardware?.HardwareType is HardwareType.GpuNvidia or HardwareType.GpuAmd or HardwareType.GpuIntel;

    private void RefreshAndApply()
    {
        // One flaky device (a disk that drops out, a sensor that throws) must not kill sampling for
        // every other channel: each update is isolated.
        foreach (IHardware hardware in AllHardware())
        {
            try
            {
                hardware.Update();
            }
            catch (Exception ex)
            {
                CoolingLog.Log($"Update failed for {hardware.HardwareType}/{hardware.Name}: {ex.GetType().Name}: {ex.Message}");
            }
        }

        var temps = new Dictionary<string, double?>(StringComparer.Ordinal);
        var labels = new Dictionary<string, string>(StringComparer.Ordinal);
        foreach ((string key, ISensor sensor) in _tempSensors)
        {
            temps[key] = sensor.Value;
            labels[key] = $"{sensor.Hardware?.Name} · {sensor.Name}";
        }

        var rpm = new Dictionary<string, double?>(StringComparer.Ordinal);
        var applied = new Dictionary<string, double?>(StringComparer.Ordinal);
        var status = new Dictionary<string, string>(StringComparer.Ordinal);

        foreach (FanChannelState channel in _channels)
        {
            // A single misbehaving channel must never abort the tick for every other fan.
            try
            {
                if (_rpmSensors.TryGetValue(channel.Key, out ISensor? rpmSensor))
                {
                    channel.Rpm = rpmSensor.Value;
                }

                if (!_controlSensors.TryGetValue(channel.Key, out ISensor? controlSensor))
                {
                    channel.Status = "MISSING";
                    continue;
                }

                ApplyChannel(channel, controlSensor);
            }
            catch (Exception ex)
            {
                channel.Status = "ERR";
                LogOnce("channel " + channel.Name + ": " + ex.GetType().Name + ": " + ex.Message);
            }

            rpm[channel.Key] = channel.Rpm;
            applied[channel.Key] = channel.Applied;
            status[channel.Key] = channel.Status;
        }

        bool lowLevel = _tempSensors.Values.Any(s => IsPlausibleTemp(s.Value));
        bool motherboard = _tempSensors.Keys.Any(k => k.Contains("motherboard", StringComparison.OrdinalIgnoreCase))
                           || _channels.Any(c => c.Group == "Motherboard");

        if (!_firstTickLogged)
        {
            _firstTickLogged = true;
            string tempText = string.Join(", ", _tempSensors.Values
                .Where(s => s.Value.HasValue)
                .Take(8)
                .Select(s => s.Name + "=" + s.Value!.Value.ToString("F1")));

            string rpmText = string.Join(", ", _channels.Select(c => c.Name + "=" + (c.Rpm?.ToString("F0") ?? "null")));

            CoolingLog.Log("First tick temps: " + tempText + " | rpm: " + rpmText);
        }

        Publish(new Snapshot
        {
            Temps = temps,
            TempLabels = labels,
            Rpm = rpm,
            Applied = applied,
            Status = status,
            LowLevelActive = lowLevel,
            MotherboardVisible = motherboard,
            StatusLine = $"{_channels.Count} fan channels · {_tempSensors.Count} temperature sources · {_rpmSensors.Count} tachometers"
        });
    }

    private void ApplyChannel(FanChannelState channel, ISensor controlSensor)
    {
        IControl? control = controlSensor.Control;
        if (control is null)
        {
            channel.Status = "NO CONTROL";
            return;
        }

        if (!channel.CanControl)
        {
            channel.Status = "READ ONLY";
            channel.Applied = controlSensor.Value;
            return;
        }

        try
        {
            switch (channel.Mode)
            {
                case FanMode.Bios:
                    if (control.ControlMode != ControlMode.Default)
                    {
                        control.SetDefault();
                        channel.LastWritten = null;
                    }

                    channel.Applied = controlSensor.Value ?? control.SoftwareValue;
                    channel.Target = channel.Applied;
                    channel.Status = "BIOS";
                    break;

                case FanMode.Manual:
                    WriteValue(channel, control, controlSensor, channel.ManualPercent);
                    channel.Status = "MANUAL";
                    break;

                case FanMode.Curve:
                    double? temp = ReadTemp(channel.TempSourceKey);
                    channel.SourceTemp = temp;
                    if (temp is null)
                    {
                        // Fail-safe: never leave a fan coasting because a sensor disappeared.
                        WriteValue(channel, control, controlSensor, Settings.SafetyPercent);
                        channel.Status = "SAFETY";
                    }
                    else
                    {
                        double target = FanCurve.Evaluate(channel.Points, temp.Value);
                        WriteValue(channel, control, controlSensor, target);
                        channel.Status = "CURVE";
                    }

                    break;
            }
        }
        catch (Exception)
        {
            channel.Status = "ERR";
        }
    }

    private void WriteValue(FanChannelState channel, IControl control, ISensor sensor, double percent)
    {
        double low = Math.Max(FanCurve.PercentMin, channel.MinPercent);
        double high = Math.Min(FanCurve.PercentMax, channel.MaxPercent <= 0 ? FanCurve.PercentMax : channel.MaxPercent);

        double clamped = Math.Clamp(percent, low, high);
        double rounded = Math.Round(clamped);

        channel.Target = rounded;

        // Skip the register write when nothing meaningful changed; Nuvoton ECs don't like being hammered.
        if (channel.LastWritten is double last
            && Math.Abs(last - rounded) < 0.5
            && control.ControlMode == ControlMode.Software)
        {
            channel.Applied = last;
            return;
        }

        double previous = channel.LastWritten ?? (sensor.Value ?? -1);
        control.SetSoftware((float)rounded);
        channel.LastWritten = rounded;

        // Show what we commanded, not the duty readback: on Nuvoton boards the readback register is a
        // different one from the command register for some channels and keeps reporting the firmware's
        // old value. The tachometer is the real evidence that a command took effect.
        channel.Applied = rounded;

        // Writes land on the command register while the readback register can be a different one,
        // so log both sides for the first few writes of a session (useful for bug reports).
        if (_writeLogBudget > 0)
        {
            _writeLogBudget--;
            string readback = sensor.Value is float rb ? rb.ToString("F0") : "null";
            CoolingLog.Log($"WRITE {channel.Name}: {previous:F0} -> {rounded:F0} (mode={control.ControlMode}, readback={readback})");
        }
    }

    private double? ReadTemp(string? key)
    {
        if (string.IsNullOrEmpty(key))
        {
            return null;
        }

        if (!_tempSensors.TryGetValue(key, out ISensor? sensor))
        {
            return null;
        }

        // A null or nonsense reading (e.g. 0 °C when ring-0 access is unavailable) must be treated as
        // "no data" so the fail-safe speed applies instead of the curve's coldest point.
        return IsPlausibleTemp(sensor.Value) ? sensor.Value : null;
    }

    /// <summary>Range humans and silicon actually live in.</summary>
    public static bool IsPlausibleTemp(double? value) => value is double v && v > 1 && v < 125;

    private void Publish(Snapshot snapshot)
    {
        Volatile.Write(ref _snapshot, snapshot);
    }

    // ---- UI-facing mutators (all serialised against the sampling thread) ----

    public string TempLabel(string key)
    {
        return Snapshot.TempLabels.TryGetValue(key, out string? label) ? label : key;
    }

    public void SetMode(FanChannelState channel, FanMode mode)
    {
        lock (_gate)
        {
            channel.Mode = mode;
            if (mode == FanMode.Manual && channel.Applied is double applied)
            {
                channel.ManualPercent = applied;
            }

            _dirty = true;
        }
    }

    public void SetManualPercent(FanChannelState channel, double percent)
    {
        lock (_gate)
        {
            channel.ManualPercent = percent;
            channel.Mode = FanMode.Manual;
            if (_controlSensors.TryGetValue(channel.Key, out ISensor? sensor))
            {
                ApplyChannel(channel, sensor);
            }

            _dirty = true;
        }
    }

    public void SetTempSource(FanChannelState channel, string? key)
    {
        lock (_gate)
        {
            channel.TempSourceKey = key;
            _dirty = true;
        }
    }

    public void SetPoints(FanChannelState channel, List<CurvePoint> points)
    {
        lock (_gate)
        {
            channel.Points = points;
            if (_controlSensors.TryGetValue(channel.Key, out ISensor? sensor))
            {
                ApplyChannel(channel, sensor);
            }

            _dirty = true;
        }
    }

    /// <summary>Hands every channel back to the BIOS/firmware.</summary>
    public void RestoreAllToBios()
    {
        lock (_gate)
        {
            foreach (FanChannelState channel in _channels)
            {
                try
                {
                    if (_controlSensors.TryGetValue(channel.Key, out ISensor? sensor) && sensor.Control is IControl control)
                    {
                        control.SetDefault();
                    }
                }
                catch (Exception)
                {
                    // Keep restoring the rest even if one channel refuses.
                }

                channel.Mode = FanMode.Bios;
                channel.LastWritten = null;
                channel.Status = "BIOS";
            }

            _dirty = true;
        }
    }

    public void SetRestoreOnExit(bool restore)
    {
        Settings.RestoreBiosOnExit = restore;
        _dirty = true;
    }

    public void SetSafetyPercent(double percent)
    {
        Settings.SafetyPercent = percent;
        _dirty = true;
    }

    public void SaveNow()
    {
        lock (_gate)
        {
            Persist();
        }
    }

    private void FlushIfDirty()
    {
        if (!_dirty || DateTime.UtcNow - _lastSaveUtc < SaveInterval)
        {
            return;
        }

        Persist();
    }

    private void Persist()
    {
        Settings.Channels = _channels.Select(channel => new ChannelSetting
        {
            Key = channel.Key,
            Mode = channel.Mode,
            ManualPercent = channel.ManualPercent,
            TempSourceKey = channel.TempSourceKey,
            Points = channel.Points.Select(p => new CurvePoint(p.Temp, p.Percent)).ToList()
        }).ToList();

        _store.Save(Settings);
        _dirty = false;
        _lastSaveUtc = DateTime.UtcNow;
    }

    /// <summary>Restores firmware control (when configured) and releases the driver.</summary>
    public void Shutdown()
    {
        // Stop the sampling loop first so it cannot touch the driver while we hand the fans back.
        _cts?.Cancel();

        try
        {
            _loop?.Wait(TimeSpan.FromSeconds(2));
        }
        catch (Exception)
        {
            // The loop is allowed to finish however it likes.
        }

        try
        {
            if (Settings.RestoreBiosOnExit)
            {
                RestoreAllToBios();
            }

            lock (_gate)
            {
                SaveNow();
                _computer?.Close();
                _computer = null;
            }
        }
        catch (Exception)
        {
            // Nothing useful to do while exiting.
        }

        Dispose();
    }

    public void Dispose()
    {
        try
        {
            _cts?.Cancel();
            _cts?.Dispose();
        }
        catch (Exception)
        {
            // Ignore.
        }

        _cts = null;
    }

    // ---- Environment probes ----

    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern SafeFileHandle CreateFileW(
        string lpFileName,
        uint dwDesiredAccess,
        uint dwShareMode,
        IntPtr lpSecurityAttributes,
        uint dwCreationDisposition,
        uint dwFlagsAndAttributes,
        IntPtr hTemplateFile);

    /// <summary>Opens the same device LHM uses and reports the Win32 result.</summary>
    private static string DescribePawnIoDevice()
    {
        try
        {
            using SafeFileHandle handle = CreateFileW(
                @"\\.\GLOBALROOT\Device\PawnIO",
                0xC0000000,
                3,
                IntPtr.Zero,
                3,
                0x80,
                IntPtr.Zero);

            if (!handle.IsInvalid)
            {
                return "opened (ring-0 available)";
            }

            int error = Marshal.GetLastWin32Error();
            return $"could not open, Win32 {error} ({new System.ComponentModel.Win32Exception(error).Message})";
        }
        catch (Exception ex)
        {
            return "probe failed: " + ex.Message;
        }
    }

    private static bool ComputeElevated()
    {
        try
        {
            using WindowsIdentity identity = WindowsIdentity.GetCurrent();
            var principal = new WindowsPrincipal(identity);
            return principal.IsInRole(WindowsBuiltInRole.Administrator);
        }
        catch (Exception)
        {
            return false;
        }
    }

    /// <summary>
    /// LibreHardwareMonitor 0.9.x talks to the Super I/O chip through the signed PawnIO driver,
    /// which has to be installed system-wide. LHM detects it via this uninstall key.
    /// </summary>
    private static bool ComputePawnIoInstalled()
    {
        string[] keys =
        {
            @"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\PawnIO",
            @"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\PawnIO"
        };

        foreach (string path in keys)
        {
            try
            {
                using RegistryKey? key = Registry.LocalMachine.OpenSubKey(path);
                if (key?.GetValue("DisplayVersion") is string version && version.Length > 0)
                {
                    return true;
                }
            }
            catch (Exception)
            {
                // Fall through to the file check.
            }
        }

        try
        {
            string driver = Path.Combine(Environment.SystemDirectory, "drivers", "PawnIO.sys");
            return File.Exists(driver);
        }
        catch (Exception)
        {
            return false;
        }
    }

    /// <summary>Relaunches the app elevated so the ring-0 sensors and fan writes work.</summary>
    public static bool RestartElevated()
    {
        try
        {
            string? exe = Environment.ProcessPath;
            if (string.IsNullOrEmpty(exe))
            {
                return false;
            }

            Process.Start(new ProcessStartInfo(exe) { UseShellExecute = true, Verb = "runas" });
            return true;
        }
        catch (Exception)
        {
            return false;
        }
    }

    public static void OpenUrl(string url)
    {
        try
        {
            Process.Start(new ProcessStartInfo(url) { UseShellExecute = true });
        }
        catch (Exception)
        {
            // Ignore: the user can open the link manually.
        }
    }

    private sealed class UpdateVisitor : IVisitor
    {
        public void VisitComputer(IComputer computer) => computer.Traverse(this);

        public void VisitHardware(IHardware hardware)
        {
            hardware.Update();
            foreach (IHardware sub in hardware.SubHardware)
            {
                sub.Accept(this);
            }
        }

        public void VisitSensor(ISensor sensor)
        {
        }

        public void VisitParameter(IParameter parameter)
        {
        }
    }
}
