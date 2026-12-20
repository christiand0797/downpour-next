using System.ComponentModel;
using System.Runtime.CompilerServices;

namespace Downpour_Desktop.Cooling;

/// <summary>
/// One controllable fan channel: the user's setting (mode, manual speed, curve) plus the live
/// read-back shown in the UI.
/// </summary>
public sealed class FanChannelState : INotifyPropertyChanged
{
    private FanMode _mode = FanMode.Bios;
    private double _manualPercent = 50;
    private string? _tempSourceKey;
    private List<CurvePoint> _points = FanCurve.CreateDefault();
    private double? _rpm;
    private double? _applied;
    private double? _target;
    private double? _sourceTemp;
    private string _status = "BIOS";

    /// <summary>
    /// WinUI throws (COMException, wrong thread) when a bound object notifies from the sampling
    /// thread, so every change is handed to this dispatcher first. Null means "already on the UI
    /// thread" (unit tests, console hosts).
    /// </summary>
    public Action<Action>? Dispatch { get; set; }

    public required string Key { get; init; }

    public required string Name { get; init; }

    public required string HardwareName { get; init; }

    public required string Group { get; init; }

    public bool CanControl { get; init; } = true;

    public double MinPercent { get; init; }

    public double MaxPercent { get; init; } = 100;

    /// <summary>Last value handed to the hardware, used to skip redundant register writes.</summary>
    public double? LastWritten { get; set; }

    public FanMode Mode
    {
        get => _mode;
        set
        {
            if (_mode == value)
            {
                return;
            }

            _mode = value;
            OnPropertyChanged();
            OnPropertyChanged(nameof(ModeBadge));
            OnPropertyChanged(nameof(IsManual));
            OnPropertyChanged(nameof(IsCurve));
            OnPropertyChanged(nameof(IsBios));
        }
    }

    public double ManualPercent
    {
        get => _manualPercent;
        set
        {
            if (Math.Abs(_manualPercent - value) < 0.001)
            {
                return;
            }

            _manualPercent = value;
            OnPropertyChanged();
        }
    }

    public string? TempSourceKey
    {
        get => _tempSourceKey;
        set
        {
            if (_tempSourceKey == value)
            {
                return;
            }

            _tempSourceKey = value;
            OnPropertyChanged();
        }
    }

    public List<CurvePoint> Points
    {
        get => _points;
        set
        {
            _points = value;
            OnPropertyChanged();
        }
    }

    public double? Rpm
    {
        get => _rpm;
        set
        {
            _rpm = value;
            OnPropertyChanged();
            OnPropertyChanged(nameof(RpmText));
        }
    }

    public double? Applied
    {
        get => _applied;
        set
        {
            _applied = value;
            OnPropertyChanged();
            OnPropertyChanged(nameof(PercentText));
            OnPropertyChanged(nameof(AppliedValue));
        }
    }

    /// <summary>ProgressBar-friendly view of <see cref="Applied"/>.</summary>
    public double AppliedValue => Applied ?? 0;

    public double? Target
    {
        get => _target;
        set
        {
            _target = value;
            OnPropertyChanged();
        }
    }

    public double? SourceTemp
    {
        get => _sourceTemp;
        set
        {
            _sourceTemp = value;
            OnPropertyChanged();
            OnPropertyChanged(nameof(SourceTempText));
        }
    }

    public string Status
    {
        get => _status;
        set
        {
            if (_status == value)
            {
                return;
            }

            _status = value;
            OnPropertyChanged();
        }
    }

    public bool IsBios => Mode == FanMode.Bios;

    public bool IsManual => Mode == FanMode.Manual;

    public bool IsCurve => Mode == FanMode.Curve;

    public string ModeBadge => Mode switch
    {
        FanMode.Manual => "MANUAL",
        FanMode.Curve => "CURVE",
        _ => "BIOS AUTO"
    };

    public string RpmText => Rpm is double rpm ? $"{rpm:F0} RPM" : "-- RPM";

    public string PercentText => Applied is double pct ? $"{pct:F0}%" : "--%";

    public string SourceTempText => SourceTemp is double t ? $"{t:F1} °C" : "-- °C";

    public event PropertyChangedEventHandler? PropertyChanged;

    public void NotifyAll()
    {
        OnPropertyChanged(nameof(RpmText));
        OnPropertyChanged(nameof(PercentText));
        OnPropertyChanged(nameof(AppliedValue));
        OnPropertyChanged(nameof(SourceTempText));
        OnPropertyChanged(nameof(ModeBadge));
        OnPropertyChanged(nameof(IsManual));
        OnPropertyChanged(nameof(IsCurve));
        OnPropertyChanged(nameof(IsBios));
    }

    private void OnPropertyChanged([CallerMemberName] string? name = null)
    {
        PropertyChangedEventHandler? handler = PropertyChanged;
        if (handler is null)
        {
            return;
        }

        var args = new PropertyChangedEventArgs(name);

        if (Dispatch is { } dispatch)
        {
            dispatch(() => handler(this, args));
        }
        else
        {
            handler(this, args);
        }
    }
}
