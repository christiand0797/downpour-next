using System.Globalization;
using System.Runtime.InteropServices;

namespace Downpour.Service;

/// <summary>One process's GPU share from Windows GPU counters. Every value can be missing.</summary>
public sealed record GpuProcessReading(
    int ProcessId,
    double? GpuPercent,
    ulong? DedicatedBytes,
    ulong? SharedBytes,
    IReadOnlyList<string> Engines);

public sealed record GpuThermalReading(
    double? GpuPercent,
    ulong? GpuDedicatedBytes,
    ulong? GpuSharedBytes,
    double? ThermalZoneCelsius,
    ulong? GpuDedicatedLimitBytes = null,
    IReadOnlyList<GpuProcessReading>? Processes = null);

/// <summary>
/// Reads GPU utilization, GPU memory in use, per-process GPU use, and ACPI thermal-zone temperature from
/// locale-independent Windows performance counters (no administrator rights, no WMI, no vendor SDKs).
/// GPU utilization follows Task Manager: engine utilization is summed per engine type across processes, and the busiest
/// engine type is reported. Thermal zones are firmware sensors (often the motherboard), not necessarily the CPU die.
/// </summary>
internal sealed class GpuThermalCounterReader : IDisposable
{
    private const uint FormatDouble = 0x00000200;
    private const uint ValidData = 0;
    private const uint NewData = 1;
    private const uint MoreData = 0x800007D2;
    private const int MaximumItems = 8192;
    // The GPU performance-counter provider is slow and shared by every query in the process (the service has one, the
    // test suite has several); concurrent collection stalls both, so reads take a process-wide turn.
    private static readonly object CollectionGate = new();
    private IntPtr _query;
    private IntPtr _engine;
    private IntPtr _dedicated;
    private IntPtr _shared;
    private IntPtr _thermal;
    private IntPtr _processDedicated;
    private IntPtr _processShared;
    private IntPtr _adapterLimit;
    private bool _primed;
    private bool _disposed;

    public GpuThermalCounterReader()
    {
        if (!OperatingSystem.IsWindows()) return;
        try
        {
            if (PdhOpenQueryW(IntPtr.Zero, UIntPtr.Zero, out _query) != 0) { _query = IntPtr.Zero; return; }
            // Each counter is optional: machines without a WDDM 2.x GPU or without ACPI thermal zones simply lack it.
            if (PdhAddEnglishCounterW(_query, @"\GPU Engine(*)\Utilization Percentage", UIntPtr.Zero, out _engine) != 0) _engine = IntPtr.Zero;
            if (PdhAddEnglishCounterW(_query, @"\GPU Adapter Memory(*)\Dedicated Usage", UIntPtr.Zero, out _dedicated) != 0) _dedicated = IntPtr.Zero;
            if (PdhAddEnglishCounterW(_query, @"\GPU Adapter Memory(*)\Shared Usage", UIntPtr.Zero, out _shared) != 0) _shared = IntPtr.Zero;
            if (PdhAddEnglishCounterW(_query, @"\GPU Adapter Memory(*)\Dedicated Limit", UIntPtr.Zero, out _adapterLimit) != 0) _adapterLimit = IntPtr.Zero;
            if (PdhAddEnglishCounterW(_query, @"\GPU Process Memory(*)\Dedicated Usage", UIntPtr.Zero, out _processDedicated) != 0) _processDedicated = IntPtr.Zero;
            if (PdhAddEnglishCounterW(_query, @"\GPU Process Memory(*)\Shared Usage", UIntPtr.Zero, out _processShared) != 0) _processShared = IntPtr.Zero;
            if (PdhAddEnglishCounterW(_query, @"\Thermal Zone Information(*)\Temperature", UIntPtr.Zero, out _thermal) != 0) _thermal = IntPtr.Zero;
        }
        catch (Exception exception) when (exception is DllNotFoundException or EntryPointNotFoundException)
        {
            _query = IntPtr.Zero;
        }
    }

    public GpuThermalReading Read()
    {
        if (_disposed || _query == IntPtr.Zero) return new(null, null, null, null);
        try
        {
            lock (CollectionGate)
            {
                var status = PdhCollectQueryData(_query);
                if (status != 0) return new(null, null, null, null);
                var adapterDedicated = ReadArray(_dedicated);
                var adapterShared = ReadArray(_shared);
                var engines = ReadArray(_engine);
                var limit = SumValues(ReadArray(_adapterLimit));
                var processes = AggregatePerProcess(engines, ReadArray(_processDedicated), ReadArray(_processShared));
                if (!_primed)
                {
                    // Rate counters (engine utilization) need two samples.
                    _primed = true;
                    return new(null, SumValues(adapterDedicated), SumValues(adapterShared), ReadThermal(), limit, processes);
                }
                return new(BusiestEnginePercent(engines ?? []), SumValues(adapterDedicated), SumValues(adapterShared), ReadThermal(), limit, processes);
            }
        }
        catch (Exception exception) when (exception is DllNotFoundException or EntryPointNotFoundException)
        {
            Dispose();
            return new(null, null, null, null);
        }
    }

    /// <summary>
    /// Instance names look like "pid_1234_luid_0x..._0x..._phys_0_eng_3_engtype_3D". Each physical engine
    /// (adapter LUID + engine index) is summed across processes, and the busiest engine is reported, as Task Manager does.
    /// Grouping by engine type alone would add up engines from different GPUs.
    /// </summary>
    internal static double? BusiestEnginePercent(IReadOnlyList<(string Name, double Value)> items)
    {
        var byEngine = new Dictionary<string, double>(StringComparer.OrdinalIgnoreCase);
        foreach (var (name, value) in items)
        {
            var start = name.IndexOf("luid_", StringComparison.OrdinalIgnoreCase);
            var end = name.IndexOf("_engtype_", StringComparison.OrdinalIgnoreCase);
            var engine = start >= 0 && end > start ? name[start..end] : name;
            byEngine[engine] = byEngine.GetValueOrDefault(engine) + value;
        }
        return byEngine.Count == 0 ? null : Math.Clamp(byEngine.Values.Max(), 0, 100);
    }

    /// <summary>
    /// Groups engine and process-memory counter instances by process id. A process's figure is the busiest engine
    /// instance that belongs to it, which is the same rule the system-wide gauge uses.
    /// </summary>
    internal static IReadOnlyList<GpuProcessReading> AggregatePerProcess(
        IReadOnlyList<(string Name, double Value)>? engines,
        IReadOnlyList<(string Name, double Value)>? dedicated,
        IReadOnlyList<(string Name, double Value)>? shared)
    {
        var rows = new Dictionary<int, Accumulator>();
        Accumulator Row(int processId) => rows.TryGetValue(processId, out var existing) ? existing : rows[processId] = new Accumulator();

        if (engines is not null)
        {
            foreach (var (name, value) in engines)
            {
                if (ProcessIdFromInstanceName(name) is not { } processId) continue;
                var row = Row(processId);
                var percent = Math.Clamp(value, 0, 100);
                if (row.GpuPercent is null || percent > row.GpuPercent.Value) row.GpuPercent = percent;
                if (value >= 0.1 && EngineTypeFromInstanceName(name) is { } engineType &&
                    !row.Engines.Contains(engineType, StringComparer.OrdinalIgnoreCase))
                {
                    row.Engines.Add(engineType);
                }
            }
        }

        if (dedicated is not null)
        {
            foreach (var (name, value) in dedicated)
            {
                if (ProcessIdFromInstanceName(name) is not { } processId || !IsPlausibleBytes(value)) continue;
                var row = Row(processId);
                row.Dedicated = (row.Dedicated ?? 0) + (ulong)value;
            }
        }

        if (shared is not null)
        {
            foreach (var (name, value) in shared)
            {
                if (ProcessIdFromInstanceName(name) is not { } processId || !IsPlausibleBytes(value)) continue;
                var row = Row(processId);
                row.Shared = (row.Shared ?? 0) + (ulong)value;
            }
        }

        return rows
            .Where(row => row.Value.GpuPercent is not null || row.Value.Dedicated is not null || row.Value.Shared is not null)
            .OrderByDescending(row => row.Value.GpuPercent ?? -1)
            .ThenByDescending(row => row.Value.Dedicated ?? 0)
            .Select(row => new GpuProcessReading(row.Key, row.Value.GpuPercent, row.Value.Dedicated, row.Value.Shared, row.Value.Engines.ToArray()))
            .ToArray();
    }

    internal static int? ProcessIdFromInstanceName(string name)
    {
        const string prefix = "pid_";
        if (!name.StartsWith(prefix, StringComparison.OrdinalIgnoreCase)) return null;
        var end = name.IndexOf('_', prefix.Length);
        if (end <= prefix.Length) return null;
        return int.TryParse(name.AsSpan(prefix.Length, end - prefix.Length), NumberStyles.None, CultureInfo.InvariantCulture, out var processId) &&
            processId > 0 ? processId : null;
    }

    internal static string? EngineTypeFromInstanceName(string name)
    {
        const string marker = "engtype_";
        var start = name.IndexOf(marker, StringComparison.OrdinalIgnoreCase);
        if (start < 0) return null;
        var engineType = name[(start + marker.Length)..].Trim();
        return engineType.Length is > 0 and <= 32 ? engineType : null;
    }

    private static bool IsPlausibleBytes(double value) => value is >= 0 and < 1e15;

    private ulong? ReadSum(IntPtr counter) => SumValues(ReadArray(counter));

    private static ulong? SumValues(List<(string Name, double Value)>? items)
    {
        if (items is null || items.Count == 0) return null;
        var total = items.Sum(item => item.Value);
        return total is >= 0 and < 1e15 ? (ulong)total : null;
    }

    private double? ReadThermal()
    {
        var items = ReadArray(_thermal);
        if (items is null || items.Count == 0) return null;
        // The counter reports Kelvin. Keep only physically plausible readings (0..125 °C).
        var celsius = items.Select(item => item.Value - 273.15).Where(value => value is > 0 and < 125).ToArray();
        return celsius.Length == 0 ? null : Math.Round(celsius.Max(), 1);
    }

    private static List<(string Name, double Value)>? ReadArray(IntPtr counter)
    {
        if (counter == IntPtr.Zero) return null;
        uint size = 0;
        var status = PdhGetFormattedCounterArrayW(counter, FormatDouble, ref size, out var count, IntPtr.Zero);
        if (status != MoreData || size == 0 || count == 0 || count > MaximumItems) return null;
        var buffer = Marshal.AllocHGlobal((int)size);
        try
        {
            if (PdhGetFormattedCounterArrayW(counter, FormatDouble, ref size, out count, buffer) != 0) return null;
            var itemSize = Marshal.SizeOf<CounterValueItem>();
            var result = new List<(string, double)>((int)Math.Min(count, MaximumItems));
            for (var i = 0; i < count && i < MaximumItems; i++)
            {
                var item = Marshal.PtrToStructure<CounterValueItem>(buffer + i * itemSize);
                if (item.CStatus is not (ValidData or NewData) || !double.IsFinite(item.DoubleValue) || item.DoubleValue < 0) continue;
                result.Add((Marshal.PtrToStringUni(item.Name) ?? "", item.DoubleValue));
            }
            return result;
        }
        finally
        {
            Marshal.FreeHGlobal(buffer);
        }
    }

    public void Dispose()
    {
        if (_disposed) return;
        _disposed = true;
        if (_query != IntPtr.Zero) PdhCloseQuery(_query);
        _query = IntPtr.Zero;
    }

    private sealed class Accumulator
    {
        public double? GpuPercent;
        public ulong? Dedicated;
        public ulong? Shared;
        public List<string> Engines { get; } = [];
    }

    // PDH_FMT_COUNTERVALUE_ITEM_W: { LPWSTR szName; PDH_FMT_COUNTERVALUE FmtValue { DWORD CStatus; union { ... double } } }
    [StructLayout(LayoutKind.Sequential)]
    private struct CounterValueItem
    {
        public IntPtr Name;
        public uint CStatus;
        public double DoubleValue;
    }

    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [DllImport("pdh.dll", EntryPoint = "PdhOpenQueryW")]
    private static extern uint PdhOpenQueryW(IntPtr dataSource, UIntPtr userData, out IntPtr query);

    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [DllImport("pdh.dll", CharSet = CharSet.Unicode, EntryPoint = "PdhAddEnglishCounterW")]
    private static extern uint PdhAddEnglishCounterW(IntPtr query, string fullCounterPath, UIntPtr userData, out IntPtr counter);

    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [DllImport("pdh.dll", EntryPoint = "PdhCollectQueryData")]
    private static extern uint PdhCollectQueryData(IntPtr query);

    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [DllImport("pdh.dll", CharSet = CharSet.Unicode, EntryPoint = "PdhGetFormattedCounterArrayW")]
    private static extern uint PdhGetFormattedCounterArrayW(IntPtr counter, uint format, ref uint bufferSize, out uint itemCount, IntPtr itemBuffer);

    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [DllImport("pdh.dll", EntryPoint = "PdhCloseQuery")]
    private static extern uint PdhCloseQuery(IntPtr query);
}
