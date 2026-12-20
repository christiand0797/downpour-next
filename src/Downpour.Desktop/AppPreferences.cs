using System.Globalization;
using System.Runtime.InteropServices;
using Windows.Foundation.Collections;
using Windows.Storage;

namespace Downpour_Desktop;

/// <summary>Small, non-sensitive per-user preferences stored in the packaged app's local settings.</summary>
public static class AppPreferences
{
    private const string Prefix = "Downpour.Next.Preferences.v1.";

    // Name, default. Defaults for alerts follow v29: minimize_to_tray=true, sound alarm off with a CRITICAL threshold.
    private static readonly (string Key, bool Default)[] Definitions =
    [
        ("rainEffectsEnabled", true),
        ("reduceMotion", false),
        ("autoStormCycle", true),
        ("notificationsEnabled", true),
        ("minimizeToTray", true),
        ("soundAlarmEnabled", false),
        ("soundAlarmIncludesHigh", false),
        ("ransomwareContentSampling", true),
        ("setupPermissionsSeen", false),
        ("setupQuietPeriodSeen", false),
    ];

    // Free-text choices: display ids are machine-specific device names and the clock style is a small index, so they
    // are saved locally but are deliberately absent from PortableKeys: another PC has different monitors.
    private static readonly string[] TextKeys = ["windowMonitor", "visualsMonitor", "clockStyle"];

    /// <summary>
    /// The switches a portable bundle may carry. The setup acknowledgements are deliberately absent: they record that
    /// this person saw an explanation on this PC, which is not true on the PC the bundle is carried to.
    /// </summary>
    private static readonly string[] PortableKeys =
    [
        "rainEffectsEnabled",
        "reduceMotion",
        "autoStormCycle",
        "notificationsEnabled",
        "minimizeToTray",
        "soundAlarmEnabled",
        "soundAlarmIncludesHigh",
        "ransomwareContentSampling",
    ];

    private static readonly Dictionary<string, bool> Values = Definitions.ToDictionary(d => d.Key, d => d.Default, StringComparer.Ordinal);
    private static readonly Dictionary<string, string> TextValues = new(StringComparer.Ordinal)
    {
        ["windowMonitor"] = "",
        ["visualsMonitor"] = "",
        ["clockStyle"] = "",
    };
    private static bool _loaded;
    private static bool _usePortableSettingsFile;

    public static event Action? Changed;
    public static bool PersistenceAvailable { get; private set; } = true;

    public static bool RainEffectsEnabled { get => Values["rainEffectsEnabled"]; set => Set("rainEffectsEnabled", value); }
    public static bool ReduceMotion { get => Values["reduceMotion"]; set => Set("reduceMotion", value); }
    public static bool AutoStormCycle { get => Values["autoStormCycle"]; set => Set("autoStormCycle", value); }
    public static bool NotificationsEnabled { get => Values["notificationsEnabled"]; set => Set("notificationsEnabled", value); }
    public static bool MinimizeToTray { get => Values["minimizeToTray"]; set => Set("minimizeToTray", value); }
    public static bool SoundAlarmEnabled { get => Values["soundAlarmEnabled"]; set => Set("soundAlarmEnabled", value); }
    public static bool SoundAlarmIncludesHigh { get => Values["soundAlarmIncludesHigh"]; set => Set("soundAlarmIncludesHigh", value); }
    public static bool RansomwareContentSampling { get => Values["ransomwareContentSampling"]; set => Set("ransomwareContentSampling", value); }

    /// <summary>The DisplayArea.DisplayId the main window should open on; empty keeps Windows' own placement.</summary>
    public static string WindowMonitorId { get => TextValues["windowMonitor"]; set => SetText("windowMonitor", value); }

    /// <summary>The DisplayArea.DisplayId the fullscreen Visuals overlay should fill; empty follows the main window.</summary>
    public static string VisualsMonitorId { get => TextValues["visualsMonitor"]; set => SetText("visualsMonitor", value); }

    /// <summary>
    /// The clock style the Visuals page last drew; the page clamps it to its own catalogue. Stored as text so a
    /// malformed value simply falls back to the first style instead of failing the whole preference load.
    /// </summary>
    public static int VisualsClockStyle
    {
        get => int.TryParse(TextValues["clockStyle"], NumberStyles.None, CultureInfo.InvariantCulture, out var style) ? style : 0;
        set => SetText("clockStyle", value.ToString(CultureInfo.InvariantCulture));
    }

    /// <summary>The person has seen why administrator access changes what can be read; not a claim that elevation exists.</summary>
    public static bool SetupPermissionsSeen { get => Values["setupPermissionsSeen"]; set => Set("setupPermissionsSeen", value); }

    /// <summary>The person has seen the expected-quiet-start explanation.</summary>
    public static bool SetupQuietPeriodSeen { get => Values["setupQuietPeriodSeen"]; set => Set("setupQuietPeriodSeen", value); }

    public static void Load()
    {
        if (_loaded) return;
        _loaded = true;
        try
        {
            var stored = ApplicationData.Current.LocalSettings.Values;
            foreach (var (key, fallback) in Definitions) Values[key] = Read(stored, key, fallback);
            foreach (var key in TextKeys) TextValues[key] = ReadText(stored, key);
            PersistenceAvailable = true;
        }
        catch (Exception exception) when (IsStorageUnavailable(exception))
        {
            _usePortableSettingsFile = true;
            try
            {
                foreach (var (key, value) in ReadPortableSettings()) Values[key] = value;
                foreach (var key in TextKeys) TextValues[key] = ReadPortableText(key);
                PersistenceAvailable = true;
            }
            catch (Exception fileException) when (fileException is IOException or UnauthorizedAccessException or ArgumentException or InvalidDataException)
            {
                PersistenceAvailable = false;
            }
        }
    }

    /// <summary>The preference names a bundle uses, in the same PascalCase form as the local preferences file.</summary>
    public static IReadOnlyList<string> PortableNames { get; } = PortableKeys.Select(FileKey).ToArray();

    /// <summary>A copy of the portable switches, so an export cannot observe a value change halfway through.</summary>
    public static IReadOnlyDictionary<string, bool> ReadPortableValues() =>
        PortableKeys.ToDictionary(FileKey, key => Values[key], StringComparer.Ordinal);

    /// <summary>
    /// Applies known portable switches and returns how many actually changed. Unknown names are skipped here; the bundle
    /// reader refuses a whole document that names one before this is reached.
    /// </summary>
    public static int ApplyPortableValues(IReadOnlyDictionary<string, bool> values)
    {
        var applied = 0;
        foreach (var pair in values)
        {
            var key = PortableKeys.FirstOrDefault(candidate => string.Equals(FileKey(candidate), pair.Key, StringComparison.Ordinal));
            if (key is null || Values[key] == pair.Value) continue;
            Set(key, pair.Value);
            applied++;
        }
        return applied;
    }

    private static bool Read(IPropertySet values, string key, bool fallback) =>
        values.TryGetValue(Prefix + key, out var stored) && stored is bool value ? value : fallback;

    private static string ReadText(IPropertySet values, string key) =>
        values.TryGetValue(Prefix + key, out var stored) && stored is string value ? NormalizeDisplayId(value) : "";

    private static void Set(string key, bool value)
    {
        if (Values[key] == value) return;
        Values[key] = value;
        if (_usePortableSettingsFile)
        {
            PersistPortableSettings();
        }
        else
        {
            try
            {
                ApplicationData.Current.LocalSettings.Values[Prefix + key] = value;
                PersistenceAvailable = true;
            }
            catch (Exception exception) when (IsStorageUnavailable(exception))
            {
                _usePortableSettingsFile = true;
                PersistPortableSettings();
            }
        }
        Changed?.Invoke();
    }

    /// <summary>
    /// Saves a display id next to the other preferences. An empty value is the documented default (Windows placement
    /// for the window, follow-the-window for the overlay). Falls back to the bounded local settings file when packaged
    /// storage is unavailable, exactly like the switches.
    /// </summary>
    private static void SetText(string key, string? value)
    {
        value = NormalizeDisplayId(value);
        if (TextValues[key] == value) return;
        TextValues[key] = value;
        if (_usePortableSettingsFile)
        {
            PersistPortableSettings();
        }
        else
        {
            try
            {
                ApplicationData.Current.LocalSettings.Values[Prefix + key] = value;
                PersistenceAvailable = true;
            }
            catch (Exception exception) when (IsStorageUnavailable(exception))
            {
                _usePortableSettingsFile = true;
                PersistPortableSettings();
            }
        }
        Changed?.Invoke();
    }

    /// <summary>Display ids are device names, never free text: trim, drop control characters and bound the length.</summary>
    private static string NormalizeDisplayId(string? value)
    {
        if (string.IsNullOrWhiteSpace(value)) return "";
        return new string(value.Where(character => !char.IsControl(character)).Take(128).ToArray()).Trim();
    }

    private static bool IsStorageUnavailable(Exception exception) =>
        exception is InvalidOperationException or UnauthorizedAccessException or COMException;

    /// <summary>Reads known keys only. File keys use PascalCase (RainEffectsEnabled=...) for compatibility with earlier files.</summary>
    private static IEnumerable<(string Key, bool Value)> ReadPortableSettings()
    {
        var path = GetPortableSettingsPath();
        if (!File.Exists(path)) yield break;
        if (new FileInfo(path).Length > 4096) throw new InvalidDataException("The local preferences file exceeds its size limit.");
        var known = Definitions.ToDictionary(d => FileKey(d.Key), d => d.Key, StringComparer.OrdinalIgnoreCase);
        foreach (var line in File.ReadLines(path).Take(32))
        {
            var separator = line.IndexOf('=');
            if (separator <= 0 || separator == line.Length - 1) continue;
            if (known.TryGetValue(line[..separator].Trim(), out var key) && bool.TryParse(line[(separator + 1)..].Trim(), out var value))
                yield return (key, value);
        }
    }

    private static void PersistPortableSettings()
    {
        try
        {
            var path = GetPortableSettingsPath();
            Directory.CreateDirectory(Path.GetDirectoryName(path)!);
            var lines = Definitions.Select(d => $"{FileKey(d.Key)}={Values[d.Key]}")
                .Concat(TextKeys.Select(key => $"{FileKey(key)}={TextValues[key]}"));
            File.WriteAllLines(path, lines);
            PersistenceAvailable = true;
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException or ArgumentException)
        {
            PersistenceAvailable = false;
        }
    }

    private static string ReadPortableText(string key)
    {
        try
        {
            var path = GetPortableSettingsPath();
            if (!File.Exists(path) || new FileInfo(path).Length > 4096) return "";
            var wanted = FileKey(key);
            foreach (var line in File.ReadLines(path).Take(64))
            {
                var separator = line.IndexOf('=');
                if (separator <= 0) continue;
                if (line[..separator].Trim().Equals(wanted, StringComparison.OrdinalIgnoreCase))
                    return NormalizeDisplayId(line[(separator + 1)..]);
            }
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException or ArgumentException)
        {
            // The caller keeps the automatic default when the local file cannot be read.
        }
        return "";
    }

    private static string FileKey(string key) => char.ToUpperInvariant(key[0]) + key[1..];

    private static string GetPortableSettingsPath() => Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "DownpourNext", "preferences.v1.ini");
}
