using System.Security;
using Downpour.Core;
using Microsoft.Win32;

namespace Downpour.Service;

/// <summary>One auto-start entry that launches a file on this PC. The path is fully qualified and exists on disk.</summary>
public sealed record AutoStartEntry(string Location, string Name, string Path);

/// <summary>
/// Bounded, read-only list of programs Windows starts automatically: Run/RunOnce keys, Winlogon launch values,
/// startup folders and Win32 services. The threat database sweep fingerprints these files so a listed hash is found
/// even when the program is not running at sweep time. Kernel and file-system drivers are skipped because the loaded
/// driver scan covers them; shortcuts (.lnk/.url) and scheduled-task actions are not resolved. The Run keys and
/// Winlogon value names are shared with <see cref="PersistenceInventoryProvider"/> so the two lists cannot drift.
/// Nothing is written, started or changed, and an unreadable location is simply skipped.
/// </summary>
public class AutoStartInventory
{
    public const int MaximumEntries = 400;
    private const int MaximumServicesInspected = 2000;

    /// <summary>Reads the current auto-start entries. Virtual so a test can supply a fixture without touching the registry.</summary>
    public virtual IReadOnlyList<AutoStartEntry> Capture()
    {
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var entries = new List<AutoStartEntry>();
        void Add(string location, string name, string? command, bool service = false)
        {
            if (entries.Count >= MaximumEntries) return;
            var target = service ? ServiceInstallAnalyzer.NormalizeImagePath(command) : PersistenceAnalyzer.CommandTarget(command ?? "");
            if (PersistenceInventoryProvider.ResolveTarget(target) is { } path && seen.Add(path))
                entries.Add(new AutoStartEntry(location, Clean(name, 120), path));
        }

        foreach (var (hive, hiveName, path) in PersistenceInventoryProvider.RunKeys)
        {
            try
            {
                using var root = RegistryKey.OpenBaseKey(hive, RegistryView.Registry64);
                using var key = root.OpenSubKey(path);
                if (key is null) continue;
                foreach (var name in key.GetValueNames())
                    if (key.GetValue(name, null, RegistryValueOptions.DoNotExpandEnvironmentNames) is string value)
                        Add($"{hiveName}\\{path}", name.Length == 0 ? "(Default)" : name, value);
            }
            catch (Exception ex) when (ex is SecurityException or UnauthorizedAccessException or IOException) { }
        }

        foreach (var (hive, hiveName) in new[] { (RegistryHive.LocalMachine, "HKLM"), (RegistryHive.CurrentUser, "HKCU") })
        {
            try
            {
                using var root = RegistryKey.OpenBaseKey(hive, RegistryView.Registry64);
                using var key = root.OpenSubKey(PersistenceInventoryProvider.WinlogonPath);
                if (key is null) continue;
                foreach (var name in PersistenceInventoryProvider.WinlogonPersistenceValues)
                {
                    if (key.GetValue(name, null, RegistryValueOptions.DoNotExpandEnvironmentNames) is not { } value) continue;
                    var text = value is string[] parts ? string.Join(" ", parts) : value.ToString() ?? "";
                    Add($"{hiveName}\\{PersistenceInventoryProvider.WinlogonPath}", name, text);
                }
            }
            catch (Exception ex) when (ex is SecurityException or UnauthorizedAccessException or IOException) { }
        }

        foreach (var (folder, label) in new[]
        {
            (Environment.GetFolderPath(Environment.SpecialFolder.Startup), "Current user startup folder"),
            (Environment.GetFolderPath(Environment.SpecialFolder.CommonStartup), "All users startup folder"),
        })
        {
            if (string.IsNullOrEmpty(folder)) continue;
            try
            {
                foreach (var file in Directory.EnumerateFiles(folder).Take(MaximumEntries))
                {
                    if (entries.Count >= MaximumEntries) break;
                    var name = Path.GetFileName(file);
                    if (name.Equals("desktop.ini", StringComparison.OrdinalIgnoreCase) ||
                        name.EndsWith(".lnk", StringComparison.OrdinalIgnoreCase) || name.EndsWith(".url", StringComparison.OrdinalIgnoreCase)) continue;
                    if (Path.IsPathFullyQualified(file) && seen.Add(file)) entries.Add(new AutoStartEntry(label, Clean(name, 120), file));
                }
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or SecurityException) { }
        }

        try
        {
            using var root = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64);
            using var services = root.OpenSubKey(@"SYSTEM\CurrentControlSet\Services");
            if (services is not null)
            {
                var inspected = 0;
                foreach (var serviceName in services.GetSubKeyNames())
                {
                    if (++inspected > MaximumServicesInspected || entries.Count >= MaximumEntries) break;
                    try
                    {
                        using var key = services.OpenSubKey(serviceName);
                        if (key is null || key.GetValue("Type", 0) is not int type || (type & 0x30) == 0) continue;
                        if (key.GetValue("ImagePath", null, RegistryValueOptions.DoNotExpandEnvironmentNames) is string image)
                            Add("Service", serviceName, image, service: true);
                    }
                    catch (Exception ex) when (ex is SecurityException or UnauthorizedAccessException or IOException) { }
                }
            }
        }
        catch (Exception ex) when (ex is SecurityException or UnauthorizedAccessException or IOException) { }

        return entries;
    }

    private static string Clean(string value, int max)
    {
        var clean = new string(value.Where(c => !char.IsControl(c)).ToArray()).Trim();
        return clean.Length <= max ? clean : clean[..max];
    }
}
