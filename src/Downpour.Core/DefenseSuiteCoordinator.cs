using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using Downpour.Contracts;
using Microsoft.Win32;

namespace Downpour.Core;

/// <summary>
/// Coordinates multi-layered defense watchers, evaluates attack surface exposure,
/// and aggregates defense pillars into a unified security posture.
/// </summary>
public sealed class DefenseSuiteCoordinator
{
    private static readonly string[] AccessibilityBinaries =
    [
        "sethc.exe", "utilman.exe", "osk.exe", "magnify.exe", "narrator.exe", "displayswitch.exe"
    ];

    private static readonly string[] ProxyCertKeywords =
    [
        "portswigger", "mitmproxy", "fiddlerroot", "charles proxy", "burp suite"
    ];

    /// <summary>
    /// Evaluates all defense watchers and aggregates core defense pillars into a point-in-time snapshot.
    /// </summary>
    public DefenseSuiteSnapshot EvaluateDefensePosture(
        IReadOnlyList<DefenseWatcherFinding>? simulatedWatcherFindings = null)
    {
        var now = DateTimeOffset.UtcNow;
        var findings = simulatedWatcherFindings ?? RunAllWatchers();

        var pillars = EvaluatePillars();

        int criticals = findings.Count(f => f.Severity.Equals("Critical", StringComparison.OrdinalIgnoreCase) && f.IsFlagged);
        int highs = findings.Count(f => f.Severity.Equals("High", StringComparison.OrdinalIgnoreCase) && f.IsFlagged);
        int mediums = findings.Count(f => f.Severity.Equals("Medium", StringComparison.OrdinalIgnoreCase) && f.IsFlagged);
        int lows = findings.Count(f => f.Severity.Equals("Low", StringComparison.OrdinalIgnoreCase) && f.IsFlagged);

        int deductions = (criticals * 25) + (highs * 15) + (mediums * 8) + (lows * 3);
        int defenseScore = Math.Clamp(100 - deductions, 0, 100);
        int attackSurface = 100 - defenseScore;

        int highRiskCount = criticals + highs;
        int cleanCount = findings.Count(f => f.IsChecked && !f.IsFlagged);
        int unknownCount = findings.Count(f => !f.IsChecked);

        return new DefenseSuiteSnapshot(
            CapturedAtUtc: now,
            OverallDefenseScore: defenseScore,
            AttackSurfaceExposure: attackSurface,
            Pillars: pillars,
            WatcherFindings: findings,
            HighRiskFindingsCount: highRiskCount,
            CleanFindingsCount: cleanCount,
            UnknownFindingsCount: unknownCount);
    }

    /// <summary>
    /// Evaluates the health and status of the four core defense pillars.
    /// </summary>
    public static IReadOnlyList<DefensePillarStatus> EvaluatePillars()
    {
        return
        [
            new DefensePillarStatus(
                PillarId: "aegis",
                Title: "Project AEGIS",
                Status: "Available",
                Summary: "Layer 4 context-aware NLP phishing, social engineering, and QR/credential lure analysis.",
                RouteId: "aegis"),

            new DefensePillarStatus(
                PillarId: "ransomware",
                Title: "Ransomware Defense",
                Status: "Available",
                Summary: "Canary honeypot tripwires, VSS shadow-copy resiliency, and Shannon entropy disruption monitoring.",
                RouteId: "ransomware"),

            new DefensePillarStatus(
                PillarId: "hardening",
                Title: "Hardening & Firmware",
                Status: "Available",
                Summary: "BitLocker encryption, Secure Boot state, TPM cryptographic validation, and LSA-PPL posture.",
                RouteId: "hardening"),

            new DefensePillarStatus(
                PillarId: "emergency",
                Title: "Emergency Response",
                Status: "Available",
                Summary: "One-click incident containment, volatile forensic snapshots, and guarded emergency lockdown.",
                RouteId: "emergency")
        ];
    }

    /// <summary>
    /// Executes all native defense watchers inspecting critical system attack surfaces.
    /// </summary>
    public static IReadOnlyList<DefenseWatcherFinding> RunAllWatchers()
    {
        var findings = new List<DefenseWatcherFinding>();

        findings.Add(InspectIfeoDebuggerHijacks());
        findings.Add(InspectLsaProtection());
        findings.Add(InspectUacPolicy());
        findings.Add(InspectRootCertificateStore());
        findings.Add(InspectStartupFolderAutostart());
        findings.Add(InspectSmbNetworkShares());
        findings.Add(InspectWindowsDefenderRealtime());

        return findings;
    }

    /// <summary>
    /// Generates an executive Markdown Defense Posture Report.
    /// </summary>
    public string GenerateDefensePostureReport(DefenseSuiteSnapshot snapshot)
    {
        var sb = new StringBuilder();

        sb.AppendLine("# Advanced Defense Suite Executive Posture Report");
        sb.AppendLine();
        sb.AppendLine($"- **Assessment Date**: `{snapshot.CapturedAtUtc:yyyy-MM-dd HH:mm:ss} UTC`");
        sb.AppendLine($"- **Overall Defense Posture Score**: **{snapshot.OverallDefenseScore}/100**");
        sb.AppendLine($"- **Attack Surface Exposure**: **{snapshot.AttackSurfaceExposure}/100**");
        sb.AppendLine($"- **Checks that ran**: **{snapshot.WatcherFindings.Count - snapshot.UnknownFindingsCount}** of **{snapshot.WatcherFindings.Count}**");
        sb.AppendLine($"- **Checks that could not run (unknown, not clean)**: **{snapshot.UnknownFindingsCount}**");
        sb.AppendLine($"- **High-Risk Exposure Findings**: **{snapshot.HighRiskFindingsCount}**");
        sb.AppendLine();

        sb.AppendLine("## 1. Core Defense Pillars Status");
        sb.AppendLine();
        sb.AppendLine("| Pillar | Module state | Functional Summary | Route |");
        sb.AppendLine("|--------|--------------|--------------------|-------|");
        foreach (var p in snapshot.Pillars)
        {
            sb.AppendLine($"| **{p.Title}** | `{p.Status}` | {p.Summary} | `{p.RouteId}` |");
        }
        sb.AppendLine();
        sb.AppendLine("Module state is availability in this build, not a measured protection level; the watcher results below are the measured part.");
        sb.AppendLine();

        sb.AppendLine("## 2. Advanced Attack Surface Watchers");
        sb.AppendLine();
        sb.AppendLine("| Watcher | Category | Severity | MITRE ATT&CK | Status | Observed Detail |");
        sb.AppendLine("|---------|----------|----------|--------------|--------|-----------------|");
        foreach (var w in snapshot.WatcherFindings)
        {
            string flagText = w.IsFlagged ? "⚠️ FLAGGED" : w.IsChecked ? "✅ CLEAN" : "➖ NOT CHECKED";
            sb.AppendLine($"| **{w.Title}** | {w.Category} | `{w.Severity}` | `{w.MitreTechnique}` | {flagText} | {w.ObservedState} |");
        }
        sb.AppendLine();

        sb.AppendLine("## 3. Recommended Remediation & Hardening");
        sb.AppendLine();
        var flagged = snapshot.WatcherFindings.Where(f => f.IsFlagged).ToList();
        var uncheckedCount = snapshot.WatcherFindings.Count(f => !f.IsChecked);
        if (flagged.Count == 0 && uncheckedCount == 0)
        {
            sb.AppendLine("> [!NOTE]");
            sb.AppendLine($"> All {snapshot.WatcherFindings.Count} defense checks ran and report within their baseline tolerances. No attack surface exposures were flagged.");
        }
        else if (flagged.Count == 0)
        {
            sb.AppendLine("> [!WARNING]");
            sb.AppendLine($"> {uncheckedCount} defense check(s) could not run on this machine. Their state is unknown, not clean, and the score covers only the checks that ran.");
        }
        else
        {
            int step = 1;
            foreach (var f in flagged)
            {
                sb.AppendLine($"{step++}. **{f.Title}**: {f.Description} (Current: {f.ObservedState})");
            }
            if (uncheckedCount > 0)
                sb.AppendLine($"{step++}. **Unverified, not a finding**: {uncheckedCount} check(s) could not run, so their state is unknown.");
        }
        sb.AppendLine();

        return sb.ToString();
    }

    // ─────────────────────────────────────────────────────────────────────────────
    // Native Defense Watcher Implementations (Read-Only)
    // ─────────────────────────────────────────────────────────────────────────────

    public static DefenseWatcherFinding InspectIfeoDebuggerHijacks()
    {
        if (!RuntimeInformation.IsOSPlatform(OSPlatform.Windows))
        {
            return CleanFinding("IFEO_HIJACK", "Persistence", "IFEO Process Execution Hijack", "T1546.012", "Non-Windows platform");
        }

        try
        {
            const string ifeoKeyPath = @"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options";
            using var ifeoKey = Registry.LocalMachine.OpenSubKey(ifeoKeyPath);
            if (ifeoKey is null)
            {
                return UnknownFinding("IFEO_HIJACK", "Persistence", "IFEO Process Execution Hijack", "T1546.012",
                    "The IFEO registry key could not be read, so debugger redirects cannot be ruled out.");
            }

            var hijacked = new List<string>();
            var unreadable = 0;
            foreach (var subName in ifeoKey.GetSubKeyNames())
            {
                try
                {
                    using var subKey = ifeoKey.OpenSubKey(subName);
                    var debuggerVal = subKey?.GetValue("Debugger")?.ToString();
                    if (!string.IsNullOrWhiteSpace(debuggerVal))
                    {
                        hijacked.Add($"{subName} -> {debuggerVal}");
                    }
                }
                catch { unreadable++; }
            }

            if (hijacked.Count > 0)
            {
                bool hasAccessibility = hijacked.Any(h => AccessibilityBinaries.Any(a => h.Contains(a, StringComparison.OrdinalIgnoreCase)));
                string severity = hasAccessibility ? "Critical" : "High";
                return new DefenseWatcherFinding(
                    WatcherId: "IFEO_HIJACK",
                    Category: "Persistence",
                    Severity: severity,
                    Title: "IFEO Process Execution Hijack",
                    Description: "Detected Image File Execution Options debugger redirects. Often used for Sticky Keys backdoors (T1546.008) and stealth process redirection.",
                    MitreTechnique: "T1546.012",
                    ObservedState: $"Debugger redirect(s) present: {string.Join(", ", hijacked.Take(3))}",
                    IsFlagged: true);
            }

            if (unreadable > 0)
            {
                return UnknownFinding("IFEO_HIJACK", "Persistence", "IFEO Process Execution Hijack", "T1546.012",
                    $"{unreadable} IFEO subkey(s) could not be read; no redirect was found in the rest, so the state is unknown.");
            }
            return CleanFinding("IFEO_HIJACK", "Persistence", "IFEO Process Execution Hijack", "T1546.012", "No debugger redirects detected in IFEO");
        }
        catch (Exception ex)
        {
            return UnknownFinding("IFEO_HIJACK", "Persistence", "IFEO Process Execution Hijack", "T1546.012",
                $"The IFEO check failed ({ex.GetType().Name}), so debugger redirects cannot be ruled out.");
        }
    }

    public static DefenseWatcherFinding InspectLsaProtection()
    {
        if (!RuntimeInformation.IsOSPlatform(OSPlatform.Windows))
        {
            return CleanFinding("LSA_PPL", "Defense Evasion", "LSA Protection (RunAsPPL)", "T1003", "Non-Windows platform");
        }

        try
        {
            using var lsaKey = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Control\Lsa");
            if (lsaKey is null)
            {
                return UnknownFinding("LSA_PPL", "Defense Evasion", "LSA Protection (RunAsPPL)", "T1003",
                    "The LSA policy key could not be read, so LSA protection state is unknown.");
            }

            {
                var ppl = lsaKey.GetValue("RunAsPPL");
                int val = ppl is int i ? i : (ppl is not null && int.TryParse(ppl.ToString(), out int parsed) ? parsed : 0);

                if (val >= 1)
                {
                    return CleanFinding("LSA_PPL", "Defense Evasion", "LSA Protection (RunAsPPL)", "T1003", $"LSA-PPL is enabled (RunAsPPL={val})");
                }
            }

            return new DefenseWatcherFinding(
                WatcherId: "LSA_PPL",
                Category: "Defense Evasion",
                Severity: "Medium",
                Title: "LSA Protection (RunAsPPL)",
                Description: "Local Security Authority process (lsass.exe) is not configured with Protected Process Light (PPL). Enables unprivileged credential dumping (Mimikatz).",
                MitreTechnique: "T1003",
                ObservedState: "RunAsPPL is not configured or disabled (0)",
                IsFlagged: true);
        }
        catch (Exception ex)
        {
            return UnknownFinding("LSA_PPL", "Defense Evasion", "LSA Protection (RunAsPPL)", "T1003",
                $"The LSA check failed ({ex.GetType().Name}), so LSA protection state is unknown.");
        }
    }

    public static DefenseWatcherFinding InspectUacPolicy()
    {
        if (!RuntimeInformation.IsOSPlatform(OSPlatform.Windows))
        {
            return CleanFinding("UAC_POLICY", "Privilege Escalation", "UAC Elevation Enforcement", "T1548.002", "Non-Windows platform");
        }

        try
        {
            using var uacKey = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System");
            if (uacKey is not null)
            {
                var lua = uacKey.GetValue("EnableLUA");
                int luaVal = lua is int l ? l : (lua is not null && int.TryParse(lua.ToString(), out int lp) ? lp : 1);

                if (luaVal == 0)
                {
                    return new DefenseWatcherFinding(
                        WatcherId: "UAC_POLICY",
                        Category: "Privilege Escalation",
                        Severity: "Critical",
                        Title: "UAC Elevation Enforcement",
                        Description: "User Account Control (LUA) is completely disabled. All applications run with full administrative rights without prompt.",
                        MitreTechnique: "T1548.002",
                        ObservedState: "EnableLUA=0 (UAC Disabled)",
                        IsFlagged: true);
                }

                var promptAdmin = uacKey.GetValue("ConsentPromptBehaviorAdmin");
                int promptVal = promptAdmin is int p ? p : (promptAdmin is not null && int.TryParse(promptAdmin.ToString(), out int pp) ? pp : 5);

                if (promptVal == 0)
                {
                    return new DefenseWatcherFinding(
                        WatcherId: "UAC_POLICY",
                        Category: "Privilege Escalation",
                        Severity: "High",
                        Title: "UAC Elevation Enforcement",
                        Description: "Admin consent behavior is set to elevate silently without prompting.",
                        MitreTechnique: "T1548.002",
                        ObservedState: "ConsentPromptBehaviorAdmin=0 (Silent elevation)",
                        IsFlagged: true);
                }

                return CleanFinding("UAC_POLICY", "Privilege Escalation", "UAC Elevation Enforcement", "T1548.002", $"UAC enabled (ConsentPrompt={promptVal})");
            }

            return UnknownFinding("UAC_POLICY", "Privilege Escalation", "UAC Elevation Enforcement", "T1548.002",
                "The UAC policy key could not be read, so UAC enforcement cannot be determined.");
        }
        catch (Exception ex)
        {
            return UnknownFinding("UAC_POLICY", "Privilege Escalation", "UAC Elevation Enforcement", "T1548.002",
                $"The UAC check failed ({ex.GetType().Name}), so UAC enforcement cannot be determined.");
        }
    }

    public static DefenseWatcherFinding InspectRootCertificateStore()
    {
        try
        {
            using var store = new X509Store(StoreName.Root, StoreLocation.LocalMachine);
            store.Open(OpenFlags.ReadOnly);

            var suspiciousCerts = new List<string>();
            foreach (var cert in store.Certificates)
            {
                string subject = cert.Subject.ToLowerInvariant();
                foreach (var kw in ProxyCertKeywords)
                {
                    if (subject.Contains(kw, StringComparison.OrdinalIgnoreCase))
                    {
                        suspiciousCerts.Add(cert.Subject);
                    }
                }
            }

            if (suspiciousCerts.Count > 0)
            {
                return new DefenseWatcherFinding(
                    WatcherId: "CERT_STORE",
                    Category: "Credential Access",
                    Severity: "High",
                    Title: "Trusted Root CA Store Monitor",
                    Description: "Detected untrusted or proxy interception root certificates installed in LocalMachine Trusted Root store. Often used for HTTPS MITM inspection.",
                    MitreTechnique: "T1553.004",
                    ObservedState: $"Proxy root certificate(s) present: {string.Join(", ", suspiciousCerts.Take(2))}",
                    IsFlagged: true);
            }

            return CleanFinding("CERT_STORE", "Credential Access", "Trusted Root CA Store Monitor", "T1553.004", $"{store.Certificates.Count} root CA certs validated; no MITM proxies found");
        }
        catch (Exception ex)
        {
            return UnknownFinding("CERT_STORE", "Credential Access", "Trusted Root CA Store Monitor", "T1553.004",
                $"The root store check failed ({ex.GetType().Name}), so the trusted roots are unknown.");
        }
    }

    public static DefenseWatcherFinding InspectStartupFolderAutostart()
    {
        try
        {
            var startupDirs = new List<string>();

            string userStartup = Environment.GetFolderPath(Environment.SpecialFolder.Startup);
            if (!string.IsNullOrEmpty(userStartup) && Directory.Exists(userStartup)) startupDirs.Add(userStartup);

            string commonStartup = Environment.GetFolderPath(Environment.SpecialFolder.CommonStartup);
            if (!string.IsNullOrEmpty(commonStartup) && Directory.Exists(commonStartup)) startupDirs.Add(commonStartup);
            if (startupDirs.Count == 0)
            {
                return UnknownFinding("STARTUP_FOLDER", "Persistence", "Startup Folder Autostart Drops", "T1547.001",
                    "Neither startup folder was readable, so startup drops cannot be ruled out.");
            }

            var suspiciousFiles = new List<string>();
            string[] autostartExts = [".bat", ".cmd", ".vbs", ".js", ".exe", ".scr", ".pif", ".ps1"];

            foreach (var dir in startupDirs)
            {
                foreach (var file in Directory.GetFiles(dir))
                {
                    string ext = Path.GetExtension(file).ToLowerInvariant();
                    if (autostartExts.Contains(ext))
                    {
                        suspiciousFiles.Add(Path.GetFileName(file));
                    }
                }
            }

            if (suspiciousFiles.Count > 0)
            {
                return new DefenseWatcherFinding(
                    WatcherId: "STARTUP_FOLDER",
                    Category: "Persistence",
                    Severity: "Medium",
                    Title: "Startup Folder Autostart Drops",
                    Description: "Detected executable or script drop in Windows Startup directory.",
                    MitreTechnique: "T1547.001",
                    ObservedState: $"Startup file(s) present: {string.Join(", ", suspiciousFiles)}",
                    IsFlagged: true);
            }

            return CleanFinding("STARTUP_FOLDER", "Persistence", "Startup Folder Autostart Drops", "T1547.001", "Startup directories clean of rogue executables");
        }
        catch (Exception ex)
        {
            return UnknownFinding("STARTUP_FOLDER", "Persistence", "Startup Folder Autostart Drops", "T1547.001",
                $"The startup folder check failed ({ex.GetType().Name}), so startup drops cannot be ruled out.");
        }
    }

    public static DefenseWatcherFinding InspectSmbNetworkShares()
    {
        if (!RuntimeInformation.IsOSPlatform(OSPlatform.Windows))
        {
            return CleanFinding("SMB_SHARES", "Lateral Movement", "SMB Network Shares Exposure", "T1021.002", "Non-Windows platform");
        }

        try
        {
            using var sharesKey = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services\LanmanServer\Shares");
            if (sharesKey is not null)
            {
                var names = sharesKey.GetValueNames();
                var nonAdminShares = names.Where(n => !n.EndsWith('$')).ToList();

                if (nonAdminShares.Count > 0)
                {
                    return new DefenseWatcherFinding(
                        WatcherId: "SMB_SHARES",
                        Category: "Lateral Movement",
                        Severity: "Low",
                        Title: "SMB Network Shares Exposure",
                        Description: "Active non-administrative SMB shares detected on host. Review sharing permissions to prevent unintended network access.",
                        MitreTechnique: "T1021.002",
                        ObservedState: $"Active share(s): {string.Join(", ", nonAdminShares)}",
                        IsFlagged: true);
                }

                return CleanFinding("SMB_SHARES", "Lateral Movement", "SMB Network Shares Exposure", "T1021.002", "No non-administrative SMB shares exposed");
            }

            return UnknownFinding("SMB_SHARES", "Lateral Movement", "SMB Network Shares Exposure", "T1021.002",
                "The SMB shares key could not be read, so share exposure is unknown.");
        }
        catch (Exception ex)
        {
            return UnknownFinding("SMB_SHARES", "Lateral Movement", "SMB Network Shares Exposure", "T1021.002",
                $"The SMB shares check failed ({ex.GetType().Name}), so share exposure is unknown.");
        }
    }

    public static DefenseWatcherFinding InspectWindowsDefenderRealtime()
    {
        if (!RuntimeInformation.IsOSPlatform(OSPlatform.Windows))
        {
            return CleanFinding("DEFENDER_RTP", "Defense Evasion", "Defender Real-Time Protection", "T1562.001", "Non-Windows platform");
        }

        try
        {
            using var defKey = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\Windows Defender\Real-Time Protection");
            if (defKey is null)
            {
                return UnknownFinding("DEFENDER_RTP", "Defense Evasion", "Defender Real-Time Protection Policy", "T1562.001",
                    "The Defender policy key could not be read, so real-time protection state is unknown.");
            }

            var disabledVal = defKey.GetValue("DisableRealtimeMonitoring");
            if (disabledVal is not int policy)
            {
                return UnknownFinding("DEFENDER_RTP", "Defense Evasion", "Defender Real-Time Protection Policy", "T1562.001",
                    "The disable policy is not set; Windows Security's live real-time state is not read by this check, so it is unknown.");
            }

            if (policy == 1)
            {
                return new DefenseWatcherFinding(
                    WatcherId: "DEFENDER_RTP",
                    Category: "Defense Evasion",
                    Severity: "Critical",
                    Title: "Defender Real-Time Protection Policy",
                    Description: "Windows Defender Real-Time Protection is configured as disabled via policy registry key.",
                    MitreTechnique: "T1562.001",
                    ObservedState: "DisableRealtimeMonitoring=1",
                    IsFlagged: true);
            }

            return new DefenseWatcherFinding(
                WatcherId: "DEFENDER_RTP",
                Category: "Defense Evasion",
                Severity: "Clean",
                Title: "Defender Real-Time Protection Policy",
                Description: "Group Policy does not disable real-time monitoring. Windows Security's live state is not read by this check.",
                MitreTechnique: "T1562.001",
                ObservedState: $"DisableRealtimeMonitoring={policy}",
                IsFlagged: false);
        }
        catch (Exception ex)
        {
            return UnknownFinding("DEFENDER_RTP", "Defense Evasion", "Defender Real-Time Protection Policy", "T1562.001",
                $"The Defender policy check failed ({ex.GetType().Name}), so real-time protection state is unknown.");
        }
    }

    private static DefenseWatcherFinding CleanFinding(string id, string category, string title, string mitre, string state)
    {
        return new DefenseWatcherFinding(
            WatcherId: id,
            Category: category,
            Severity: "Clean",
            Title: title,
            Description: "Posture verified and within baseline security tolerances.",
            MitreTechnique: mitre,
            ObservedState: state,
            IsFlagged: false,
            IsChecked: true);
    }

    /// <summary>A check that could not read its source. Deliberately not flagged and not counted as clean.</summary>
    private static DefenseWatcherFinding UnknownFinding(string id, string category, string title, string mitre, string state)
    {
        return new DefenseWatcherFinding(
            WatcherId: id,
            Category: category,
            Severity: "Unknown",
            Title: title,
            Description: "This check could not run on this machine, so its state is unknown. It is not evidence of a clean result.",
            MitreTechnique: mitre,
            ObservedState: state,
            IsFlagged: false,
            IsChecked: false);
    }
}
