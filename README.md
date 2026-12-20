# Downpour Next

## Download a test build

Download the latest [Downpour Next Windows x64 portable release](https://github.com/christiand0797/downpour-next/releases/latest). Extract the full ZIP, then double-click `Start-Downpour-Next.bat`, `Start-Downpour-Next.cmd`, or `Downpour.Desktop.exe`. The `.bat` launcher runs the desktop EXE directly; the desktop automatically starts the bundled sensor service when needed and stops the child service when the app closes. The dashboard's **Update Downpour** button checks for a newer stable release and stages it for an automatic restart. The **FULLSCREEN VISUALS** button described below is committed and packaged for v0.1.45, which is built but not published yet; the current v0.1.44 download does not contain it. v0.1.12 adds a separate update helper; v0.1.10 and v0.1.11 users must manually extract v0.1.12 once before in-app updates can complete. If the service is missing or cannot start, the app remains usable and labels sensor telemetry as offline with a reason. This unsigned build is not an installer; updater trust limitations are documented in [`docs/UPDATES.md`](docs/UPDATES.md). See [`docs/BUILD_WINDOWS.md`](docs/BUILD_WINDOWS.md) for requirements.

Downpour Next is the native Windows rebuild of Downpour. The target is complete feature parity with the current Python application, plus a more capable desktop experience. The implementation is deliberately staged: a visible route is not counted as a port until its sensors, analysis, settings, and response behavior are connected and verified.

## Current state

- Native WinUI 3 desktop shell with a dark, rain-and-crescent identity; launches maximized with normal restore/resize controls.
- Tapered cherry-tree branches with shaded bark, coordinated cyan/violet navigation and chart frames; decorative details leave chart values and severity colors intact.
- **FULLSCREEN VISUALS** on the Dashboard (committed; packaged for v0.1.45, not published yet) starts the Visuals show and opens the borderless overlay in one click. The Visuals tab also supports F11: it opens a dedicated borderless top-level window (VisualsFullscreenWindow) hosting the same SKXamlCanvas, covers the work area of the display that currently holds the main window (DisplayArea.GetFromWindowId on the main window, so it follows Downpour to a secondary/Dell monitor), and closes on F11 or Esc. The page frame timer keeps ticking and invalidates the fullscreen canvas, so the show keeps animating while fullscreen. The scene is composed at 960 x 540 and the HUD is painted at the window's native size. The main window - title bar, navigation, status - stays in the tab; only the canvas is enlarged.
- Driver package inventory and the typed driver broker build in the service; targeted installation, rollback and recovery acceptance remain open. The obsolete excluded DriverPackageActionHandler/Executor duplicates were removed when the published 0.1.44 line was merged.
- One registry contains 45 routes, preserving the original destinations and subsequent additions; every route has an explicit migration state.
- The app uses a clear moonless night landscape, a separate realistic crescent overlay, twinkling stars, animated rain, aurora, and occasional upper-sky lightning. The Dashboard cycles drizzle, storm, thunderstorm, and hurricane modes; every mode keeps rain active, scales its speed/visibility, and changes wind/lightning behavior.
- Dashboard, Processes, Drivers, and Network consume live read-only system/process, loaded-kernel-driver, adapter-throughput, and TCP endpoint data from the service. Network history shows gaps when samples are unavailable.
- Services and Security Events show bounded local read-only Windows service inventory and allow-listed event metadata. Alerts now persist unique event-ID findings and support local acknowledge/suppress/reopen triage; this changes review state only and performs no system-changing action.
- Vulnerabilities reads local uninstall-key display metadata and compares software names conservatively with CISA KEV. Rows are candidate leads only; the feature does not confirm affected versions or vulnerability status. See [`docs/THREAT_INTELLIGENCE.md`](docs/THREAT_INTELLIGENCE.md).
- File Inspector selects one local EXE/DLL/SYS, computes SHA-256, and reads bounded PE header metadata without executing or uploading the file. It does not detect malware or verify Authenticode trust. See [`docs/FILE_INSPECTOR.md`](docs/FILE_INSPECTOR.md).
- Sigma/AMSI analyze bounded PowerShell content under an explicit sensor setting; Sysmon metadata-only review events reach persisted alerts with visible source failures. Selected-file YARA-X scans run in an isolated helper; posture/investigation routes provide partial v29 coverage.
- Separate typed action brokers support confirmed quarantine/restore, process termination, temporary IP firewall rules and reversible USB controls, with policy, caller/consent checks and audit records. Windows permissions still apply. Host-isolation recovery is journaled with scheduled cleanup; elevated hardening and Windows Update use the separate UAC-approved fixer. Signing, installed service isolation and native crash/reboot acceptance remain unfinished.
- 59 catalogued threat sources support local matching; Spamhaus ASN-DROP listings describe the network behind a connection; Hardening has 43 checks and 35 catalogued fixes with backup/Undo. CVE Dashboard connects CISA KEV entries to local evidence. Settings exposes storage/cache cleanup. See [`docs/RELEASE_0.1.24.md`](docs/RELEASE_0.1.24.md).
- Local learning runs with the service, retaining bounded aggregate history on this PC and explaining unusual readings in CIS. No API/LLM or autonomous actions; pause it in Settings.
- CIS now shows measured alert/source review and an explicit bounded package-file consistency check, replacing scripted protection models. Its unsigned local manifest is not publisher authentication. See [`docs/CIS.md`](docs/CIS.md).
- All 45 committed routes remain partial (44 in progress and one prototype). Full operational AEGIS/CIS, universal hardware-ID driver discovery, broader response, installer/signing and complete native acceptance remain unfinished; see [`docs/CONTINUATION_AUDIT.md`](docs/CONTINUATION_AUDIT.md).

## Build

Requirements: Windows 10 version 2004 (build 19041) or newer, .NET 10 SDK, and the Windows App SDK 2.5.1 NuGet package. Open `Downpour.slnx` in Visual Studio with the WinUI workload, or use the .NET CLI. See [`docs/BUILD_WINDOWS.md`](docs/BUILD_WINDOWS.md) for the self-contained local Windows x64 build and portable launch steps. A signed installer is not available yet. For a local build, `tools/launch/New-DownpourShortcut.ps1` creates a one-click desktop shortcut that starts the sensor service and opens Visuals on the chosen monitor; see [`docs/LAUNCHER.md`](docs/LAUNCHER.md).

```powershell
dotnet restore Downpour.slnx
dotnet build Downpour.slnx -c Debug
dotnet run --project src/Downpour.Service/Downpour.Service.csproj
# In a second terminal:
dotnet run --project src/Downpour.Desktop/Downpour.Desktop.csproj
```

The build copies the bundled sensor service, the elevated fixer and the standalone update helper next to `Downpour.Desktop.exe` (`service\`, `fixer\`, `update-helper\`). The desktop can start the bundled service itself, and the CVE Dashboard's update button, Hardening fixes and the in-app updater find their helper files in a source build too; starting `Downpour.Service` separately is optional.

## Architecture

- `src/Downpour.Desktop`: WinUI 3 presentation, navigation, and dashboard.
- `src/Downpour.Service`: Windows API adapters, bounded sensors, persisted alerts/settings and typed consent/audit response brokers. Portable mode runs as the current user; no Windows service is installed.
- `src/Downpour.Fixer`: UAC-elevated fixed hardening operations and Windows Update Agent software/driver installation, with protected recovery journals and audit records.
- `src/Downpour.Core`: shared application logic and capability registry validation.
- `src/Downpour.Contracts`: typed records shared across process boundaries.
- `capabilities.json`: feature parity inventory mapped to the original source methods.
- `source-modules.json`: 129 reconciled module/content entries, including active, legacy, reference, orphaned, and declined dispositions.
- `docs/ARCHITECTURE_AND_MIGRATION.md`: detailed target architecture and staged parity plan.
- `docs/FEATURE_PARITY.md`: staged migration order and completion criteria.

The service and UI communicate through bounded, versioned contracts and current-user/SYSTEM-restricted pipes. The UI must remain responsive when sensors are unavailable. Every additional privileged action requires policy, auditable consent, denial, timeout and recovery acceptance before enablement. Signing, a separate installed-service identity and independent server authentication remain open.

## Feature parity rule

Do not mark a route `implemented` just because its screen exists. A port must include equivalent core behavior, a working data path, understandable error states, and coverage for the relevant workflows. Preserve the original feature set first; add new capabilities only after their safety and maintenance costs are understood.
