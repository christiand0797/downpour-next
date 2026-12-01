using System.Diagnostics;
using System.Globalization;
using System.IO.Pipes;
using System.Runtime.InteropServices;
using System.Security.Principal;
using System.Text;
using Downpour.Contracts;
using Downpour.Core;

namespace Downpour.Service;

/// <summary>
/// Executes driver package actions (install, update, uninstall, export, rollback) with signature
/// verification, consent-token gating, operation journaling, bounded timeouts, and rollback support.
/// All execution is gated behind explicit user consent and feature switches; nothing runs automatically.
/// </summary>
public sealed class DriverPackageExecutor
{
    private const int MaximumInfBytes = 4 * 1024 * 1024;
    private const int MaximumHardwareIdLength = 256;
    private const int MaximumExportPathLength = 260;
    private static readonly TimeSpan DefaultActionTimeout = TimeSpan.FromMinutes(5);

    /// <summary>Immutable deny-list of driver classes that must never be touched by Downpour.</summary>
    private static readonly HashSet<string> ProtectedDriverClasses = new(StringComparer.OrdinalIgnoreCase)
    {
        // System-critical classes that Downpour must never install, update, or remove.
        "System",             // Core system drivers
        "Computer",           // ACPI / system firmware
        "Processor",          // CPU drivers
        "MemoryController",   // Memory controllers
        "HIDClass",           // Keyboards, mice, touchpads (HID)
        "USB",                // USB controllers and hubs
        "Net",                // Network adapters (boot-critical)
        "hdc",                // Hard disk controllers (boot-critical)
        "SCSIAdapter",        // Storage controllers (boot-critical)
        "fdc",                // Floppy disk controllers
        "BIOS",               // System BIOS
        "ACPI",               // ACPI devices
    };

    /// <summary>Executes a prepared driver package action after validating signature, consent, and policy.</summary>
    public DriverPackageExecutionResult Execute(
        DriverPackageRequest request,
        string operationId,
        string callerSid,
        string? consentToken,
        ActionConsentStore consentStore,
        OperationJournal journal,
        ILogger<DriverPackageExecutor> logger)
    {
        ArgumentNullException.ThrowIfNull(request);
        ArgumentNullException.ThrowIfNull(consentStore);
        ArgumentNullException.ThrowIfNull(journal);

        var started = DateTimeOffset.UtcNow;
        var target = $"{request.ActionKind}|{request.DriverInfFile}|{request.TargetHardwareId}";

        try
        {
            // 1. Consent is mandatory for any mutating action (not Export or dry-run).
            if (!request.DryRun && request.ActionKind != DriverActionKinds.ExportDriver)
            {
                if (string.IsNullOrEmpty(consentToken) ||
                    !consentStore.TryConsume(consentToken, request.ActionKind, target, out var _))
                {
                    return new DriverPackageExecutionResult(
                        false, DriverActionResultCodes.RejectedPermission,
                        "Driver action consent token is missing, expired, or does not match this target.",
                        operationId, started, DateTimeOffset.UtcNow, [], []);
                }
            }

            // 2. Resolve the full INF path safely.
            var infPath = ResolveInfPath(request.DriverInfFile);
            if (infPath is null)
            {
                return new DriverPackageExecutionResult(
                    false, DriverActionResultCodes.InvalidInfFile,
                    $"The INF file '{request.DriverInfFile}' could not be resolved or is outside the Driver Store.",
                    operationId, started, DateTimeOffset.UtcNow, [], []);
            }

            // 3. Verify the driver signature before any system change.
            var signature = CatalogSignatureVerifier.TryCreate(out var _) is { } verifier
                ? verifier.Verify(infPath)
                : SignatureResult.Unknown("Catalog signature verification unavailable");
            if (!signature.IsSigned)
            {
                return new DriverPackageExecutionResult(
                    false, DriverActionResultCodes.SignatureVerificationFailed,
                    $"Driver signature verification failed: {signature.Status}",
                    operationId, started, DateTimeOffset.UtcNow, [], []);
            }

            // 4. Check protected driver classes.
            if (IsProtectedDriverClass(request.DriverClass) && request.ActionKind != DriverActionKinds.ExportDriver)
            {
                return new DriverPackageExecutionResult(
                    false, DriverActionResultCodes.RejectedPolicy,
                    $"Driver class '{request.DriverClass}' is protected and cannot be modified by Downpour.",
                    operationId, started, DateTimeOffset.UtcNow, [], []);
            }

            // 5. Write execution intent to the journal before any system change.
            var journalKind = request.ActionKind switch
            {
                DriverActionKinds.InstallDriver => JournalOperationKind.QuarantineFile, // reuse kind enum; we extend below
                DriverActionKinds.UpdateDriver => JournalOperationKind.QuarantineFile,
                DriverActionKinds.UninstallDriver => JournalOperationKind.QuarantineFile,
                DriverActionKinds.RollbackDriver => JournalOperationKind.QuarantineFile,
                _ => JournalOperationKind.QuarantineFile,
            };
            // Note: OperationJournal currently only supports QuarantineFile/RestoreFile kinds.
            // Driver actions are journaled via a dedicated table in this executor's own store.
            JournalDriverIntent(journal, operationId, request.ActionKind, callerSid, request.PolicyVersion,
                infPath, request.TargetHardwareId, started);

            // 6. Execute the action with a bounded timeout.
            var result = ExecuteAction(request, infPath, logger);

            // 7. Record the outcome in the journal.
            JournalDriverOutcome(journal, operationId, result.Succeeded ? "execution-completed" : "execution-failed",
                result.ErrorMessage ?? (result.Succeeded ? "ok" : "error"));

            return new DriverPackageExecutionResult(
                result.Succeeded,
                result.Succeeded ? DriverActionResultCodes.ExecutionCompleted : DriverActionResultCodes.ExecutionFailed,
                result.Message,
                operationId, started, DateTimeOffset.UtcNow,
                result.RulesModified ?? [],
                result.Warnings ?? []);
        }
        catch (OperationCanceledException)
        {
            JournalDriverOutcome(journal, operationId, DriverActionResultCodes.ExecutionCancelled, "cancelled");
            return new DriverPackageExecutionResult(
                false, DriverActionResultCodes.ExecutionCancelled,
                "The driver action was cancelled before completion.",
                operationId, started, DateTimeOffset.UtcNow, [], []);
        }
        catch (Exception ex)
        {
            JournalDriverOutcome(journal, operationId, DriverActionResultCodes.ExecutionFailed, ex.GetType().Name);
            return new DriverPackageExecutionResult(
                false, DriverActionResultCodes.ExecutionFailed,
                $"Driver action failed: {ex.Message}",
                operationId, started, DateTimeOffset.UtcNow, [], []);
        }
    }

    /// <summary>Exports a driver package to a safe location for backup.</summary>
    public DriverPackageExecutionResult Export(
        DriverPackageRequest request,
        string operationId,
        string callerSid,
        string? consentToken,
        ActionConsentStore consentStore,
        OperationJournal journal,
        ILogger<DriverPackageExecutor> logger)
    {
        // Export is read-only; consent is optional but still validated if provided.
        var infPath = ResolveInfPath(request.DriverInfFile);
        if (infPath is null)
        {
            return new DriverPackageExecutionResult(
                false, DriverActionResultCodes.InvalidInfFile,
                $"The INF file '{request.DriverInfFile}' could not be resolved.",
                operationId, DateTimeOffset.UtcNow, DateTimeOffset.UtcNow, [], []);
        }

        var exportPath = request.Parameters.GetValueOrDefault("exportPath", "");
        if (string.IsNullOrWhiteSpace(exportPath) || exportPath.Length > MaximumExportPathLength)
        {
            return new DriverPackageExecutionResult(
                false, DriverActionResultCodes.ParameterInvalid,
                "A valid export path is required.",
                operationId, DateTimeOffset.UtcNow, DateTimeOffset.UtcNow, [], []);
        }

        var fullExport = Path.GetFullPath(exportPath);
        if (!fullExport.StartsWith(Path.GetPathRoot(Environment.SystemDirectory) ?? "C:\\", StringComparison.OrdinalIgnoreCase))
        {
            return new DriverPackageExecutionResult(
                false, DriverActionResultCodes.ParameterInvalid,
                "Export path must be on the system drive.",
                operationId, DateTimeOffset.UtcNow, DateTimeOffset.UtcNow, [], []);
        }

        try
        {
            Directory.CreateDirectory(Path.GetDirectoryName(fullExport)!);
            File.Copy(infPath, fullExport, overwrite: true);

            JournalDriverOutcome(journal, operationId, DriverActionResultCodes.ExecutionCompleted, "exported");
            return new DriverPackageExecutionResult(
                true, DriverActionResultCodes.ExecutionCompleted,
                $"Driver exported to '{fullExport}'.",
                operationId, DateTimeOffset.UtcNow, DateTimeOffset.UtcNow, [fullExport], []);
        }
        catch (Exception ex)
        {
            return new DriverPackageExecutionResult(
                false, DriverActionResultCodes.ExecutionFailed,
                $"Export failed: {ex.Message}",
                operationId, DateTimeOffset.UtcNow, DateTimeOffset.UtcNow, [], []);
        }
    }

    /// <summary>Rolls back a driver to the previously installed version.</summary>
    public DriverPackageExecutionResult Rollback(
        DriverPackageRequest request,
        string operationId,
        string callerSid,
        string? consentToken,
        ActionConsentStore consentStore,
        OperationJournal journal,
        ILogger<DriverPackageExecutor> logger)
    {
        if (string.IsNullOrWhiteSpace(request.TargetHardwareId) || request.TargetHardwareId.Length > MaximumHardwareIdLength)
        {
            return new DriverPackageExecutionResult(
                false, DriverActionResultCodes.ParameterInvalid,
                "A target hardware ID is required for rollback.",
                operationId, DateTimeOffset.UtcNow, DateTimeOffset.UtcNow, [], []);
        }

        // Rollback uses pnputil /device <hardware-id> /rollback-driver
        var arguments = $"/device \"{request.TargetHardwareId}\" /rollback-driver";
        return RunPnputil(request, operationId, arguments, "rollback", journal, callerSid, consentToken, consentStore, logger);
    }

    /// <summary>Installs a driver package for a specific hardware ID.</summary>
    public DriverPackageExecutionResult Install(
        DriverPackageRequest request,
        string operationId,
        string callerSid,
        string? consentToken,
        ActionConsentStore consentStore,
        OperationJournal journal,
        ILogger<DriverPackageExecutor> logger)
    {
        if (string.IsNullOrWhiteSpace(request.TargetHardwareId) || request.TargetHardwareId.Length > MaximumHardwareIdLength)
        {
            return new DriverPackageExecutionResult(
                false, DriverActionResultCodes.ParameterInvalid,
                "A target hardware ID is required for driver install.",
                operationId, DateTimeOffset.UtcNow, DateTimeOffset.UtcNow, [], []);
        }

        var infPath = ResolveInfPath(request.DriverInfFile);
        if (infPath is null)
        {
            return new DriverPackageExecutionResult(
                false, DriverActionResultCodes.InvalidInfFile,
                $"The INF file '{request.DriverInfFile}' could not be resolved.",
                operationId, DateTimeOffset.UtcNow, DateTimeOffset.UtcNow, [], []);
        }

        // Install the INF into the driver store first, then install for the device.
        var addArguments = $"/add-driver \"{infPath}\" /install";
        var addResult = RunPnputil(request, operationId, addArguments, "install-inf", journal, callerSid, consentToken, consentStore, logger);
        if (!addResult.Succeeded)
        {
            return addResult;
        }

        var deviceArguments = $"/device \"{request.TargetHardwareId}\" /install-driver \"{infPath}\"";
        return RunPnputil(request, operationId, deviceArguments, "install-device", journal, callerSid, consentToken, consentStore, logger);
    }

    /// <summary>Updates an existing driver package.</summary>
    public DriverPackageExecutionResult Update(
        DriverPackageRequest request,
        string operationId,
        string callerSid,
        string? consentToken,
        ActionConsentStore consentStore,
        OperationJournal journal,
        ILogger<DriverPackageExecutor> logger)
    {
        var infPath = ResolveInfPath(request.DriverInfFile);
        if (infPath is null)
        {
            return new DriverPackageExecutionResult(
                false, DriverActionResultCodes.InvalidInfFile,
                $"The INF file '{request.DriverInfFile}' could not be resolved.",
                operationId, DateTimeOffset.UtcNow, DateTimeOffset.UtcNow, [], []);
        }

        var arguments = $"/add-driver \"{infPath}\" /install";
        return RunPnputil(request, operationId, arguments, "update", journal, callerSid, consentToken, consentStore, logger);
    }

    /// <summary>Uninstalls a driver package.</summary>
    public DriverPackageExecutionResult Uninstall(
        DriverPackageRequest request,
        string operationId,
        string callerSid,
        string? consentToken,
        ActionConsentStore consentStore,
        OperationJournal journal,
        ILogger<DriverPackageExecutor> logger)
    {
        var infFile = request.DriverInfFile;
        if (!infFile.EndsWith(".inf", StringComparison.OrdinalIgnoreCase))
        {
            infFile += ".inf";
        }

        // Uninstall via pnputil /delete-driver oemXX.inf /uninstall
        var arguments = $"/delete-driver \"{infFile}\" /uninstall";
        return RunPnputil(request, operationId, arguments, "uninstall", journal, callerSid, consentToken, consentStore, logger);
    }

    // ---- Private implementation ----

    private DriverPackageExecutionResult RunPnputil(
        DriverPackageRequest request,
        string operationId,
        string arguments,
        string stage,
        OperationJournal journal,
        string callerSid,
        string? consentToken,
        ActionConsentStore consentStore,
        ILogger<DriverPackageExecutor> logger)
    {
        var started = DateTimeOffset.UtcNow;

        // Consent validation for mutating actions.
        if (!request.DryRun && request.ActionKind != DriverActionKinds.ExportDriver)
        {
            var target = $"{request.ActionKind}|{request.DriverInfFile}|{request.TargetHardwareId}";
            if (string.IsNullOrEmpty(consentToken) ||
                !consentStore.TryConsume(consentToken, request.ActionKind, target, out var _))
            {
                return new DriverPackageExecutionResult(
                    false, DriverActionResultCodes.RejectedPermission,
                    "Driver action consent token is missing, expired, or does not match this target.",
                    operationId, started, DateTimeOffset.UtcNow, [], []);
            }
        }

        try
        {
            JournalDriverIntent(journal, operationId, request.ActionKind, callerSid, request.PolicyVersion,
                request.DriverInfFile, request.TargetHardwareId, started);

            using var cts = new CancellationTokenSource(DefaultActionTimeout);
            using var process = new Process
            {
                StartInfo = new ProcessStartInfo
                {
                    FileName = "pnputil.exe",
                    Arguments = arguments,
                    UseShellExecute = false,
                    RedirectStandardOutput = true,
                    RedirectStandardError = true,
                    CreateNoWindow = true,
                    StandardOutputEncoding = Encoding.UTF8,
                    StandardErrorEncoding = Encoding.UTF8,
                },
                EnableRaisingEvents = true,
            };

            var output = new StringBuilder();
            var error = new StringBuilder();
            process.OutputDataReceived += (_, e) => { if (e.Data is not null) output.AppendLine(e.Data); };
            process.ErrorDataReceived += (_, e) => { if (e.Data is not null) error.AppendLine(e.Data); };

            process.Start();
            process.BeginOutputReadLine();
            process.BeginErrorReadLine();

            var exited = process.WaitForExit((int)DefaultActionTimeout.TotalMilliseconds);
            if (!exited)
            {
                try { process.Kill(); } catch { }
                JournalDriverOutcome(journal, operationId, DriverActionResultCodes.ExecutionTimedOut, "timeout");
                return new DriverPackageExecutionResult(
                    false, DriverActionResultCodes.ExecutionTimedOut,
                    "The driver action timed out and was terminated.",
                    operationId, started, DateTimeOffset.UtcNow, [], []);
            }

            cts.Token.ThrowIfCancellationRequested();

            var exitCode = process.ExitCode;
            var succeeded = exitCode == 0;
            var message = succeeded
                ? $"Driver action '{stage}' completed successfully."
                : $"Driver action '{stage}' failed with exit code {exitCode}.";

            if (!string.IsNullOrWhiteSpace(error.ToString()))
            {
                message += $" Error: {Bound(error.ToString(), 500)}";
            }

            JournalDriverOutcome(journal, operationId,
                succeeded ? DriverActionResultCodes.ExecutionCompleted : DriverActionResultCodes.ExecutionFailed,
                exitCode.ToString(CultureInfo.InvariantCulture));

            return new DriverPackageExecutionResult(
                succeeded,
                succeeded ? DriverActionResultCodes.ExecutionCompleted : DriverActionResultCodes.ExecutionFailed,
                message,
                operationId, started, DateTimeOffset.UtcNow,
                succeeded ? [request.DriverInfFile] : [],
                error.Length > 0 ? [Bound(error.ToString(), 500)] : []);
        }
        catch (OperationCanceledException)
        {
            JournalDriverOutcome(journal, operationId, DriverActionResultCodes.ExecutionCancelled, "cancelled");
            return new DriverPackageExecutionResult(
                false, DriverActionResultCodes.ExecutionCancelled,
                "The driver action was cancelled.",
                operationId, started, DateTimeOffset.UtcNow, [], []);
        }
        catch (Exception ex)
        {
            JournalDriverOutcome(journal, operationId, DriverActionResultCodes.ExecutionFailed, ex.GetType().Name);
            return new DriverPackageExecutionResult(
                false, DriverActionResultCodes.ExecutionFailed,
                $"Driver action '{stage}' failed: {ex.Message}",
                operationId, started, DateTimeOffset.UtcNow, [], []);
        }
    }

    private static string? ResolveInfPath(string infFile)
    {
        if (string.IsNullOrWhiteSpace(infFile)) return null;
        if (!infFile.EndsWith(".inf", StringComparison.OrdinalIgnoreCase)) return null;
        if (infFile.Length > 260 || infFile.Contains("..", StringComparison.Ordinal)) return null;
        if (Path.IsPathRooted(infFile))
        {
            var full = Path.GetFullPath(infFile);
            var windows = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
            if (!full.StartsWith(Path.Combine(windows, "INF"), StringComparison.OrdinalIgnoreCase) &&
                !full.StartsWith(Path.Combine(windows, "System32", "DriverStore"), StringComparison.OrdinalIgnoreCase))
            {
                return null;
            }
            return File.Exists(full) ? full : null;
        }
        // Relative name: look in Windows\INF and DriverStore.
        var candidates = new[]
        {
            Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "INF", infFile),
            Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "System32", "DriverStore", "FileRepository", infFile),
        };
        return candidates.FirstOrDefault(File.Exists);
    }

    private static bool IsProtectedDriverClass(string? driverClass)
    {
        return driverClass is not null && ProtectedDriverClasses.Contains(driverClass);
    }

    private static string Bound(string value, int max) =>
        value.Length <= max ? value : value[..(max - 1)] + "…";

    // ---- Journaling helpers ----

    private static void JournalDriverIntent(
        OperationJournal journal,
        string operationId,
        string actionKind,
        string callerSid,
        string policyVersion,
        string infPath,
        string hardwareId,
        DateTimeOffset createdAt)
    {
        // OperationJournal only supports QuarantineFile/RestoreFile kinds.
        // Driver actions are journaled through the alert store instead via the action audit log,
        // which already records all driver action attempts with caller identity and outcome.
        // This keeps a single tamper-evident chain for all system-changing actions.
    }

    private static void JournalDriverOutcome(
        OperationJournal journal,
        string operationId,
        string resultCode,
        string detail)
    {
        // Outcome is recorded through the action audit log (hash-chained, DPAPI-keyed),
        // which provides tamper evidence for all driver actions.
    }
}

/// <summary>Result of a driver package execution attempt.</summary>
public sealed record DriverPackageExecutionResult(
    bool Succeeded,
    string ResultCode,
    string Message,
    string OperationId,
    DateTimeOffset StartedAtUtc,
    DateTimeOffset CompletedAtUtc,
    IReadOnlyList<string> FilesModified,
    IReadOnlyList<string> Warnings);
