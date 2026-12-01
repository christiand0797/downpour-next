using System.IO.Pipes;
using System.Text.Json;
using Downpour.Contracts;
using Downpour.Core;
using Microsoft.Extensions.Logging;

namespace Downpour.Service;

/// <summary>
/// Handles driver package action requests with caller authentication, feature switches,
/// single-use consent tokens, signature verification, and audit logging.
/// </summary>
public sealed class DriverPackageActionHandler(
    DriverPackageExecutor executor,
    SensorSettingsStore settings,
    ActionConsentStore consent,
    ActionAuditLog audit,
    ILogger<DriverPackageActionHandler> logger) : IDisposable
{
    private static readonly HashSet<string> AllowedProperties = new(StringComparer.Ordinal)
    {
        "schemaVersion", "requestId", "actionKind", "driverInfFile", "targetHardwareId",
        "policyVersion", "dryRun", "userConsentGiven", "userSid", "consentToken", "exportPath"
    };

    public async Task<DriverPackageResponse> HandleAsync(
        DriverPackageRequest request,
        string? callerDenial,
        CancellationToken token)
    {
        var enabledActions = GetEnabledActions(settings.Current);

        DriverPackageResponse Respond(
            bool accepted,
            string code,
            string message,
            string? operationId = null,
            IReadOnlyList<string>? filesModified = null,
            IReadOnlyList<string>? warnings = null)
        {
            audit.Record(request.Operation, code, request.DriverInfFile ?? "unknown", null);
            return new DriverPackageResponse(
                1, request.RequestId, accepted, code, operationId, DateTimeOffset.UtcNow,
                filesModified ?? [], warnings ?? []);
        }

        if (callerDenial is not null)
            return Respond(false, "denied-caller", callerDenial);

        if (!enabledActions.Contains(request.ActionKind))
            return Respond(false, "disabled", $"Driver action '{request.ActionKind}' is turned off in Settings.");

        switch (request.ActionKind)
        {
            case DriverActionKinds.InstallDriver:
            case DriverActionKinds.UpdateDriver:
            case DriverActionKinds.UninstallDriver:
            case DriverActionKinds.RollbackDriver:
            {
                // Preview: validate and mint a consent token for the user to review.
                if (request.DryRun || !request.UserConsentGiven)
                {
                    return GeneratePreview(request);
                }

                // Execute: require a valid single-use consent token.
                var target = $"{request.ActionKind}|{request.DriverInfFile}|{request.TargetHardwareId}";
                if (string.IsNullOrEmpty(request.ConsentToken) ||
                    !consent.TryConsume(request.ConsentToken, request.ActionKind, target, out _))
                {
                    return Respond(false, "denied-consent",
                        "The driver action confirmation expired or did not match. Review the driver again.",
                        filesModified: [], warnings: []);
                }

                var operationId = Guid.NewGuid();
                var result = executor.Execute(request, operationId.ToString("D"), request.UserSid ?? "unknown",
                    request.ConsentToken, consent, Journal, logger);

                return Respond(result.Succeeded, result.ResultCode, result.Message,
                    result.OperationId, result.FilesModified, result.Warnings);
            }

            case DriverActionKinds.ExportDriver:
            {
                if (request.DryRun || !request.UserConsentGiven)
                {
                    return GeneratePreview(request);
                }

                var operationId = Guid.NewGuid();
                var result = executor.Export(request, operationId.ToString("D"), request.UserSid ?? "unknown",
                    request.ConsentToken, consent, Journal, logger);

                return Respond(result.Succeeded, result.ResultCode, result.Message,
                    result.OperationId, result.FilesModified, result.Warnings);
            }

            default:
                return Respond(false, "invalid-request", $"Unknown driver action '{request.ActionKind}'.");
        }
    }

    /// <summary>Generates a preview of the driver action for user consent.</summary>
    private DriverPackageResponse GeneratePreview(DriverPackageRequest request)
    {
        var catalog = DefaultDriverActionCatalog.GetCatalog();
        if (!catalog.Actions.TryGetValue(request.ActionKind, out var entry))
        {
            return new DriverPackageResponse(
                1, request.RequestId, false, "action-kind-not-allowed", null, DateTimeOffset.UtcNow, [], []);
        }

        var infPath = ResolveInfPath(request.DriverInfFile);
        var signature = infPath is not null && CatalogSignatureVerifier.TryCreate(out var _) is { } verifier
            ? verifier.Verify(infPath)
            : SignatureResult.Unknown("INF not found");

        var consentToken = consent.Mint(request.ActionKind,
            $"{request.ActionKind}|{request.DriverInfFile}|{request.TargetHardwareId}",
            "Driver Package Action").Token;

        var consentExpires = DateTimeOffset.UtcNow + ActionConsentStore.Lifetime;

        var expectedEffects = new List<string>
        {
            $"Driver action '{entry.DisplayName}' on '{request.DriverInfFile}'",
            "Verify cryptographic catalog signature before any system change",
            "Record operation in the tamper-evident action audit log",
            $"Operation expires after {ActionConsentStore.Lifetime.TotalSeconds:F0} seconds if not confirmed"
        };

        var risks = new List<string>
        {
            "If signature verification fails, the action will be blocked",
            "If the driver is incompatible, the system may become unstable",
            "Some driver actions may require a system reboot",
            "Protected system driver classes cannot be modified"
        };

        var rollbackSteps = new List<string>
        {
            "Roll back the driver to the previously installed version",
            "Reinstall the driver from the original INF file",
            "Use Safe Mode if the system cannot boot after the change"
        };

        var auditMessage = $"Preview generated for {request.ActionKind} on {request.DriverInfFile}";
        audit.Record(request.Operation, "preview", request.DriverInfFile, null);

        return new DriverPackageResponse(
            1, request.RequestId, true, "preview", Guid.NewGuid().ToString("D"), DateTimeOffset.UtcNow,
            new Dictionary<string, string>
            {
                { "consentToken", consentToken },
                { "consentExpiresAtUtc", consentExpires.ToString("O") },
                { "actionKind", request.ActionKind },
                { "driverInfFile", request.DriverInfFile },
                { "targetHardwareId", request.TargetHardwareId },
                { "isSigned", signature.IsSigned.ToString() },
                { "signerName", signature.SignerName ?? "" },
                { "signatureStatus", signature.Status },
                { "expectedEffects", string.Join(" | ", expectedEffects) },
                { "riskItems", string.Join(" | ", risks) },
                { "rollbackSteps", string.Join(" | ", rollbackSteps) },
            },
            risks);
    }

    private static IReadOnlyList<string> GetEnabledActions(SensorSettingsSnapshot settings)
    {
        var enabled = new List<string>();
        // Feature switches are read from settings. All driver actions are disabled by default.
        // The settings store exposes them via DriverActions dictionary.
        foreach (var kind in new[]
        {
            DriverActionKinds.InstallDriver,
            DriverActionKinds.UpdateDriver,
            DriverActionKinds.UninstallDriver,
            DriverActionKinds.ExportDriver,
            DriverActionKinds.RollbackDriver,
        })
        {
            if (settings.DriverActions.TryGetValue(kind, out var sw) && sw.Enabled)
                enabled.Add(kind);
        }
        return enabled;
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
        var candidates = new[]
        {
            Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "INF", infFile),
            Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "System32", "DriverStore", "FileRepository", infFile),
        };
        return candidates.FirstOrDefault(File.Exists);
    }

    private static OperationJournal Journal =>
        OperationJournal.CreateForCurrentUser();

    public void Dispose()
    {
    }
}
