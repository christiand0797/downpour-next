using System.IO.Pipes;
using System.Text.Json;
using Downpour.Contracts;
using Newtonsoft.Json;

namespace Downpour.Core;

public sealed class SecurityAlertClient(string pipeName = SecurityAlertClient.PipeName)
{
    public const string PipeName = "Downpour.SecurityAlerts.v1";
    private const int MaximumAlerts = 512;
    private const int MaximumWarnings = 32;
    private readonly string _pipeName = pipeName;
    private static readonly HashSet<string> States = new(StringComparer.Ordinal) { "Open", "Acknowledged", "Suppressed" };

    public async Task<SecurityAlertSnapshot?> TryGetSnapshotAsync(CancellationToken cancellationToken = default)
    {
        try
        {
            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            timeout.CancelAfter(TimeSpan.FromSeconds(2));
            await using var pipe = new NamedPipeClientStream(".", _pipeName, PipeDirection.In, PipeOptions.Asynchronous);
            await pipe.ConnectAsync(timeout.Token);
            var snapshot = await BoundedJson.DeserializeAsync<SecurityAlertSnapshot>(pipe, timeout.Token);
            return IsValidSnapshot(snapshot) ? snapshot : null;
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested) { return null; }
        catch (IOException) { return null; }
        catch (UnauthorizedAccessException) { return null; }
        catch (JsonReaderException) { return null; }
        catch (JsonSerializationException) { return null; }
        catch (InvalidDataException) { return null; }
    }

    public static bool IsValidSnapshot(SecurityAlertSnapshot? snapshot)
    {
        if (snapshot is null || snapshot.SchemaVersion != 1 || snapshot.TotalCount < 0 ||
            snapshot.TotalCount > 10_000 || snapshot.Alerts is not { Count: <= MaximumAlerts } ||
            snapshot.Warnings is not { Count: <= MaximumWarnings } ||
            snapshot.CapturedAtUtc < DateTimeOffset.UtcNow.AddMinutes(-10) ||
            snapshot.CapturedAtUtc > DateTimeOffset.UtcNow.AddMinutes(1) || snapshot.TotalCount < snapshot.Alerts.Count)
            return false;
        if (snapshot.Hourly is { } hourly && (hourly.Count > 7 * 24 + 2 || hourly.Any(h => h is null || h.HourUtc.Offset != TimeSpan.Zero
                || h.Count is < 0 or > 1_000_000 || h.Serious < 0 || h.Serious > h.Count)))
            return false;
        if (snapshot.Operations is { } operations && !IsValidOperations(operations)) return false;
        if (snapshot.DetectionValue is { } detection && !IsValidDetectionValue(detection)) return false;
        if (snapshot.Retention is { } retention && (retention.Retained is < 0 or > 1_000_000 || retention.Capacity is < 1 or > 1_000_000 ||
                retention.Retained > retention.Capacity || retention.Window <= TimeSpan.Zero || retention.Window > TimeSpan.FromDays(3650) ||
                retention.EvictedLast7Days is < 0 or > 100_000_000 || retention.Warnings is not { Count: <= 4 } ||
                retention.Warnings.Any(warning => warning is not { Length: > 0 and <= 512 })))
            return false;
        if (snapshot.Coverage is { } coverage && !IsValidCoverage(coverage)) return false;
        if (snapshot.Suppressions is { } suppressions)
        {
            if (suppressions.Count > 20) return false;
            foreach (var suppression in suppressions)
            {
                if (suppression is null) return false;
                if (string.IsNullOrWhiteSpace(suppression.Title) || suppression.Title.Length > 160) return false;
                if (suppression.LogName is not { Length: <= 128 }) return false;
                if (suppression.AlertId is { } alertId && !SecurityAlertRepositoryId.IsValid(alertId)) return false;
                if (suppression.Confirmations is < 1 or > 1_000_000) return false;
                if (suppression.MatchesSinceGrant is < 0 or > 1_000_000) return false;
            }
        }

        var ids = new HashSet<string>(StringComparer.Ordinal);
        foreach (var alert in snapshot.Alerts)
        {
            if (alert is null || !SecurityAlertRepositoryId.IsValid(alert.AlertId) || !ids.Add(alert.AlertId) ||
                !Bounded(alert.Title, 160) || !Bounded(alert.Severity, 16) || !Bounded(alert.Technique, 32) ||
                !Bounded(alert.LogName, 128) || !Bounded(alert.Provider, 128) || alert.EventId is < 0 or > ushort.MaxValue ||
                alert.RecordId is < 0 || alert.Occurrences is < 1 or > 100 || !States.Contains(alert.State) ||
                alert.FirstSeenUtc.Offset != TimeSpan.Zero || alert.LastSeenUtc.Offset != TimeSpan.Zero || alert.EventTimeUtc.Offset != TimeSpan.Zero ||
                alert.FirstSeenUtc > snapshot.CapturedAtUtc.AddMinutes(1) || alert.LastSeenUtc > snapshot.CapturedAtUtc.AddMinutes(1) ||
                alert.FirstSeenUtc > alert.LastSeenUtc || alert.EventTimeUtc > snapshot.CapturedAtUtc.AddMinutes(1) ||
                !(IsValidEventAlert(alert) || IsValidFindingAlert(alert)) ||
                (alert.IndicatorKind is null) != (alert.Indicator is null) ||
                (alert.IndicatorKind is not null && (!AlertIndicatorKinds.All.Contains(alert.IndicatorKind) || !Bounded(alert.Indicator!, 512))) ||
                alert.SourceId is not null && !Bounded(alert.SourceId, 32) ||
                alert.SourceName is not null && !Bounded(alert.SourceName, 64) ||
                alert.SourcePublishedAtUtc is { } sp && (sp.Offset != TimeSpan.Zero || sp > snapshot.CapturedAtUtc.AddMinutes(1)) ||
                alert.SourceExpiresAtUtc is { } se && se.Offset != TimeSpan.Zero ||
                alert.SourceFreshnessState is not null && !Bounded(alert.SourceFreshnessState, 16))
                return false;
        }
        return snapshot.Warnings.All(warning => Bounded(warning, 512, allowEmpty: true));
    }

    /// <summary>
    /// Detection value covers at most 2,000 reviewed alerts; each listed rule's threats and false positives must add up
    /// to its reviewed count, and a verdict is one of the four the ledger produces.
    /// </summary>
    private static bool IsValidDetectionValue(AlertDetectionValueSummary detection) =>
        detection.ReviewedAlerts is >= 0 and <= 2_000
        && detection.RulesWithEnoughReviews is >= 0 && detection.RulesWithEnoughReviews <= detection.ReviewedAlerts
        && detection.Rules is { Count: <= 8 }
        && detection.Rules.All(rule => rule is not null && Bounded(rule.RuleKey, 64)
            && rule.Reviewed is > 0 and <= 2_000 && rule.Threats >= 0 && rule.FalsePositives >= 0
            && rule.Threats + rule.FalsePositives == rule.Reviewed
            && rule.PrecisionPercent is >= 0 and <= 100
            && rule.Verdict is "promote" or "keep" or "demote" or "insufficient-evidence");

    /// <summary>Operations counts are bounded by the store's 2,000-alert sample; durations may be absent but never negative.</summary>
    private static bool IsValidOperations(AlertOperationsSummary operations) =>
        operations.Sampled is >= 0 and <= 2_000 && operations.Open is >= 0 && operations.Open <= operations.Sampled
        && operations.Acknowledged is >= 0 && operations.Acknowledged <= operations.Sampled
        && (operations.MedianAcknowledgeSeconds is null or >= 0 and <= 315_360_000)
        && (operations.P95OpenAgeSeconds is null or >= 0 and <= 315_360_000)
        && operations.Noisiest is { Count: <= 10 }
        && operations.Noisiest.All(volume => volume is not null && Bounded(volume.RuleKey, 64)
            && volume.Count is > 0 and <= 2_000);

    /// <summary>Coverage is advisory: bounded counts that add up, and a bounded list of rules that cannot fire.</summary>
    private static bool IsValidCoverage(AlertRuleCoverageSummary coverage) =>
        coverage.Rules is >= 0 and <= 1_000 && coverage.CanFire is >= 0 and <= 1_000 &&
        coverage.CannotFire is >= 0 and <= 1_000 && coverage.Silent is >= 0 and <= 1_000 &&
        coverage.Unknown is >= 0 and <= 1_000 &&
        coverage.Rules == coverage.CanFire + coverage.CannotFire + coverage.Silent + coverage.Unknown &&
        (coverage.ObservedSinceUtc is not { } since || since.Offset == TimeSpan.Zero && since <= DateTimeOffset.UtcNow.AddMinutes(1)) &&
        coverage.Entries is { Count: <= 64 } &&
        coverage.Entries.All(entry => entry is not null && Bounded(entry.RuleId, 200) && Bounded(entry.Channel, 128) &&
            entry.EventId is >= 0 and <= ushort.MaxValue &&
            entry.State is "CanFire" or "CannotFire" or "Silent" or "Unknown" && Bounded(entry.Reason, 300));

    private static bool IsValidEventAlert(SecurityAlert alert) =>
        SecurityEventCatalog.TryGetRule(alert.LogName, alert.EventId, out var rule) && rule.Technique == alert.Technique &&
        (rule.Severity == alert.Severity && rule.Summary == alert.Title || IsGradedServiceInstall(alert, rule.Summary));

    /// <summary>
    /// Service installs (7045/4697) are re-graded by signer and titled "rule summary: name · verdict · path"; only those
    /// two events may differ from their rule, and only in that shape.
    /// </summary>
    private static bool IsGradedServiceInstall(SecurityAlert alert, string ruleSummary) =>
        ServiceInstallAnalyzer.Applies(alert.LogName, alert.EventId) && SecurityFindingCatalog.Severities.Contains(alert.Severity) &&
        (alert.Title == ruleSummary || alert.Title.StartsWith(ruleSummary + ": ", StringComparison.Ordinal));

    /// <summary>Finding alerts (hardening, firewall, persistence) carry free-text titles but a fixed source, identity shape and event ID 0.</summary>
    private static bool IsValidFindingAlert(SecurityAlert alert) =>
        SecurityFindingCatalog.IsFinding(alert.LogName) && SecurityFindingCatalog.IsValidIdentity(alert.Provider) &&
        alert.EventId == 0 && alert.RecordId is null && SecurityFindingCatalog.Severities.Contains(alert.Severity);

    public async Task<AlertStateChangeResponse?> ChangeStateAsync(AlertStateChangeRequest request, CancellationToken cancellationToken = default)
    {
        if (!IsValidRequest(request)) return new AlertStateChangeResponse(1, request.RequestId, false, "invalid-request");
        try
        {
            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            timeout.CancelAfter(TimeSpan.FromSeconds(2));
            await using var pipe = new NamedPipeClientStream(".", _pipeName + ".Control", PipeDirection.InOut, PipeOptions.Asynchronous);
            await pipe.ConnectAsync(timeout.Token);
            var json = System.Text.Json.JsonSerializer.SerializeToUtf8Bytes(request, new JsonSerializerOptions(JsonSerializerDefaults.Web));
            if (json.Length > 1024) return null;
            await pipe.WriteAsync(json, timeout.Token);
            await pipe.WriteAsync(new byte[] { (byte)'\n' }, timeout.Token);
            await pipe.FlushAsync(timeout.Token);
            var response = await ReadResponseAsync(pipe, timeout.Token);
            return IsValidResponse(response, request.RequestId) ? response : null;
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested) { return null; }
        catch (IOException) { return null; }
        catch (UnauthorizedAccessException) { return null; }
        catch (System.Text.Json.JsonException) { return null; }
    }

    public static bool IsValidRequest(AlertStateChangeRequest? request)
    {
        if (request is null || request.SchemaVersion != 1 || request.RequestId == Guid.Empty ||
            !SecurityAlertRepositoryId.IsValid(request.AlertId) || !States.Contains(request.ExpectedState))
            return false;
        if (request.State == "FalsePositive") return request.ExpectedState is "Open" or "Acknowledged";
        if (request.State == "RearmFalsePositive") return States.Contains(request.ExpectedState);
        if (request.State == "Verify") return request.ExpectedState is "Open" or "Acknowledged";
        if (request.State == "Unverify") return States.Contains(request.ExpectedState);
        if (!States.Contains(request.State)) return false;
        return request.ExpectedState == request.State || (request.ExpectedState, request.State) is
            ("Open", "Acknowledged") or ("Open", "Suppressed") or ("Acknowledged", "Open") or
            ("Acknowledged", "Suppressed") or ("Suppressed", "Open");
    }

    internal static bool IsValidResponse(AlertStateChangeResponse? response, Guid expectedRequest) => response is not null &&
        response.SchemaVersion == 1 && response.RequestId == expectedRequest &&
        (response.ResultCode is "updated" or "replayed" or "unchanged" or "confirmed-1" or "confirmed-2" or "fingerprint-suppressed" or "rearmed" or "verified" or "unverified" or "invalid-request" or "alert-not-found" or "state-conflict" or "transition-denied" or "request-id-conflict") &&
        (response.Accepted == (response.ResultCode is "updated" or "replayed" or "unchanged" or "confirmed-1" or "confirmed-2" or "fingerprint-suppressed" or "rearmed" or "verified" or "unverified"));

    private static async Task<AlertStateChangeResponse?> ReadResponseAsync(Stream pipe, CancellationToken token)
    {
        using var buffer = new MemoryStream();
        var one = new byte[1];
        while (buffer.Length <= 512)
        {
            var read = await pipe.ReadAsync(one, token);
            if (read == 0) break;
            if (one[0] == (byte)'\n')
            {
                if (buffer.Length == 0) return null;
                return System.Text.Json.JsonSerializer.Deserialize<AlertStateChangeResponse>(buffer.ToArray(), new JsonSerializerOptions(JsonSerializerDefaults.Web));
            }
            buffer.WriteByte(one[0]);
        }
        return null;
    }

    private static bool Bounded(string? value, int max, bool allowEmpty = false) => value is not null && value.Length <= max &&
        (allowEmpty || !string.IsNullOrWhiteSpace(value)) && !value.Any(char.IsControl);
}

internal static class SecurityAlertRepositoryId
{
    public static bool IsValid(string? value) => value is { Length: 64 } && value.All(ch => ch is >= '0' and <= '9' or >= 'a' and <= 'f');
}
