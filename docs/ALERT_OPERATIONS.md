# Alert operations metrics

The Alerts page states workload, not threat severity: how much is waiting, how long acknowledgement took, and which
rule produces the most rows. Every figure is computed by the store from rows it already keeps; nothing is estimated.

## Definitions

| Figure | Definition |
| --- | --- |
| Sampled | alerts considered, the newest `min(total, 2000)` by last-seen |
| Open | sampled alerts whose state is `Open` |
| Acknowledged | sampled alerts with at least one recorded transition to `Acknowledged` |
| Median acknowledge | first sighting → **first** transition to `Acknowledged`, median over those alerts |
| P95 open age | first sighting → now, nearest-rank 95th percentile over currently open alerts |
| Noisiest | up to ten `channel:event id` keys by sampled row count |

- **First sighting** is the capture time at which Downpour first stored the alert, not the event's own timestamp.
  Acknowledging immediately after the first capture therefore legitimately yields a zero-second median; the value is
  not clamped to a minimum or replaced with a guess.
- **First** acknowledgement is used on purpose: an alert that was acknowledged, reopened and acknowledged again keeps
  its original wait rather than resetting the number.
- An alert with no recorded transition contributes to Open or to nothing; it never contributes a fabricated latency.
- A store with no acknowledged alerts reports `null`, and the page prints "not yet measured". Zero is a measurement,
  not a placeholder.

## Detection value

A second line on the page measures whether a rule has earned its place, using **reviewed outcomes only**: an alert
the person confirmed as a threat (`alert_verifications`) or as a false positive (`alert_fp_applied`). Unreviewed
alerts are never counted, so volume alone cannot promote or condemn a rule.

- Reviewed = threats + false positives for that `channel:event id` rule.
- Precision = threats ÷ reviewed, as a whole percent.
- A rule with fewer than five reviews is `insufficient-evidence` and is not judged.
- Otherwise: `promote` at 60% or better, `demote` when at least half of the reviews were false positives, `keep`
  in between.
- The page names the rule worth demoting, if any, and states that these are recommendations: nothing about which
  rules run changes automatically.
- No reviews at all prints "no alert has been reviewed…" rather than a zero-valued verdict.

## Bounds and validation

- At most 2,000 samples; the page says how many were sampled so a larger store is not described as a smaller one.
- `SecurityAlertClient.IsValidSnapshot` rejects a summary where `Open` or `Acknowledged` exceeds `Sampled`, a negative
  duration, a sample above 2,000, or a rule count outside `1..2,000`; the whole snapshot is discarded rather than
  rendered partially.
- Durations are shipped as whole seconds, capped at ten years.
- No titles, indicator values or machine paths are added by this feature: the rule key is the catalog's
  `channel:event id`.

## Files

- `src/Downpour.Core/AlertOperationsMetrics.cs` — median and percentile rules (pre-existing, comment corrected: the
  store *does* record when a state changed).
- `src/Downpour.Service/SecurityAlertRepository.cs` — `ReadOperationsAsync`, first-ack subquery, sample bound.
- `src/Downpour.Contracts/ServiceHealthSnapshot.cs` — `AlertOperationsSummary`, `AlertRuleVolume`.
- `src/Downpour.Core/SecurityAlertClient.cs` — contract validation.
- `src/Downpour.Desktop/Pages/AlertsPage.xaml(.cs)` — the one-line summary and duration formatting.
- `src/Downpour.Core/DetectionValueLedger.cs` — reviewed-outcome rules and verdict thresholds (now with a call site).
- `tests/Downpour.Tests/AlertOperationsSummaryTests.cs` — latency, open age, noisiest, empty store, validation.
- `tests/Downpour.Tests/AlertDetectionValueTests.cs` — verified threat, unreviewed exclusion, validation.

Not verified by hand: the Alerts line was not viewed in a running build, and the page's live refresh was not observed.
