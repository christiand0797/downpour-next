# Ransomware posture

The Ransomware route runs one read-only assessment when the page opens or when **Refresh** is selected. It does not watch anything continuously: canary decoys, document entropy and VSS state are read at that moment.

## States

| State | Meaning |
|---|---|
| `UNDER_ATTACK` | A CRITICAL indicator (ransom note, known ransomware extension, encrypted canary) or a canary marked `Encrypted`/`Tampered`. |
| `ELEVATED_RISK` | A HIGH indicator (entropy surge), VSS tampering evidence, or the VSS startup type disabled. |
| `LIMITED` | No indicator was found, but part of the check could not run: no protected directory was readable, a canary file could not be read, the VSS service state is unknown, or the alert store did not answer. |
| `PROTECTED` | No indicator was found and every part above did run. |

`LIMITED` exists because a check that did not run is not a passing check. The page shows `LIMITED VISIBILITY` in amber and the headline reads "Partially Checked"; `PROTECTED` is never displayed when a directory, canary, VSS state or alert lookup was unavailable.

## Canary wording

The earlier page and notice said "real-time canary monitoring" and "Canary decoys verified intact" even with zero deployed decoys. Both are gone:

- The notice says canary and entropy checks run when you assess; nothing watches continuously.
- With no deployed decoy the page says so, because canary disruption cannot be detected without one.
- With read errors it names the count; only deployed, successfully read decoys are called intact.
- The metrics label is **Files Read**, not "Files Monitored".

## VSS and alerts

`InspectVssPostureAsync` records its sources in `VolumeShadowCopyPosture.AlertsChecked`. An unanswered alert store is an unchecked source, not "no tampering": the page says the anti-recovery state was not fully checked, and the report prints `Alert Store Checked: no` and `Not fully checked`.

## Report

The exported report now states:

- `Total Read` (files that were readable), `Protected Dirs: N configured (M readable)`.
- `Canary Decoys: N deployed (M unreadable)`.
- Whether the alert store was checked.
- A no-indicators sentence limited to "the files and alerts that could be read".

## Limits

- Directory enumeration is top-level, bounded per directory; inaccessible files are skipped by the enumerator.
- Detection is name, extension and (when content sampling is enabled) entropy of up to 15 documents per directory, 64 KiB each. It is not signature scanning.
- Canaries are decoy files, not a filter driver. Nothing prevents encryption.
- Restore and rollback remain guarded; no mutating action is offered.
- `PROTECTED` means no indicator was found in the scope that ran, not that the machine cannot be encrypted.
