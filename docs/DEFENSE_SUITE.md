# Defense Suite posture

The Defense Suite route runs seven read-only checks when the page opens and derives a score from what they flag.

## What the score means

`OverallDefenseScore` starts at 100 and subtracts 25/15/8/3 for each flagged critical/high/medium/low finding. `AttackSurfaceExposure` is the same deduction expressed as a percentage. It is a heuristic over this run's findings, not an audit, and only the checks that ran contribute. The page says "From flagged watcher findings only" under the number.

## Three outcomes, not two

`DefenseWatcherFinding.IsChecked` separates a check that ran from one that could not:

- **Clean** — the check read its source and found nothing outside the baseline. Counted in `CleanFindingsCount`.
- **Flagged** — the check read its source and found the condition it looks for. Only flagged findings deduct from the score.
- **Not checked** (`IsChecked = false`, severity `Unknown`) — the registry key, certificate store, folder or policy value could not be read. It is never counted as clean and never deducts from the score. The row shows `NOT CHECKED`, the page badge reads `PARTIALLY VERIFIED`, `UnknownFindingsCount` carries the count, and the report names it.

The distinction matters because a catch block that returns a clean finding turns "I could not look" into "I looked and it is fine". The previous build did exactly that for an access-denied IFEO key, an unreadable certificate store, an unreadable startup folder, an unreadable SMB shares key and a failed Defender policy read.

Two specific corrections follow from the same rule:

- An absent `SOFTWARE\Microsoft\Windows Defender\Real-Time Protection` key is **not** evidence that real-time protection is on. The check is `NOT CHECKED` unless the disable policy value is present. A clean result says only that Group Policy does not disable monitoring; Windows Security's live state is not read here.
- An unreadable LSA or UAC policy key is `NOT CHECKED`, not "default policy verified" and not "not configured".

## What was removed

`DEP_ASLR` returned "System-wide hardware DEP and bottom-up ASLR active" unconditionally, without reading anything. It was removed instead of being shown as a passing check. Per-process mitigation evidence is on Hardening (`docs/EXPLOIT_MITIGATIONS.md`).

## What the pillars are not

The four pillar cards (AEGIS, Ransomware Defense, Hardening, Emergency Response) state `AVAILABLE`: the module is present in this build. They no longer display invented percentages or statuses such as `PROTECTED 92%`, and the exported report says the same. The measured part of the page is the watcher list.

## Limits

- The checks are point-in-time and run when the page opens; nothing here monitors continuously.
- They read local configuration only. Someone who can change that configuration can change what these checks see.
- The score is not comparable across machines or versions.
- `NOT CHECKED` never means clean, and a clean run does not mean the machine is uncompromised.
