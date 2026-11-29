# Bundled YARA rule integrity

The scanner helper (`Downpour.Scanner.exe`) loads 33 `.yar` files (179 rules) and `rule_quality.json` from its own
folder. Rules decide what a scan can detect, and the quality file decides which matches may raise alerts, so both are
trust inputs rather than configuration.

## What happens before a rule is compiled

1. `RuleIntegrity.Verify` reads `yara_rules.sha256` next to the helper.
2. It parses one `<sha256> *<path>` line per trust input. Only `yara_rules/<name>.yar` and `rule_quality.json` are
   accepted; CRLF and either one or two spaces are accepted. The manifest must pin `rule_quality.json` and at least one
   rule file.
3. It hashes every top-level `.yar` file in `yara_rules/`: links are refused, there may be at most 200 files, and each
   must stay within the engine's 1 MiB rule-file limit. It hashes `rule_quality.json` under the same size and link rules.
4. `TrustedContentIntegrity.Verify` compares the pinned and actual maps. Missing, changed and unexpected files are all
   violations.

Any violation stops the load. The helper writes a fatal reason and exits with code 5 before creating a compiler, so a
scan fails visibly instead of running with a silently reduced or silenced rule set. The Scanner page shows the same
reason; the desktop client bounds it so a reply cannot flood the page.

`RuleQuality.Load` then parses the verified file through `DetectionQualityBudget`. The recorded `ruleCount` must match
the number of rules this build actually loaded, and a missing, oversized or malformed file is an error; the helper exits
6 with the reason. The earlier loader did the opposite: when the file was missing or unreadable it marked **every** rule
low confidence. That was a silent suppression path — all matches would still be listed, but none could reach triage.

## Why fail closed

A file dropped into `yara_rules/` is loaded by the engine and can add detection. An edited rule can be made never to
match. An edited or deleted `rule_quality.json` can mark every rule low confidence, which turns a scan into a clean bill
of health without changing a single `.yar` file. Includes are disabled, so an extra rule is only reachable by being in
that folder; the manifest makes all of these visible.

## What this proves, and what it does not

- It detects accidental drift, an interrupted update, a partial copy, a dropped rule and a changed quality list.
- `yara_rules.sha256` is an unsigned local file. A process running as the same user can replace the rules, the manifest
  and the helper together. This is not publisher authenticity and not protection from same-user malware.
  `PackageIntegrityInspector` separately checks the release file manifest, which is also unsigned and local.
- The check runs once when the helper starts. A trust input changed after that is not re-read.

## Maintaining the manifest

After changing any rule file or the quality measurements:

```bash
cd src/Downpour.Scanner
for f in yara_rules/*.yar; do printf '%s *%s\n' "$(sha256sum "$f" | cut -d' ' -f1)" "$f"; done > yara_rules.sha256
printf '%s *rule_quality.json\n' "$(sha256sum rule_quality.json | cut -d' ' -f1)" >> yara_rules.sha256
```

`YaraRuleIntegrityTests.BundledManifestMatchesBundledRules` fails until the manifest matches the trust inputs in the
build output, so a stale manifest is caught before packaging. `Build-Portable.ps1` also lists
`service/scanner/yara_rules.sha256` and `service/scanner/rule_quality.json` as required package files, so a packaging
change that drops either fails the build instead of shipping a scanner that refuses every rule. The manifest was regenerated on 2026-11-29: 22 of its 33
rule entries had been stale since the DN-026 import, so the file did not describe the rules that shipped. The same pass
added `rule_quality.json`, which had never been pinned.
