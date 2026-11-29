# Bundled YARA rule integrity

The scanner helper (`Downpour.Scanner.exe`) loads 33 `.yar` files (179 rules) from its own folder. Rules decide what a
scan can detect, so they are treated as a trust input rather than configuration.

## What happens before a rule is compiled

1. `RuleIntegrity.Verify` reads `yara_rules.sha256` next to the helper.
2. It parses one `<sha256> *yara_rules/<name>.yar` line per file. CRLF and either one or two spaces are accepted.
3. It hashes every top-level `.yar` file in `yara_rules/`: links are refused, there may be at most 200 files, and each
   must stay within the engine's 1 MiB rule-file limit.
4. `TrustedContentIntegrity.Verify` compares the pinned and actual maps. Missing, changed and unexpected files are all
   violations.

Any violation stops the load. The helper writes a fatal reason and exits with code 5 before creating a compiler, so a
scan fails visibly instead of running with a silently reduced rule set. The Scanner page shows the same reason; the
desktop client bounds it so a reply cannot flood the page.

## Why fail closed

A file dropped into `yara_rules/` is loaded by the engine and can add detection. An edited rule can be made never to
match, which turns a scanner into a clean bill of health. Includes are disabled, so an extra file is only reachable by
being in that folder; the manifest makes it visible instead of leaving it silent.

## What this proves, and what it does not

- It detects accidental drift, an interrupted update, a partial copy and a rule file dropped into the folder.
- `yara_rules.sha256` is an unsigned local file. A process running as the same user can replace both the rules and the
  manifest, or replace the helper. This is not publisher authenticity and not protection from same-user malware.
  `PackageIntegrityInspector` separately checks the release file manifest, which is also unsigned and local.
- The check runs once when the helper starts. A rule file changed after that is not re-read.

## Maintaining the manifest

After changing any rule file:

```bash
cd src/Downpour.Scanner
for f in yara_rules/*.yar; do printf '%s *%s\n' "$(sha256sum "$f" | cut -d' ' -f1)" "$f"; done > yara_rules.sha256
```

`YaraRuleIntegrityTests.BundledManifestMatchesBundledRules` fails until the manifest matches the rule files in the build
output, so a stale manifest is caught before packaging. The manifest was regenerated on 2026-11-29: 22 of its 33 entries
had been stale since the DN-026 import, so the file did not describe the rules that shipped.
