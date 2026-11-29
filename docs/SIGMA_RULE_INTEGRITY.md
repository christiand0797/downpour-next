# Bundled Sigma rule integrity

The service loads 19 bundled `.yml` files (101+ rules) from `sigma_rules/` beside its binary, plus its built-in rules.
A Sigma rule can add detection or narrow an existing rule to nothing, and the portable install keeps that folder
user-writable, so the files are treated as trust inputs.

## What happens before a bundled rule is compiled

1. `SigmaRuleIntegrity.Verify` reads `sigma_rules.sha256` next to the service.
2. It parses one `<sha256> *sigma_rules/<name>.<ext>` line per file. CRLF and either one or two spaces are accepted;
   only `.yml`, `.yaml` and `.json` are rule files. The manifest must name at least one file.
3. It hashes every rule file from `SigmaEngine.EnumerateRuleFiles`, the same list the loader uses: links are refused,
   there may be at most 200 files, and each must stay within the engine's 1 MiB rule-file limit.
4. `TrustedContentIntegrity.Verify` compares the pinned and actual maps. Missing, changed and unexpected files are
   violations.

Any violation means **no bundled rule is loaded**; the built-in rules are code, not content, and remain active. The
processor logs an error, stores a CRITICAL `Downpour/Integrity` finding naming the problem, and publishes a source
warning on the Alerts page. A partial load would let a dropped or edited file coexist with the rest, which is exactly
the state the check exists to prevent.

## Why `.json` now loads

`sigma_rules/README.md` promised that `.json` files load, but the loader only enumerated `.yml` and `.yaml`. The shared
`SigmaEngine.EnumerateRuleFiles` now enumerates all three documented extensions, and the manifest covers whatever that
list returns, so the loader and its integrity check cannot disagree.

## What this proves, and what it does not

- It detects accidental drift, a partial copy, a dropped rule and an edited rule.
- `sigma_rules.sha256` is an unsigned local file. A process running as the same user can replace the rules, the manifest
  and the service together. This is not publisher authenticity and not protection from same-user malware. The release
  file manifest is separately checked by `PackageIntegrityInspector`, and it is also unsigned and local.
- The check runs once when the processor is constructed. A rule file changed after that is not re-read.

## Maintaining the manifest

From `src/Downpour.Service`:

```bash
{ for f in sigma_rules/*.yml sigma_rules/*.yaml sigma_rules/*.json; do [ -f "$f" ] || continue; printf '%s *%s\n' "$(sha256sum "$f" | cut -d' ' -f1)" "$f"; done; } | sort -k2 > sigma_rules.sha256
```

`SigmaRuleIntegrityTests.BundledManifestMatchesBundledRules` fails until the manifest matches the files in the build
output, and `TamperedRulesAreNotLoadedByTheProcessor` proves the fail-closed path. `Build-Portable.ps1` lists
`service/sigma_rules.sha256` as a required package file, so dropping it fails the package build instead of shipping a
service that skips every bundled Sigma rule.
