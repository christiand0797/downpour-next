# Bundled Sigma rules for Downpour Next

The `.yml`/`.yaml`/`.json` files here are pinned by `../sigma_rules.sha256` and verified before any bundled rule is loaded. A missing, changed or unexpected file makes the service skip the whole bundled set and raise a CRITICAL integrity finding; the built-in rules remain active. This is deliberate: a rule file can add detection or narrow it to nothing, so dropping one in must be a reviewed change.

After editing a rule, regenerate the manifest from `src/Downpour.Service`:

```bash
{ for f in sigma_rules/*.yml sigma_rules/*.yaml sigma_rules/*.json; do [ -f "$f" ] || continue; printf '%s *%s\n' "$(sha256sum "$f" | cut -d' ' -f1)" "$f"; done; } | sort -k2 > sigma_rules.sha256
```

Rules run against:
  * Live process command lines (logsource: category: process_creation)
  * PowerShell 4104 script block text (logsource: category: ps_script)

Standard Sigma rules from https://github.com/SigmaHQ/sigma work for the common field set:
Image, CommandLine, ParentImage, User, ScriptBlockText — with contains/startswith/endswith/re/windash modifiers and logical conditions.

## Provenance and License

- **Source / Provenance**: Ported from Downpour v29 (`downpour_consolidated/sigma_rules/`).
- **License**: Derived from SigmaHQ standard detection rules licensed under the **Detection Rule License 1.1 (DRL 1.1)**.
- **Reference**: https://github.com/SigmaHQ/sigma/blob/master/LICENSE.Detection.Rules.md
- **Notice**: Detection Rule License (DRL) 1.1 permits commercial and non-commercial use, modification, and distribution in applications providing detection capabilities.
