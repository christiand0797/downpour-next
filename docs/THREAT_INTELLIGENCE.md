# Threat intelligence ingestion

## Threat databases (local matching, DN-031)

Current catalog: 62 active sources plus 10 retired entries kept for historical alert labels. All 62 active feeds were downloaded, parsed and freshness-checked live on 2026-12-20 (`docs/RESEARCH_2026-12-20.md`): 60 are enabled for matching (5 with a fresh provider publication timestamp, 1 historical hash archive, 54 with no supported publication timestamp whose download is fresh) and the two Amnesty network lists are browse-only by policy. Six sources that had stopped publishing were retired on 2026-12-20: abuse.ch Feodo Tracker (export last updated 2026-03-04) and the five Block List Project lists (repository archived 2026-10-27, last published July 2026). abuse.ch ThreatFox, URLhaus and MalwareBazaar answer HTTP 410 without a free `Auth-Key`, so they stay inactive until a key is saved in Settings and then download normally. PhishTank redirects to an expiring signed CDN URL, so it stays retired. Threatview MD5 serves hashes again (60 on 2026-12-20 after 0 bytes on 2026-11-23) and is active. Retired entries are never downloaded; no key fixes Feodo, Block List Project or PhishTank. Earlier research is in [RESEARCH_2026-11-23.md](RESEARCH_2026-11-23.md) and [RESEARCH_2026-10-16.md](RESEARCH_2026-10-16.md). The catalog is the authoritative current inventory; the table below summarizes the active categories. Source count is not a detection guarantee or a ceiling for further expansion.

`ThreatFeedCatalog` lists every allowed source with its fixed HTTPS URL, size limit, refresh interval, severity, MITRE technique, purpose and license. `ThreatDatabaseService` downloads due feeds whole (no redirects, 20-second connection timeout, 45-second stall timeout, 15-minute overall bound and streaming size limit), parses them with a format-specific strict parser (a feed whose entries mostly fail validation is rejected as a whole), and stores only validated payloads in `%LOCALAPPDATA%\DownpourNext\threat-db\{id}.v1.cache` with a SHA-256 corruption check. Private, loopback, link-local, CGNAT, documentation and multicast ranges are never indexed or matched. Shared platforms (Google, GitHub, Microsoft, Dropbox, Discord, URL shorteners, mobile SDK hosts such as Umeng) are never indexed because a malicious path on them cannot be told apart from normal use in a DNS cache; per-customer subdomains of user-hosting platforms (`*.vercel.app`, S3 buckets, CloudFront distributions) are kept.

Every 5 minutes the service matches established TCP connections with owning process (IPv4/IPv6), DNS cache names (with parent-domain matching), loaded kernel drivers by SHA-256/SHA-1/MD5 (LOLDrivers plus hash feeds), running programs outside `%WINDIR%` (all matching hash sources), and files launched by auto-start entries (Run/RunOnce keys, Winlogon launch values, startup folders and Win32 services) against the hash feeds, so a listed file is reported even when it is not running. Windows-folder files, `.lnk`/`.url` shortcuts and scripts, scheduled-task actions, kernel drivers and paths already hashed as running programs are skipped in the auto-start pass. Running LOLBAS tools are context only. Matches become `Downpour/ThreatDatabase` triage findings. The IPtoASN dataset gives each public address its registered country and announcing network offline.

| Feed | Source | License | Use |
|---|---|---|---|
| LOLDrivers | loldrivers.io | Apache-2.0 | vulnerable/malicious driver hashes |
| LOLBAS | lolbas-project.github.io | GPL-3.0 | built-in tools attackers misuse (context) |
| Feodo Tracker (retired 2026-12-20) | abuse.ch | CC0 | botnet C2 IPs; the export last updated 2026-03-04 so it was excluded by the age policy. Saved key in Settings activates ThreatFox instead; C2IntelFeeds and URLhaus-filter cover command servers without a key |
| Spamhaus DROP v4/v6 | spamhaus.org | DROP terms | hijacked/criminal networks |
| ET compromised | Proofpoint ET Open | BSD | compromised hosts |
| FireHOL level 1, IPsum 3+, CINS, GreenSnow, blocklist.de | respective projects | per source | attacker/scanner reputation |
| Tor exits | torproject.org | public | Tor exit relays (low) |
| Phishing Army, OpenPhish | respective projects | non-commercial | phishing domains (Phishing Army aggregates PhishTank, OpenPhish and CERT Polska) |
| Stalkerware indicators | Echap | CC BY 4.0 | stalkerware servers |
| IPtoASN | iptoasn.com | PDDL | offline country/network origin |
| C2IntelFeeds IPs and domains | drb-ra | free use | Cobalt Strike / attack-framework C2 (30 days) |
| Threatview Cobalt Strike C2 | threatview.io | free use | high-confidence Cobalt Strike team servers |
| Signature-Base C2 and hashes | Neo23x0 / Nextron | DRL 1.1 | APT/malware C2 and file hashes from published reports |
| Mandiant red-team tools | mandiant | BSD-2 | SHA-256 of the FireEye tools stolen in 2020 |
| Pegasus, Predator | Amnesty Security Lab | CC BY 4.0 | mercenary spyware servers (weighted like stalkerware) |
| HaGeZi TIF (full), CERT Polska, ShadowWhisperer malware, scam and remote-access lists, Scam Blocklist, Spam404, NoCoin | respective projects | GPL-3.0 / MIT / Unlicense / CC | malware, scam, phishing, cryptojacking and remote-access domains. Block List Project lists retired 2026-12-20 (repository archived, data frozen July 2026) |
| malware-filter URLhaus hosts and phishing domains | malware-filter (Ming Di Leom) | MIT | URLhaus-reported malware hosts (no abuse.ch key needed) and phishing domains from OpenPhish, PhishTank and ipthreat; `# Updated:` publication header, 7-day age policy |
| C2IntelFeeds 90-day servers and domains, DNS C2 domains | drb-ra / C2IntelFeeds | free use | Cobalt Strike and attack-framework command servers, 90-day address/domain history and DNS-tunnelling command domains (T1071.004) |
| FireHOL abusers (30 days) | FireHOL | per source (aggregated) | addresses reported for abuse in the last 30 days |
| ET block, FireHOL level 2/3/webclient/abusers, DShield, BruteForceBlocker, IPsum 5+ | respective projects | per source | attacker and abuse reputation |
| TweetFeed domains | TweetFeed.live | CC0 | Community-reported malicious domains (T1071), rolling 30-day window |
| TweetFeed domains corroborated | TweetFeed.live | CC0 | Corroborated malicious domains, cross-listed with URLhaus/ThreatFox/MalwareBazaar (T1071) |
| TweetFeed IPs | TweetFeed.live | CC0 | Community-reported malicious IPs (T1071), rolling 30-day window |
| TweetFeed IPs corroborated | TweetFeed.live | CC0 | Corroborated malicious IPs, cross-listed with URLhaus/ThreatFox/MalwareBazaar (T1071) |
| TweetFeed URLs | TweetFeed.live | CC0 | Community-reported malicious URLs, hosts extracted (T1189) |
| TweetFeed SHA-256 hashes | TweetFeed.live | CC0 | Community-reported malicious file hashes (T1204) |
| LOLRMM | lolrmm.io | Apache-2.0 | 358 remote-access tools: program names as context (T1219), service domains as low indicators |
| Spamhaus ASN-DROP | spamhaus.org | DROP terms | autonomous systems Spamhaus says should not be routed; describes the network behind a connection (T1583.003), never the program |
| OffSeq Mirage honeypot attackers | feeds.offseq.com | CC BY 4.0 | addresses that attacked a honeypot fleet in the last seven days (T1595); one provider's observation, absence proves nothing |

Separated-value feeds use the `Delimited` format (separator, value column, optional label column). LOLRMM program names that are
Windows components or too generic (dwm.exe, setup.exe, agent.exe, client.exe and similar) are excluded, and LOLBAS keeps priority
when both name a program. `DOWNPOUR_LIVE_FEEDS=1 dotnet test --filter ThreatFeedExpansionTests` downloads and parses every feed.

abuse.ch's file exports require a free registered Auth-Key since 2026-10-21 and answer HTTP 410 without one; the Settings abuse.ch key is used only as the `Auth-Key` header for those three downloads. The SSL Blacklist IP/JA3 lists were deprecated by abuse.ch on 2025-01-03 and are not used. CISA switched the KEV `dateReleased` field to an ISO 8601 timestamp in 2026; both forms are accepted.

## Current source

The Threat Intelligence route currently downloads the CISA Known Exploited Vulnerabilities (KEV) catalog from the fixed endpoint `https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json`. CISA describes KEV as a source for vulnerability-management prioritization: [CISA KEV catalog](https://www.cisa.gov/known-exploited-vulnerabilities-catalog).

The route is advisory and read-only. It labels the source and catalog release/retrieval times, supports local search, and reports fetch/validation failures. A previously validated cache can be shown during a network failure with an explicit age/state label.

## On-demand EPSS enrichment

After selecting a CVE row from the validated CISA catalog, the user can explicitly request its current score from FIRST's [EPSS API](https://api.first.org/epss/). The request sends only that CVE identifier to the fixed HTTPS host `api.first.org`; Downpour does not upload the catalog or perform bulk lookups. The lookup is bounded by a 10-second deadline and a 64 KiB response limit, rejects redirects, validates the final host/path, applies strict duplicate-property JSON parsing, requires an exact CVE match, constrains score and percentile to 0–1, and checks the score date. A recent result for the same selection is held in memory for up to 24 hours; no EPSS response is written to disk.

FIRST defines EPSS as a population-level estimate of the probability that a published CVE will be exploited in the wild over the next 30 days; the score is not an asset-specific risk or proof that an installed product is vulnerable ([FIRST EPSS overview](https://www.first.org/epss/), [data access guidance](https://www.first.org/epss/data.html)). The page displays the score date, retrieval time, probability, and percentile with that limitation. NVD CVSS and CPE affected-version analysis is implemented for KEV-listed CVEs; see "Affected-version analysis" below.

## Local installed-software candidate review

The Vulnerabilities route asks the local sensor service to enumerate Windows uninstall registry keys from the machine and current-user hives in 32-bit and 64-bit views where available. It reads only `DisplayName`, `DisplayVersion`, `Publisher`, and the `SystemComponent` filter flag. It does not read install locations, uninstall commands, product codes, or registry values used to launch software. Collection is bounded to 20,000 subkeys inspected, 1,000 display rows, 160 characters per field, and 16 warnings. Results stay on the device and travel over a current-user-restricted, output-only named pipe with a five-second client timeout and schema/field validation.

An explicit local comparison checks normalized publisher/application names against CISA KEV vendor/product text. It excludes generic product labels, requires vendor evidence and the product phrase at the end of the application display name, and caps output to 250 candidates. This conservative rule intentionally misses products with suffixes or alternate branding. Conversely, names are not authoritative product identity: a candidate does not establish affected version, edition, component, installation state, exploitability, or patch status. Treat each row as a lead to verify with the vendor/CISA advisory. No vulnerability verdict, remediation, uninstall, or state change is performed. Applications not registered in the Windows uninstall registry are absent.

## Ingestion controls

- HTTPS to a hard-coded CISA host; automatic redirects are disabled and the final response URI is checked.
- A 15-second request deadline and a 12 MiB streaming payload limit, checked even when the server omits `Content-Length`.
- JSON depth capped at 24, no comments/trailing commas, at most 10,000 records, bounded field lengths, and strict required fields/date/CVE validation.
- Duplicate CVE identifiers are rejected. Response bodies are treated only as data and are never executed or used as paths/commands.
- UI rendering is capped at 500 rows per filtered result. The full validated catalog can be searched locally in memory.
- The raw catalog is saved under `%LOCALAPPDATA%\DownpourNext\threat-intel\cisa-kev.v1.cache` with a versioned fixed-size header, retrieval time, strict payload length, and SHA-256 corruption check. Writes use a unique temporary file, flush, and atomic replacement; only data that passes the same parser is stored.
- Cache reads repeat the size, digest, UTF-8, JSON, envelope, duplicate-CVE, and field checks. Data older than seven days or dated more than five minutes in the future is not used. Entries older than 24 hours are explicitly labeled stale. A cache digest detects accidental corruption; because it is stored beside the cache, it is not an authenticity signature against an attacker who can rewrite the entire user cache.
- If a refresh fails, the page keeps a validated in-memory/cache catalog visible and says the source is unavailable; it does not present the cached data as current.

## Affected-version analysis

`NvdClient` parses each vulnerable CPE match and keeps NVD's four range fields (`versionStartIncluding`,
`versionStartExcluding`, `versionEndIncluding`, `versionEndExcluding`). `VulnerabilityMatchEngine` then evaluates the
installed display version against those bounds. A CPE with a concrete version and no bounds is an exact version, not a
minimum; trailing zero components are equal, a pre-release suffix sorts before its release, and a `*` component matches
the remaining prefix. When the installed version cannot be parsed, or a bound cannot be interpreted, the result stays
conservative (treated as potentially affected) and the analysis text says so. A malformed optional bound is ignored for
that match rather than rejecting the CVE.

Ranges describe what NVD says is affected for a CPE identity. They do not prove that the installed product, edition or
build corresponds to that CPE, so the row remains a lead to verify against the vendor advisory.

## Limitations and next steps

Threat databases do not verify a detached signature (the selected feeds do not provide one through this integration) and do not ingest TAXII. Sigma and YARA engines are separate from the threat databases and have their own documents (`docs/SIGMA_RULE_INTEGRITY.md`). EPSS currently enriches one user-selected KEV CVE at a time; bulk EPSS ingestion is not implemented. Add each additional feed as a separately allow-listed parser with its own provenance and failure state. A source that stops publishing is retired, and the reason is kept in its catalog entry.

The endpoint is chosen from the official CISA catalog. CISA's web page was not directly fetchable in the research browser during implementation (HTTP 403), so the client also rejects redirects and shows a clear unavailable state if the JSON endpoint is blocked or changes.
