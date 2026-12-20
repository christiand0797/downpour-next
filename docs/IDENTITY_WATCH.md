# Identity Theft (identity watch)

The **Identity Theft** tab (route `identity-theft`, group Protection) helps you find out whether your email addresses, usernames, phone numbers, or a password have appeared in public breach data or leaked-password lists. It is a new Downpour Next route; v29 had no identity tab (its Settings screen listed a "Dark-web leak check" and "Pwned password check", and `dark_web_intel.py` was an orphaned module). This page is not a port of that module.

## What it does

- **Watched identifiers** (up to 10): email addresses, usernames, or phone numbers that you explicitly add. The list is stored on this PC and can be removed item by item or cleared completely.
- **Account checks** run only when you press Check or Check all. For the selected identifier the service calls Have I Been Pwned (HIBP) API v3:
  - `GET https://haveibeenpwned.com/api/v3/breachedaccount/{account}?truncateResponse=false&includeUnverified=true` for every identifier. HIBP's account API excludes sensitive and retired breaches itself; unverified breaches are included and each result shows "verified" or "unverified".
  - `GET https://haveibeenpwned.com/api/v3/pasteaccount/{email}` only when the identifier looks like an email address (the only form HIBP's paste search accepts).
  - Both requests send `hibp-api-key` (your subscription key) and `User-Agent: DownpourNext-IdentityWatch/1.0`.
  - Results show breach title, breach date, affected account count, domain, verification/sensitive/retired flags, exposed data classes, and pastes (source, date, title, paste ID, email count). HIBP's HTML breach description is never kept.
- **Password check**: type a password and press Check password. The password is hashed on this PC with SHA-1 (required because Pwned Passwords is indexed by SHA-1). Only the first five uppercase hex characters go to `https://api.pwnedpasswords.com/range/{prefix}` with `Add-Padding: true` and the same User-Agent. The box is cleared immediately; the password, full hash, and suffix never leave the desktop process and are never stored or logged. Padded count-0 entries are dropped so they can never be reported as a match. Result says how many times the password appears in known leaks, or that it was not found (with an explicit note that absence is not proof of safety).

## What it does not do

- It does **not** crawl Tor, dark-web markets, criminal forums, ransomware leak sites, Telegram channels, or paste dumps. Do not add such crawling. HIBP aggregates publicly disclosed breaches and pastes, including leaked credential dumps that circulate online; it is the legitimate, licensed path to this kind of data.
- It does **not** include HIBP stealer-log search (`/stealerlogsbyemail/{email}`), which needs a Pro subscription and a domain verified in the HIBP dashboard.
- It does **not** read passwords, browser secrets, clipboard contents, or local account stores from this PC.
- It does **not** check the watch list automatically in the background; checks happen only on an explicit button press.
- It does **not** log in to, reset, or change any account. The footer tells the user to change exposed passwords and enable two-step verification on the affected sites.
- Account checks need a paid HIBP subscription key (current plans and prices are at `https://haveibeenpwned.com/API/Key`; the entry Core tier allows 10 requests per minute and includes breach and paste search). Without a key the page says so and makes no account HTTP request; the user can still search an address for free on `https://haveibeenpwned.com/`, and the free password check works without a key.

## Privacy and storage

| Data | Where it goes | Storage |
| --- | --- | --- |
| Watch list (identifiers) | Only to `haveibeenpwned.com` when you press Check | `%LOCALAPPDATA%\DownpourNext\state\identity-watch.v1.dat`, DPAPI-encrypted for the current Windows user, atomic write, restricted state folder, max 8 MiB file / 4 MiB plaintext (aligned with the 4 MiB snapshot reply bound) |
| Last check results and errors | Nowhere; received from HIBP | Same encrypted file as the watch list |
| HIBP subscription key | Only in the `hibp-api-key` header to HIBP during a check | `%LOCALAPPDATA%\DownpourNext\state\intel-keys.v1.json` via `IntelKeyStore` (DPAPI). Never returned over IPC, logged, or exported; the snapshot carries only `KeyConfigured` |
| Password | Never sent; only the first 5 hex characters of its SHA-1 hash go to `api.pwnedpasswords.com` | Never stored, logged, or included in errors; PasswordBox is cleared before and after navigation |

The service logs only the fixed operation name and result code (for example `Identity watch check finished with key-invalid.`); account identifiers and keys are never logged. The watch-list consent line is on the page above the add box; the HIBP key is managed in Settings (the settings pipe now allows `apiKey.hibp`, and the key is deliberately separate from `IntelServices` so automatic intel lookups never use it).

## Local IPC

`Downpour.IdentityWatch.v1` is a current-user ACL named pipe owned by the service. Requests and replies are 4-byte little-endian length prefixed JSON. Requests are capped at 1 KiB and parsed strictly: exactly `schemaVersion` (1), `requestId` (GUID "D", non-empty), `operation` (`snapshot`, `add`, `remove`, `clear`, `check`), and `account` (only for add/remove/check, 1-254 characters). Extra, duplicate, missing, or mistyped members are rejected. Replies are capped at 4 MiB, read through `BoundedJson.DeserializeFramedAsync` and validated on the desktop by `IdentityWatchClient.IsValid` (schema, bounds, account normalization, duplicate accounts, breach/paste shapes, timestamps); an invalid reply is rejected as a whole. Timeouts: 5 s connect/read/write, 45 s per check; one request per connection; the manager serializes operations with a semaphore. Requests with an invalid account receive `invalid-account`; structural errors receive `invalid-request`. Timestamp validation is clock-independent (years 2000-2100), so correcting the PC clock never makes saved results unreadable.

## Failure states and rate limits

- HIBP rates are limited per subscription tier; the entry tier allows 10 requests per minute. The manager spaces HIBP calls **7 seconds** apart, so no 60-second window holds more than 9 requests. An email check uses two calls (breaches, then pastes; at least 7 s apart), so Check all over several email addresses can take a minute or more; the page says so in the Check all tooltip and shows progress per identifier.
- `401` -> `key-invalid`, `403` -> `forbidden`, `404` -> no breaches/pastes (clean), `400` -> `bad-request`, `429` -> `rate-limited` with `Retry-After` (subsequent checks are blocked locally until it passes, even though the identifier is not resent), `503`/5xx -> `unavailable`, other statuses -> `http-error`. Timeouts -> `timeout`; network failures -> `network-error`; malformed, oversized, wrong-type, or wrong-host responses -> `invalid-response`.
- A failed check **keeps the last successful results and timestamp**, sets `LastError`/`LastErrorAtUtc`, and shows FAILED/amber in the list; it never looks clean. Error text is fixed and at most 256 characters.
- The store is bounded and validated on load. An unreadable/undecryptable state file returns `store-unreadable` and is left unchanged instead of being treated as an empty list; the UI turns the Clear button into **Reset saved list**, and the `clear` operation replaces an unreadable state file with an empty list. A failed save returns `save-failed` and changes nothing in memory.
- If the service is unreachable the page says so and disables list operations; the password check still works because it does not need the service or a key.
- If no HIBP key is configured, checks return `key-missing` without making any HTTP request. The page states that account checks need a paid HIBP key and points to `https://haveibeenpwned.com/API/Key` for current plans.

## Fixed endpoints and parser bounds

- HIBP: fixed HTTPS host `haveibeenpwned.com`, no redirects (`AllowAutoRedirect = false`), 15 s timeout, 1 MiB payload cap, `application/json` content type required, strict UTF-8/JSON array with no trailing content, at most 128 breaches or 64 pastes per response, 32 data classes per breach, bounded field lengths (breach name 100, title 160, domain 160, data class 64; paste source 64, ID 128, title 160), ISO dates validated. Sensitive and retired breaches are excluded by HIBP's account API itself.
- Pwned Passwords: fixed HTTPS host `api.pwnedpasswords.com`, path `/range/{5 uppercase hex}`, no redirects, 10 s timeout, 4 MiB payload cap, `text/plain` required, at most 100,000 entries, strict `SUFFIX:COUNT` parser (35 hex suffix, count up to 10 digits), duplicates and blank lines rejected, count-0 padding dropped.
- Both clients reject a response whose final request URI is not the fixed HTTPS host and expected path, and share one bounded content-type/length reader (`BoundedHttpContent`).

## Live checks (2026-12-20)

- HIBP OpenAPI (`https://haveibeenpwned.com/openapi.json`): `breachedaccount` and `pasteaccount` require `hibp-api-key` + `user-agent`, available on Core/Pro/High RPM subscriptions and rate-limited by subscription tiers; `/breaches` is unauthenticated; `stealerlogsbyemail` needs Pro plus a verified domain.
- HIBP Subscription page (`https://haveibeenpwned.com/Subscription`) shows Core as the entry family with plans "up to 10 RPM" and "From $4.39 per month, paid annually"; the app and docs do not hard-code a price.
- `GET https://haveibeenpwned.com/api/v3/breach/Adobe` returned HTTP 200; `HibpClient.ParseBreaches` parsed the live record (`Adobe`, `2013-10-04`, 152,445,165 accounts, 4 data classes).
- `GET https://haveibeenpwned.com/api/v3/breachedaccount/test%40example.com` without a key returned HTTP 401, which the live pipe probe recorded as `key-invalid` with the message "Have I Been Pwned rejected the API key (HTTP 401). Replace the key in Settings."
- Pwned Passwords range `5BAA6` (from "password") returned HTTP 200, 78,809 bytes, 2,007 padded lines; the suffix for "password" had count 52,373,976. `PwnedPasswordsClient.CheckAsync("password")` returned `prefix=5BAA6 count=52373976 exposed=True`; a random unique password returned count 0.
- Temporary probe (`tools/identity-probe`, deleted after the run) hosted the real service worker and called it through `IdentityWatchClient`: snapshot `ok`, add `added`, check without key `key-missing` with no HTTP request, check with a fake 32-hex key + live HIBP `key-invalid`; the saved `identity-watch.v1.dat` contained neither the account nor the key.

Not exercised live: a real paid HIBP subscription key (success path with real breach/paste payloads through the service was covered with fake HTTP handlers only), the Identity Theft page in a running build, and the user's running desktop/service were not restarted (the running service predates `Downpour.IdentityWatch.v1`).

## Tests and audit follow-ups

- 41 focused tests cover account rules and the HIBP key allow-list, Pwned Passwords hashing/parsing/bounds, HIBP request headers and URL, breach/paste parsing and error mapping, watch-list limits, key-missing with zero requests, 7 s pacing, 429 Retry-After blocking, timeout/network errors, unreadable/unwritable store, clock-independent validation and Clear reset of unreadable state, snapshot validation, pipe strict parsing and client request round-trip, and the capability registry. Debug and Release builds: 0 warnings / 0 errors; full Debug suite: 1,790 passed after merging `origin/main` (1,734 before the merge).
- Independent audit follow-ups applied: HIBP pacing corrected from 1.6 s (37.5 requests/minute) to 7 s (no 60-second window over 9 requests, under the 10 RPM entry tier); breach cap raised to 128 and store caps aligned to 4 MiB plaintext / 8 MiB file; timestamp validation made clock-independent; `clear` now resets an unreadable state file (UI: Reset saved list); breach lookup sends `includeUnverified=true` and labels unverified breaches; stale "$3.95/month" copy replaced with a pointer to current HIBP plans; shared bounded HTTP helper and `BoundedJson.DeserializeFramedAsync` reuse; `WORK_QUEUE.json` formatting preserved.
