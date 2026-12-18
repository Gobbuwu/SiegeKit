# 0110. Outsider ID guessing: capped neighbor-ID probing on local targets

- Status: Accepted
- Date: 2026-12-18
- Serves: DoD 1.19
- Amends: [0035](0035-access-control-replay.md) (local `access-control` runs also probe capped neighbor IDs around predictable sequential IDs), [0051](0051-outsider-account-c.md) (outsider C probes unrecorded predictable neighbor IDs), [0052](0052-route-sweep.md) (closes the "IDs the recording did not hold" gap for sequential/prefixed numeric IDs within a hard 50-request cap)

## Context

`access-control` ([ADR 0035](0035-access-control-replay.md), [ADR 0051](0051-outsider-account-c.md), [ADR 0052](0052-route-sweep.md)) replays only the URLs account A visited and API/code routes filled with IDs A's recording already showed. When an application assigns predictable sequential object or room IDs (such as `/api/rooms/room-102` or `/api/invoices/0007`), an outsider account C that is refused on A's recorded room `room-102` — or only sees A visit a public room — may still read an unrecorded neighbor room such as `room-101` whose permission check is missing.

DoD item 19 requires a bounded outsider ID-guessing check before 1.0, local targets only, with a measured request cap and a planted guessable-ID leak detected in `vulnApp`.

## Decision

1. **Where it runs (local targets only).** `access-control` runs `authz.CheckIDGuesses` (wired via `urlcheck.Deps.IDGuessCheck`) immediately after `authz.Check` finishes on local targets (`mode == target.Local`), sharing the same read-only `egress.Session` and `test accounts` confirmation. Deployed targets never invoke `IDGuessCheck`, and `authz.CheckIDGuesses` itself refuses `mode != target.Local || !cfg.Local || cfg.VerifyTLS || !cfg.ReadOnly` before sending any request.
2. **Hard request cap (`MaxIDGuessRequests = 50`).** Every HTTP request sent during ID guessing (initial probes and confirmation reads) counts against a hard ceiling of 50 requests per scan. Candidate neighbor URLs that cannot be probed or confirmed within the 50-request budget are recorded as `report.GapOverLimit` (`"GET <path> not tried: over the 50-request ID-guessing limit"`) using `report.URLGapPath` (stripping query and matrix parameters) so `report.BuildLedger` attributes them cleanly.
3. **Predictable ID shapes and exclusions.** Only `GET` and `HEAD` requests (skipping action-named URLs per ADR 0048, static files, and Next.js router prefetches) are inspected:
   - Pure decimal integers `1..999999999` (`^\d{1,9}$`, preserving zero-padding width such as `0007` -> `0006`, rejecting `0` and 10+ digit Unix timestamps).
   - Separator-prefixed sequential IDs `^([A-Za-z][A-Za-z0-9-]{0,23}[-_])(\d{1,9})$` (such as `room-102` -> `room-101` or `room_007` -> `room_006`), explicitly excluding UUIDs and 16+ hex strings (`reHexID`). Requiring `-` or `_` before digits keeps version and route segments (`/v1`, `/login2`, `/signup2`, `/oauth2`) untouched.
   - Pagination, display, caching, and time-like query keys (`page`, `p`, `limit`, `offset`, `count`, `size`, `per_page`, `perpage`, `sort`, `order`, `dir`, `v`, `ver`, `version`, `t`, `ts`, `_`, `cb`, `cache`, `tab`, `step`, or keys containing `date`, `time`, `unix`) are excluded.
   - Neighbor candidates per slot are `[n-1, n+1, n-2, n+2, 1]` (keeping `>= 1` and `!= n`), deduplicated and excluding URLs already present in the HAR or action-named URLs.
   - Any route template that already produced an outsider or unauthenticated finding in `authz.Check` is skipped (avoiding duplicate findings and preserving exact request counts on apps where A's recorded ID already leaked, such as Juice Shop's `/rest/basket/{id}` and `/api/Users/{id}`).
4. **Zero-false-positive confirmation protocol.**
   - When `SIEGEKIT_SESSION_C` is configured, each neighbor is probed first as outsider **C** (1 request). Non-2xx or empty answers stop immediately (cost: 1 request).
   - When C receives a 2xx answer holding data, SiegeKit sends:
     1. A **no-login** request: if no-login gets 2xx with `SecretFields` (outside translation dirs), `no-login-secret` (`High`, `CheckByHand`, `CWE-200`) is reported. If no-login is not refused and does not contain A's login name, the neighbor is treated as public and stops (cost: 2 requests total).
     2. **Account A**'s request: if A is refused (`!ok2xx`), the guessed ID belongs to C's own account rather than a cross-account leak and is not reported.
     3. A **control read** via `controlGuessSwap` in `internal/authz/control.go` (swapping both `reID` and `rePrefixedID` values to non-existent `987654321`-series IDs without altering `reID`, protected by `TestControlOnly`) followed by **A's second read** (`observeGuess`). If the control returns the same content (such as an SPA 200 catch-all shell), an inconclusive `NoControl` candidate is recorded and no finding is emitted.
   - When C matches A's data outside noise, no-login is refused, and the control is usable, SiegeKit emits `cross-account-read` (`High`, `Confirmed`, `CWE-639`) naming the guessed sanitized path and the recorded source path, and stops probing further neighbors on that route template.
   - Without C: if B is configured, B probes only templates where B was clearly refused on A's recorded ID; without B or C, no-login probes for `no-login-secret` and `no-login-read` (`CWE-306`).
5. **Summary, sanitization, and ledger.** Zero-guess runs keep `access-control`'s summary, request count, and `ledger.json` output byte-identical. When neighbor guesses run, `SummaryWithIDGuesses` appends the tried count, request count, finding count, and any over-limit count; every probed path is emitted in `harReadLedgerEvents` and sanitized via `report.URLGapPath`.

## Evidence

- Unit tests (`internal/authz/id_guess_test.go`): `TestGuessCandidatesExtractionAndExclusions` (pure integers, zero-padded IDs, prefixed room IDs, query params; exclusions for UUIDs, 16+ hex, `/login2`, `/v1`, timestamps, pagination keys, action paths, prefetches, static files, and already-recorded paths); `TestCheckIDGuessesOutsiderFindsUnrecordedRoomAndZeroFP` (outsider C finds unrecorded `GET /api/rooms/room-101` as `High`+`Confirmed` `CWE-639` while producing zero false positives on C's own record `/api/own/9`, public neighbor `/api/public/4`, SPA 200 catch-all `/spa/12` recorded as `NoControl` inconclusive, and already-leaked `/api/already-leaked/20`); `TestCheckIDGuessesCapAndMatrixSanitization` (hard `MaxIDGuessRequests = 50` ceiling, `"GET "`-prefixed `GapOverLimit`, zero `;jsessionid=` leakage); `TestCheckIDGuessesRefusesDeployedAndNonReadOnly` (refuses `target.Deployed`, non-local, `VerifyTLS`, and non-`ReadOnly` before sending any request); `TestCheckIDGuessesNoLoginSecretAndZeroGuessesSummaryParity`; `TestControlOnly` and `TestCompareOnly` green.
- Fixture integration (`internal/runner/vulnapp_test.go`, `internal/runner/authz_outsider_test.go`): `TestAuthzOutsiderIDGuessingFindsPlantedIssues` records only `GET /api/rooms/room-102` (where carol gets 403), finds the unlinked planted leak at `GET /api/rooms/room-101` as `High`+`Confirmed` `CWE-639` within `MaxIDGuessRequests`, and refuses `target.Deployed`.
- Wiring & CLI tests (`internal/urlcheck/access_test.go`, `cmd/siegekit/authz_test.go`): `TestAccessControlIDGuessingLocalOnlyAndLedger` and `TestScanURLIDGuessingLocalOnly` verify local execution, `LedgerEvents` emission, and zero `IDGuessCheck` calls on `--deployed`.
- Existing CI gates (`Real-repo gate` Juice Shop `53`-request `access-control` assertion and Next.js UUID workspace checks) remain unchanged because already-leaked templates and UUID routes trigger zero guess requests.

## Consequences

- Local `--har` scans automatically test predictable sequential and prefixed neighbor IDs within a strict 50-request cap without changing existing gate outputs or adding a new plugin ID.
- **Not covered:** high-entropy random IDs (UUIDv4, 16+ hex, Rocket.Chat's 17-character CSPRNG room IDs), non-sequential slugs, IDs beyond `n±2` and `1` or past the 50-request cap (reported as `GapOverLimit`), and deployed targets (local-only by design).

## Alternatives considered

- **Separate `access-control-id-guess` plugin ID:** rejected because every known-answer fixture and `results.txt` snapshot enumerates all registered `urlcheck` IDs, and neighbor guessing shares `access-control`'s HAR inputs, sessions, confirmation, and route ledger.
- **Widening global `reID` to include `prefix-N`:** rejected because `reID` is shared by `controlSwap`, `cweFor`, and severity rules across `access-control` where widening it could misclassify routes like `/login2` or `/v1`. Keeping `rePrefixedID` scoped to `controlGuessSwap` and `id_guess.go` preserves existing behavior.
- **Skipping A's confirmation read on a guessed 2xx hit:** rejected because without confirming A can also read the guessed ID, an outsider probing `/api/own/{id}` would trigger a false positive on C's own private record.
