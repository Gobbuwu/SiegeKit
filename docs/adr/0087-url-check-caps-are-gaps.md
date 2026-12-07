# 0087. What SiegeKit's own URL checks leave out for a cap is a named gap

- Status: Accepted (coordinator, full control of 2026-12-01; build plan `url-caps/build-plan.md` approved 2026-12-07 06:00Z with the recommended answers Q1 to Q8)
- Date: 2026-12-07
- Amends: [0067](0067-checks-finish-or-say-so.md) (build PR 1's note "the caps of SiegeKit's URL checks get their own PR"; decision 8, "every cap in SiegeKit's own checks, typed"), [0032](0032-served-secrets.md) (served files), [0035](0035-access-control-replay.md) and [0052](0052-route-sweep.md) (replay and sweep caps), [0037](0037-backend-live-check.md) (names), [0047](0047-recorded-requests-to-zap.md) (recorded requests), [0049](0049-write-replay.md) item 6 (write caps), [0053](0053-routes-from-server-code.md) (server code), [0055](0055-rate-limit-pages.md) (answers over 2 MiB), [0058](0058-storage-write-test.md) (locations)
- Related: threat model T9 (gap paths); plan-01-02-03.md item 01b (served-secrets' over-limit count, `coderoutes.Truncated`, `TooDeep`)
- Serves: DoD 1.7 (every check flags any gap on every run, including output caps)

## Context

ADR 0067 made a file or rule a check could not read a named gap (`gaps` in `report.json`, a typed cause, exit code unchanged, exit 4 with `--require-complete`) and left the caps of SiegeKit's own URL checks for their own PR. On main at 7f60914 every one of them was a count in the check's one-line `result` text, or nothing:

| Check | Cap | Before |
|---|---|---|
| served-secrets | 200 requests: links queued and not fetched | count |
| served-secrets | 10 MiB an answer | count |
| served-secrets | a link or `sourceMappingURL` over 2,048 characters (`htmltag.Read`, `SourceMapRef`, a `SourceMap` header) | dropped, not counted |
| public-maps, backend-live, storage-write | read the same fetched files, so the three caps above | nothing |
| backend-live | 200 names | count |
| storage-write | 5 locations; answers over 64 KiB | count; "other answers" |
| access-control | 100 requests (recorded and spec routes), 500 swept routes | count |
| access-control | answers over 2 MiB, any account's | A's in "did not answer A with 2xx", others in an `Err` text only |
| access-control | server code: files over 64 MiB, past 50,000 files or 512 MiB, folders deeper than 40, Go files that do not parse, the Go walk cut at its statement budget | text in the input line |
| access-control-write | 50 writes, 50 tries, answers over 2 MiB | count / `Err` text |
| zap-active | recorded requests over 100 | never shown |
| rate-limit (and the reset, sign-up and code pages) | answers over 2 MiB: the status is used, the text is not read, so a limit message in it is missed | nothing |

## Decision

1. **Each item a URL check leaves out for one of its own caps is a gap (Q1), named one by one (Q2)**: `over-limit` for a count cap, `too-large` for a size cap (an answer, a file or a link), `too-deep` and `not-parsed` for server code. A check's listing stops at `report.MaxGaps` (200); `gapCount` counts every one. They are gaps, not run stops (ADR 0067 decision 1): exit codes do not change unless `--require-complete` is given, which then exits 4.
2. **A gap's path is a URL path with no query, fragment, path parameter (`;jsessionid=…`), scheme, host or user (Q3)** (`report.URLGapPath`, `report.URLPath`), as findings carry no query (ADR 0035 item 9). A swept route is named by its spec path template (`/users/{id}`), never by the path SiegeKit filled with a value harvested from account A's recording, which may be a token. Storage locations, and storage answers too large to read, are named by bucket and folder (a Firebase request names its object only in the query); server code by its path under `--source`. A finish lists the same gap once and counts each (`AddGap`), so requests that differ only in their query do not fill the 200 listed.
3. **Every check that reads the start page's files lists the fetch's gaps (Q4)**: served-secrets, public-maps, backend-live and storage-write. A script not fetched may hold a key, a source-map link, a table or a bucket name.
4. **SiegeKit's own URL checks stay `not-proven` when no gap is named (Q5)**: served-secrets cannot see scripts loaded later (#83), and the names backend-live and storage-write test come from scripts that may be partial. A check that names a gap says `gaps`.
5. **Exclusions by design stay in the result text and are not gaps (Q6)**: another origin (ADR 0005), long or short (a reference over 2,048 characters is a gap only when its start, which holds its scheme and host, shows it would have been followed: a `data:` source map or a long link to a CDN is no gap), a path that does not start with a single `/` (0042), static files, action words (0048), log-in and lock-out writes, duplicates, methods a check does not send, GraphQL and method-call reads, socket transports, sweep routes with no ID, an address or an unreadable parameter, and the app's own answers (404, 401 or 403, A's non-2xx). Requests that fail (a 5xx or no answer) are counted by kind in every check's row already (plan 03b); spec paths and backend names that fail stay gaps (ADR 0076).
6. **rate-limit keeps its "no limit" finding when an answer's text was not read (Q8)**: the status and redirect signals were read; the gap stands next to the finding.
7. **The served files' fetch decides each answer by its outcome** (`errkind.OutcomeOf` through the session), as ADR 0076 asks of a function that writes gaps. Its status reads after the outcome, the start page's 200 and its own request cap are on the outcome rule's allow list with reasons. The other checks' too-large gaps (access-control, the write replay, storage-write, rate-limit) are decided by `o == errkind.TooLarge` from `egress.Session.Send` and reach the finish through `AddGaps`, so the outcome rule does not reach those checks' functions: building the gaps there instead brings 64 status reads into its reach that judge what an answer shows, not how it ended (measured 2026-12-07), which is ADR 0077's reason for `AddGaps`.

Not changed: login-limit and spray fail the check on an answer over 2 MiB, with the size in the reason (tested); the mail catcher fails the check on an answer over its 4 MiB (`TestOpen` "too large"); rate-limit's form mode fails when its form page is over 2 MiB, since the form cannot be built from it (pre-existing; see Unverified); access-control lists no server-code gaps when the code read failed, since no routes from it were used; the result text keeps every count it had, and served-secrets' gains "N linked with a reference over 2048 characters".

## Evidence

Unit tests (development sandbox, linux/amd64, Go 1.27.4, 2026-12-07): `TestLinks` and `TestSourceMapRef` (a reference over the limit counted, one at it followed, a browser's first `src` kept), `TestCollect`, `TestCollectLimit`, `TestCollectLongRefs` (served), `TestStartPageCapsAreGaps` (all four start-page checks), `TestNames`, `TestBackendNamesOverLimit`, `TestPlanFiles`, `TestWriteStorageTooLarge`, `TestParseHAR`, `TestSpecRoutes` and `TestParseHARRecorded` limits, `TestSweepOverLimitIsGap`, `TestTooLargeAnswersAreGaps` (replay and write replay against a real server), `TestParseWritesLimit`, `TestTriesOverLimitAreGaps`, `TestAccessCapsAreGaps`, `TestLimitsAndErrors`, `TestWalkRule`, `TestGoWalkCutIsGap` (server code), `TestRecordedRequests` (zap-active), `TestCheckTooLargeIsGap`, `TestRateLimitTooLargeIsGap` (rate-limit), `TestCheckFails` "too large" (login). Each path test checks that no query reaches the gap. Gate run 47765816040 on d2c9d38 (GitHub runners, cgroup v2, apps on rootless Podman and rootful Docker, amd64 and arm64; a temporary step printed every report.json's rows, reverted before merge): of the own URL checks, only storage-write hit a cap, on the Supabase storage job, in all four legs: `over-limit files/public/` ("not tested: over the 5-file limit"), 28 rows `completeness: gaps` with one gap each; its other 36 rows stay `not-proven`. No other check gained a gap (public-maps' Juice Shop spec-path gaps come from ADR 0076's rule, which this PR does not change). No gap path in any row holds `?`, `#`, `;` or `@`. The gate passed, as it does not read completeness.

## Consequences

- A check that hits one of its caps says `completeness: gaps` and names what it left out; `--require-complete` makes such a run exit 4. Runs that hit no cap are unchanged.
- `report.json` holds one gap per item left out, up to 200 a check.

## Unverified

- rate-limit's form mode on a form page over 2 MiB: from reading `ratelimit/form.go` (`try` returns the page GET's error), the check fails with "did not answer" in its reason, as on main. Not tested; its wording is queued in M2. Accepted by the coordinator by name, 2026-12-07 07:22Z.
