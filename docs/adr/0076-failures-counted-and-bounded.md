# 0076. Failures are counted by kind, and every engine and registry call has a time limit

- Status: Accepted (coordinator, delegated decisions 2026-11-29; owner /review-critical required before merge: egress proxy, sandbox)
- Date: 2026-11-29
- Amends: [0005](0005-target-authorization.md) item 3 (what the proxy's stop counts), [0016](0016-dependency-consent.md) (the size lookup has a time limit), [0067](0067-checks-finish-or-say-so.md) (failed requests are named like gaps)
- Related: ADR [0018](0018-egress-proxy.md), [0021](0021-built-in-relay.md), [0046](0046-public-api-maps.md), [0071](0071-host-block-detector.md), [0075](0075-redact-when-reading.md); threat model T13, T21

## Context

An error-handling audit of main (244d7b8) on 2026-11-29 against the twelve rules in section 11 of the critical review checklist found three classes of failure outside `internal/authz`. Each was measured through `siegekit scan` on main and on a prototype, on GitHub Actions with rootless Podman and Docker on `ubuntu-latest` (amd64) and `ubuntu-24.04-arm` (arm64), Go 1.27.4 (draft PR #101, closed unmerged; runs 46300990153, 46305843599, 46305843597, 46310191254).

1. **Calls with no time limit (C).** A registry that accepted the connection and never answered held the scan's plan for good: main was killed by the 420 s harness cap while one size request had waited 419.8 s. An engine that stopped answering did the same for `image inspect`, `pull` and the relay's `run -d`. All four combos.
2. **Failures that were not counted, or counted as something else (B).**
   - The proxy counted a connection reset, a refused connection and a request the tool itself gave up on as "server errors", in one field. On Juice Shop with no faults, every counted failure was a real 500 answer except one `context canceled` per run (3 of 4 combos): the tool had already given up, and main's `MaxServerErrors` stop counted it too. Against a stub that resets, nuclei's count mixed 2840 answers of 500 with 1208 to 1241 resets (cross-checked with the stub's own log: 16,211 requests accepted, 16,204 seen by the proxy).
   - public-maps passed over a spec path that got no answer: 11 stalled probes, and the report said nothing. The spec-based checks then said "none was found".
   - A relay container that could not be removed was not reported, while it stayed running (checked with `ps`).
   - The proxy failing to serve left the tool to find no target, reported as the tool's failure.
   - `coderoutes` walked `.venv`, `venv`, `__pycache__` and folders 41 to 64 deep that SiegeKit's own checks skip, and passed over unreadable folders without a word. Not reachable through the CLI today (`--source` is refused first when a folder cannot be read), so this is fixed by rule and unit-tested.
3. **Errors matched by their text (D).** No caller could tell a timeout from a reset except by reading the message.

## Decision

1. **Typed error kinds (D-a).** `internal/errkind` names `ErrTimeout`, `ErrRefused` and `ErrReset`. `errkind.Wrap` adds the kind to a network error and keeps its text; callers use `errors.Is`. Chosen over a struct with a kind field (D-b), which needs `errors.As` plus a compare at each caller: both classified all four real failures (refused, timeout, reset, EOF as other) on linux/amd64, linux/arm64 and darwin/arm64.
2. **Every metadata call has a time limit (C-a).** Each engine command that does not run a tool or download an image (`image inspect`, `info`, `logs`, `ps`, `rm`, the relay's `run -d`) ends after `sandbox.MetaLimit` (30 s) with "the engine did not answer within 30s", typed `ErrTimeout`; a child process still holding the command's output cannot hold it longer (`WaitDelay`). Each registry request ends after `registry.RequestTimeout` (30 s), and the download-size lookup stops at the first timeout instead of waiting 30 s per image. Measured: the registry lookup ended at 30 s (was a hang; C-a alone took 150 s for 5 images), `image inspect` at 30 s, relay `run -d` at 30 to 31 s, on all four combos (the stub stalled `run` only; with an engine hung for every command, removing the half-started relay adds up to another 30 s: from the code, not measured). C-b (60 s for the whole flow) was slower everywhere. A relay whose `run -d` fails is removed.
3. **Pulls keep no fixed limit.** A fixed cap (P1, 120 s) or a no-output limit (P2, 60 s) would cut a real pull on a slow link: the pinned ZAP image is 1202 MB compressed (amd64), about 480 s at 20 Mbit/s. A slow link could not be shaped on GitHub's runners, so this is its own queued item with a real slow-link measurement.
4. **One failure count per check, by kind (B-a).** `PluginResult.Failures` counts a check's failed requests: `serverErrors` (5xx answers), `timeout`, `connectionRefused`, `reset` and `other`. The proxy counts 5xx answers apart from requests that never reached the target (`egress.Stats.Unreached`, by kind), and a request the tool itself gave up on (it closed the connection, or stopped sending the request body) is counted in neither. public-maps counts its own spec probes the same way and lists each failed path as a `no-answer` gap. The check's row names the failures and the headline sums them, so a run is not read as clean while its requests failed. SiegeKit's other own checks (access-control, rate-limit, the backend, login and served-file checks) do not count theirs yet: access-control's is PR 2 of the audit (B2), the others are a known gap. B-b (a note per check with no shared total) was not built: it meets no "alert on rates" rule. B5 (counting the proxy's tool-side TLS errors) was dropped: every such error on a real tool was a tunnel the tool opened and never used (nuclei: 276 per run), so it only added false failures.
5. **A spec path that got no usable answer is a failure, not "none found".** When no spec was found and some spec paths failed, the spec-based checks fail with the paths named, since a spec may be served there.
6. **The proxy's stop counts only the target's failures.** A request the tool gave up on no longer counts toward `MaxServerErrors`. Requests that never reached the target count too (S1, measured against counting only 5xx answers, S2; see "Stop: S1 or S2"). The stop's reason now says "failed requests in a row".
7. **Failed steps are said.** A relay container that could not be removed is a note in the check's reason ("cleanup failed, a relay container may still be running"), as a failed scratch cleanup already is (ADR 0075). The proxy failing to serve stops the run and says so.
8. **One walk rule.** `checks.SkipDir` (version control and dependencies: `.git`, `.hg`, `.svn`, `node_modules`, `vendor`, `.venv`, `venv`, `__pycache__`) and `checks.MaxDepth` (40) are the one rule for SiegeKit's own checks and `coderoutes`, which adds its own skips on top (build caches, tests, browser code). `coderoutes` counts folders past the depth (`TooDeep`, named in the route sweep's input) and returns an error for a folder it cannot list or stat, as the checks do. `.hg` and `.svn` are new to the checks' rule.

## Stop: S1 or S2

**S1 is chosen.** The stop counts 5xx answers and requests that never reached the target (refused, reset, timed out, other), and not a request the tool gave up on. Measured through `siegekit scan` (nuclei and ffuf, local mode, stop at 100 in a row) on GitHub `ubuntu-latest` (amd64) and `ubuntu-24.04-arm` (arm64), rootless Podman and Docker, Go 1.27.4, 2026-11-30, run 46318321358 (head f725f95; round 1, run 46314423168, for the stub and Juice Shop):

| Case | main | S1 | S2 |
|---|---|---|---|
| Target stopped 60 s into a nuclei scan (refused), all 4 combos | stopped about 1 s after the outage; 61 to 62 s, 4,005 to 4,580 requests, 1 finding | the same as main | never stopped: 130 to 134 s, 6,823 to 7,156 refused requests to the dead target, then "host blocked" after the check; 2 findings (the extra one not chased) |
| Reset stub, nuclei, 3 runs per combo over two rounds | stopped in 3 of the 9 runs read (3 not read) | stopped in 3 of 12 | stopped in 0 of 12 |
| Juice Shop, no faults, 4 combos | ffuf 20, nuclei 12 findings | the same findings; ffuf 11 and nuclei about 530 to 550 `serverErrors` counted | the same findings, except where Juice Shop crashed |

A stopped stub run sent about 3,950 nuclei requests instead of about 10,220. S2's only gain is that a run against a target that resets some connections is not stopped, but S2 also keeps a scan sending to a target that is down, which is the stop's purpose (ADR 0005 item 3). On 3 amd64 jobs (round 1: both engines; round 2: Podman) Juice Shop crashed by itself during the third scan of the job, which was the S2 one, and S2 sent 1,088 to 2,867 refused requests before the host-block watch after the check caught it. Its cause was not chased, since S2 was not chosen. Which reset-stub runs trip the stop varies between runs, on main as well (cause not chased; the stop needs 100 failures in a row).

Not stopped by either: a target that accepts the request and never answers, when the tool gives up before the proxy's 60 s header timeout (ffuf and nuclei wait 10 s by default and SiegeKit sets neither's `-timeout`: ffuf v2.3.0 `pkg/ffuf/optionsparser.go` line 177 (`c.HTTP.Timeout = 10`), nuclei v3.11.1 `cmd/nuclei/main.go` line 436 (`-timeout` default 10); the proxy's is `egress.go` `ResponseHeaderTimeout: 60 * time.Second`). The tool's give-up is not counted, so the stop never sees it. This is the same on main, S1 and S2, so it is its own queued item (coordinator, 2026-11-30): count a give-up as a timeout once it has waited a set time upstream, measured with a paused target (`docker pause`).

## Consequences

- `report.json` gains `failures` on a check whose requests failed (docs/agents.md). Old readers ignore it.
- A metadata engine call slower than 30 s on a healthy engine now fails instead of waiting. On the runners none came near it; a loaded laptop was not measured.
- A scan whose spec probe hit a failing path now marks its spec-based checks failed instead of skipped.
- Pulls remain unbounded until their own item lands.

## Verification

- Unit tests with real listeners for the error kinds; a fake engine that hangs with a child holding its output; a blocking upstream for a tool give-up (fails without the fix); a closed upstream for the stop; public-maps' failed paths and gaps; `findSpec`'s failure; the walk rule against both walkers, with the unreadable case run as a non-root user.
- The S1/S2 measurement and the CI of this PR, including the Intel macOS job, are recorded in docs/milestones/M2.md.
