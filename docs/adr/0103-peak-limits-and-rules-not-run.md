# 0103. Measured peak limits, `notTested` in `report.json`, and named rules not run

- Status: Accepted
- Date: 2026-12-11
- Serves: DoD 1.7 (checks finish or say so; ADR 0067 Build PRs 3 & 4)
- Amends: ADR 0067

## Context

[ADR 0067](0067-checks-finish-or-say-so.md) Build PR 1 added the in-container waiter (`internal/waiter`) recording program-memory (`anon`, excluding file cache) and process/thread peaks (`usage`), and Build PR 2 ([ADR 0102](0102-tool-completeness-signals.md)) added tool completeness signals, skipped-file gaps, and `tool-limit` stops.

Two decisions from ADR 0067 remained before the shared URL list (Build PR 5):

1. **Decision 5 (limits set from measured peaks, `80%` gate bar):** The waiter records `usage.memoryPeak` against `usage.memoryLimit` and `usage.processPeak` against `usage.processLimit`, but the gate checker (`internal/knownanswers`) did not yet fail when a check crossed `80%` of its limit, and Nuclei's measured anon peak (`1.44 GB` of `2048 MiB`, `70%`) still sat below the `1.5×` (`2.2 GiB` / `2256 MiB`) policy margin.
2. **Decision 6 (rules not run named where the tool can, and `"Not tested by SiegeKit"` in `report.json`):**
   - `report.Run.NotTested` was tagged `json:"-"`, so `"Not tested by SiegeKit"` appeared only in `report.html` and not in `report.json` where AI assistants and CI scripts read results.
   - **ZAP `2.17.0`** (`HostProcess.java`, `PassiveScanTask.java`, and pinned `docker.io/zaproxy/zap-stable@sha256:9624669db72f54d86c4b46a7064518bd9bf79d8c61a4c31befa9923489f328af` add-ons) records `stats.ascan.<id>.skipped` whenever an active scan rule is skipped (including rule `40026` DOM XSS on every default run under `noexec /tmp`), `stats.ascan.<id>.started` for each active rule that started when `stats.ascan.started > 0`, and `stats.pscan.reqBodyTooBig` / `stats.pscan.respBodyTooBig` once per skipped `(message × passive rule)` body check.
   - **Schemathesis `4.33.4`** (`cli/json_report.py`, `reporting/junitxml.py`) emits only aggregate `operations.skipped` and `operations.skip_reasons` in `schemathesis.json`, whereas its JUnit XML handler (`--report-junit-path`) emits `<testcase name="METHOD /path"><skipped type="skipped">reason</skipped></testcase>` for every skipped operation and removes operations that later run (`unskip`).
   - **Nuclei `3.11.1`** (`pkg/templates/stats.go`, `internal/runner/runner.go`) writes `[WRN] Found N templates with runtime error` and `[WRN] Found N templates with syntax error` to stderr (`nuclei-stats.txt`) and names no failing template ID even with `-tl`, `-validate`, `-v`, or `-debug`.

## Decision

1. **`80%` peak gate bar (`internal/knownanswers`) and Nuclei `2256 MiB` limit (`plugins/nuclei*`):**
   - `knownanswers.Compare` checks every `PluginResult` with non-nil `Usage()` using overflow-free integer arithmetic (`over80Pct`: `peak > (limit/5)*4 + ((limit%5)*4)/5`, exact for `5*peak > 4*limit` on all positive `int64`) and records a failure if either `MemoryPeak` exceeds `80%` of `MemoryLimit` or `ProcessPeak` exceeds `80%` of `ProcessLimit`. Because every `Real-repo gate` job invokes `internal/knownanswers/check`, this enforces Decision 5 across all engines and architectures in one place.
   - Raise `resources.memoryMiB` from `2048` to `2256` (`2.203 GiB`, `≥ 1.5×` the `1.44 GB` measured anon peak; `80%` bar = `1804.8 MiB`) in `plugins/nuclei/plugin.json`, `plugins/nuclei-intrusive/plugin.json`, and `plugins/nuclei-default-login/plugin.json`, enforced in `plugins/plugins_test.go` (`checkNuclei`).
2. **`"notTested"` in `report.json` (`internal/report`, `docs/agents.md`):**
   - Serialize `report.Run.NotTested` as `json:"notTested,omitempty"`. Because `cmd/siegekit/scan.go` (`writeReports`) populates `run.NotTested` before writing `report.json` and saving runs, every scan's `report.json` carries `"notTested"` while `schemaVersion` remains `1`.
   - Document `notTested` in `docs/agents.md` (Rule 6 and Top-level fields), verified by `docs/embed_test.go` (`TestAgentsGuideListsEveryField`).
   - Assert non-empty `"notTested"` in `cmd/siegekit/scan_test.go` and on every URL golden run in `cmd/siegekit/urlgolden_test.go`, pinning the full JSON array in `all-checks.golden`.
3. **Typed `GapNotRun` (`"not-run"`) for rules, templates, and operations not run:**
   - Add `GapNotRun GapCause = "not-run"` to `internal/report.GapCauses` and `docs/agents.md`.
   - **Nuclei (`internal/nuclei/stats.go`, `internal/runner/completeness.go`):** Parse `RuntimeErrorTemplates` and `SyntaxErrorTemplates` from `nuclei-stats.txt` and record `GapNotRun` gaps (`"<N> template(s)"`, noting that Nuclei names no template ID).
   - **Schemathesis (`plugins/schemathesis/plugin.json`, `internal/schemathesis/junit.go`, `internal/runner`):** Add `--report-junit-path {outdir}/schemathesis-junit.xml` alongside `--report json --report-json-path {outdir}/schemathesis.json`, parse `operations.skip_reasons` in `schemathesis.Parse`, and read skipped operations via bounded `ReadJUnitSkipped` (`MaxJUnitSize = 16 MiB`, `xml.Unmarshal`, reading `<skipped>` only and never decoding `<failure>` / `<error>` payloads that can hold cURL headers or credentials under Threat Model T7/T9; fuzzed by `FuzzSchemathesisJUnit` in CI). Record each skipped operation as `report.URLGap(report.GapNotRun, op.Path, detail)` with `detail` starting with `op.Method` (so `ledger.json` marks `(op.Method, op.Path)` as `untested` with cause `"not-run"`), fall back to `"<rem> operation(s)"` with `skip_reasons` for any count not named in JUnit, and record a `Problem` (keeping findings) if the configured JUnit file is missing, symlinked, or malformed.
   - **ZAP (`internal/zap/zap.go`, `internal/runner/completeness.go`):** Record every `stats.ascan.<id>.skipped > 0` as `SkippedRule{ID, Name, Reason: "skipped"}` and, when `stats.ascan.started > 0`, every rule among ZAP `2.17.0`'s 52 default-enabled active scan rules with neither `.started > 0` nor `.skipped > 0` as `Reason: "never started"`, sorted ascending by rule ID and emitted as `GapNotRun` (`"rule <id> (<name>)"` or `"rule <id>"`). Record `stats.pscan.reqBodyTooBig > 0` and `stats.pscan.respBodyTooBig > 0` as `GapTooLarge` (`"oversized request body(s)"` / `"oversized response body(s)"`, stating the skipped passive rule-check count).

## Consequences

- `report.json` now exposes `"notTested"` directly to AI assistants and scripts alongside `report.html`, with no `schemaVersion` bump.
- `zap-active` now reports rule `40026` (`Cross Site Scripting (DOM Based)`) as a `not-run` gap on every default run (where `noexec /tmp` blocks Firefox) and `nuclei` reports its runtime-error template count as a `not-run` gap; exit codes remain unchanged unless `--require-complete` is set (ADR 0067 Decision 1).
- `Real-repo gate` now fails if any container check exceeds `80%` of its memory or process limit, catching silent headroom erosion before OOM kills occur.

## Alternatives considered

- **Separate top-level `rulesNotRun` array in `report.json`:** Rejected because `gaps` already carries typed coverage omissions, integrates with `--require-complete` and `ledger.json`, and keeps the report schema uniform (ADR 0067 Decisions 1 & 6).
- **Checking the `80%` peak bar in shell scripts per gate job:** Rejected because duplicating `jq` math across 11 gate workflows invites drift and misses new gate fixtures, whereas `knownanswers.Compare` runs on every gate job.
- **Using `xml.Decoder` token loops with `io.EOF` for Schemathesis JUnit XML:** Rejected in favor of bounded `io.ReadAll(io.LimitReader(...))` + `xml.Unmarshal`, which keeps the parser simpler and avoids `io.EOF` error comparisons inside `TestOneOutcomeRule`'s call-graph reach.
