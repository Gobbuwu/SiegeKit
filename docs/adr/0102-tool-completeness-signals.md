# 0102. Tool completeness signals, skipped-file gaps, and early-stop detection

- Status: Accepted
- Date: 2026-12-11
- Serves: DoD 1.7 (checks finish or say so; ADR 0067 Build PR 2)
- Amends: ADR 0067, ADR 0007, ADR 0043

## Context

[ADR 0067](0067-checks-finish-or-say-so.md) Build PR 1 added the in-container waiter (`internal/waiter`), typed container stops (`time-limit`, `memory-kill`, `process-limit`, `output-limit`, `killed`, `counters-unread`), and the `completeness` / `gaps` schema on `report.PluginResult`. Build PR 2 completes ADR 0067 Decisions 3, 4, and 8 across the eight wrapped tools whose own output reports skipped files, parse failures, or early stops: Bandit, Checkov, Trivy, Gitleaks / Gitleaks-history, ZAP / ZAP-active, Nuclei / Nuclei-intrusive / Nuclei-default-login, Schemathesis, and ffuf.

Source inspection of each pinned tool version surfaced concrete details that govern how signals are collected safely under Threat Model T7 (untrusted tool output) and T9 (zero secret leakage):

1. **Bandit `1.9.4`** (`bandit/formatters/json.py`): always writes top-level `"errors"` (`filename`, `reason`), `"metrics"`, and `"results"`. Requiring all three sections prevents truncated JSON from claiming `complete`.
2. **Checkov `3.4.5`** (`checkov/common/runners/runner_registry.py`): passing `--output sarif --output json --output-file-path {outdir}` writes both `results_sarif.sarif` and `results_json.json`. `results_json.json` has three valid JSON shapes depending on how many frameworks produced non-empty output: a flat summary object (0 frameworks), a single report object (1 framework), or a JSON array of report objects (2+ frameworks). Because Checkov drops unparsable Kubernetes YAML silently with no `parsing_errors` entry (ADR 0067), zero parsing errors stays `not-proven` rather than `complete`.
3. **Trivy `0.76.2`** (`pkg/fanal/analyzer/analyzer.go`, `pkg/utils/fsutils/fs.go`): lockfile parse errors (`Walk error` on PostAnalyzers such as `package-lock.json`, `poetry.lock`, `go.mod`, `yarn.lock`, `Cargo.lock`, and `Analysis error` on regular analyzers) are logged only at `DEBUG` level (`--debug --no-progress`), not `INFO`. Removing `--quiet` alone leaves parse failures silent.
4. **Gitleaks `8.30.1`** (`sources/file.go`, `sources/files.go`, `sources/git.go`, `detect/detect.go`, `detect/utils.go`):
   - At `-l debug` with `--redact` and `GITLEAKS_CONFIG` (never `GITLEAKS_CONFIG_TOML`), `DetectContext` calls `Redact(100)` before `AddFinding`, so no secret value is logged at `debug` level. `-l trace` logs `finding.Secret` in clear and is forbidden (`plugins/plugins_test.go` enforces `!slices.Contains(args, "trace")`).
   - Passing `--max-archive-depth 2` inspects archives up to two levels deep without changing known-answer counts on any pinned gate repository (`juice-shop` and `terragoat` are the only gate repos with archives).
   - When `git log -p` dies mid-stream inside `gitleaks git` (for example under an OOM kill), `sources/git.go` swallows `Cmd.Wait()`'s error in `defer`, logs `"command aborted"` at `debug` level, and exits `0`. Moreover, `gitleaks git` counts only commits touching at least one non-deleted file (`detect.go` skips delete-only commits such as commit 3 of `.github/gate/planted/make.sh`).
5. **ZAP `2.17.0`** (`zap-extensions` `ReportJob.java`, `Scanner.java`, `SpiderJob.java`, `PassiveScanWaitJob.java`):
   - `plugins/zap/plugin.json` previously set `"maxAlertsPerRule": 10`, silently dropping alerts past 10 per rule (ADR 0067 Decision 4).
   - Adding a second Automation Framework `report` job with `"template": "traditional-json-plus"`, `"reportFile": "zap-stats"`, top-level `"sections": ["statistics", "afstate"]`, and top-level `"confidences": ["falsepositive"]` writes `zap-stats.json` containing `statistics` (`stats.ascan.stopped`) and `afPlanErrors` with zero alert HTTP request/response bodies (preventing output bloat and keeping `zap.MaxStatsSize` at `8 MiB`), while capturing ZAP's stdout (`zap-out.txt`) records `Job <name> terminated`, `Plan stopped after reaching maximum`, and per-job elapsed time (`finished, time taken: HH:MM:SS`) against configured `maxDuration` / `maxScanDurationInMins` limits.
6. **Nuclei `3.11.1`** (`pkg/progress/progress.go`, `pkg/protocols/common/hosterrorscache/hosterrorscache.go`): `-stats -sj` writes periodic and final JSON lines (`requests`, `total`) to `stderr`, and `hosterrorscache` logs `"from target list as found unresponsive"` to `stderr` when it drops an unresponsive host.
7. **Schemathesis `4.33.4`**: `--report json` already emits `complete`, `stop_reason`, and `operations` (`selected`, `tested`, `skipped`). Previously `internal/schemathesis` discarded all findings on `!complete`; preserving them lets SiegeKit record a typed `tool-limit` stop with kept findings.
8. **ffuf `2.3.0`** (`pkg/input/wordlist.go`): ffuf reads one entry per `bufio.Scanner` line from the wordlist (`4,752` for `seclists-common.txt`, `210` for `deployed.txt`), plus auto-calibration requests (`-ac`). Comparing SiegeKit's proxy attempted count (`answered + unanswered`) against the wordlist line count detects short runs directly.

## Decision

1. **Typed report vocabulary (`internal/report`, `docs/agents.md`, `docs/embed_test.go`)**:
   - Add `StopToolLimit Stop = "tool-limit"`, `GapBinary GapCause = "binary"`, and `GapSymlink GapCause = "symlink"`.
   - Export `Stops`, `GapCauses`, and `CompletenessValues`, and assert in `docs/embed_test.go` that every constant is documented in `docs/agents.md`.
2. **Manifest stream capture (`internal/manifest`, `schemas/plugin-manifest.schema.json`, `internal/runner/url.go`)**:
   - Add optional `output.stdoutFile` and `output.stderrFile` (plain file names inside `{outdir}`, mutually exclusive with legacy `output.stdout`) and pass both through `sandbox.Spec` in both passive (`runner.go`) and active (`url.go`) runners.
3. **Eight tool completeness parsers, fuzzed in CI (T7, T9)**:
   - `internal/bandit`: `Parse` validates `results`, `errors`, and `metrics`, extracts cleaned `ParseError` entries as `GapNotParsed`, and marks non-stopped Bandit runs complete (`complete` or `gaps`).
   - `internal/checkov` (`FuzzCheckovJSON`): parses all three `results_json.json` shapes, emits `GapNotParsed` gaps, and leaves 0-gap runs `not-proven`.
   - `internal/trivy` (`FuzzTrivyLog`): enables `--debug --no-progress` (`trivy-log.txt`), parses `Walk error`, `Unable to parse`, and `Analysis error` lines into `GapNotParsed`, and marks non-stopped runs complete.
   - `internal/gitleaks` (`FuzzGitleaksLog`): enables `--max-archive-depth 2 --no-color -l debug` (`gitleaks-log.txt`, never `trace`), splits zerolog lines into `(level, msg, fields)` so filenames cannot spoof stops or allowlists, maps skipped binaries (including `.tgz`) to `GapBinary`, symlinks to `GapSymlink`, >depth-2 archives to `GapTooDeep`, unreadable/corrupt archives (including `mholt/archives v0.1.2` stream decompression failures logged as `error="could not read file: <decompressor>..."`, such as `.browserslistrc` matching `.br` by substring) to `GapNotParsed`, and oversized files to `GapTooLarge`; ignores `.git/...` in dir mode, empty files, allowlists, and `[git] warning:`/`hint:` lines; turns OS read/permission/fatal git errors into `Problem` (exit 4, findings kept); turns `command aborted` or a failed sandboxed commit-count backstop (`git -C /target rev-list --all --no-merges --count` run inside the Gitleaks container with `Entrypoint: "git"`, `Network: "none"`, read-only `/target`, `GIT_CONFIG_NOSYSTEM=1`, `GIT_CONFIG_GLOBAL=/dev/null`, `log.showSignature=false`, `core.fsmonitor=false`) into `StopToolLimit` keeping findings, and fails closed to `not-proven` with a note if the commit count cannot be verified. `served-secrets` clears `Complete` (ADR 0087 decision 4) and maps Gitleaks gap paths from temporary filenames back to URL paths via `served.GapPath`.
   - `internal/zap` (`FuzzZAPStats`): removes `maxAlertsPerRule: 10`, adds the `traditional-json-plus` `zap-stats` job (`sections: ["statistics", "afstate"]`, `confidences: ["falsepositive"]`) and `zap-out.txt`, maps `stats.ascan.stopped > 0`, `Job ... terminated`, `Plan stopped after reaching maximum`, and jobs reaching their configured minute cap to `StopToolLimit` keeping findings (and marking CSRF forms not tested via `cutShort`), and maps `afPlanErrors` to `Problem`.
   - `internal/nuclei` (`FuzzNucleiStats`): enables `-stats -sj` (`nuclei-stats.txt`), maps `"from target list as found unresponsive"` to `StopTargetStopped`, `total > 0 && requests < total` to `StopToolLimit`, and missing final stats JSON to `Problem`.
   - `internal/schemathesis`: `Parse` preserves findings when `complete == false` so `runner/url.go` records `StopToolLimit` keeping findings, and calls `MarkComplete()` when `complete && skipped == 0 && tested == selected && selected > 0`.
   - `internal/wordlists`: `Count` returns the exact `bufio.Scanner` line count; `runner/url.go` records `StopToolLimit` when `attempted < wordlistCount` and calls `MarkComplete()` when `attempted >= wordlistCount && unanswered == 0`.
4. **Shared bounded streaming log parser (`internal/logparse`) & outcome-rule discipline (`TestOneOutcomeRule`)**:
   - Parsers never import `internal/report`, stream logs with bounded memory via `internal/logparse.ScanLines` (`bufio.Scanner` with a truncating `SplitFunc` and zero `errors.Is` on `io.EOF` / `bufio.ErrBufferFull`), sanitize paths via `logparse.CleanPath` (stripping ANSI/control chars and capping at 1024 runes), and `internal/runner` adds gaps via `report.GapsAt` + `f.AddGaps`, keeping `TestOneOutcomeRule` green without allowlist entries.

## Consequences

- Clean runs of Bandit, Trivy, Gitleaks, Gitleaks-history, Schemathesis (0 skipped), and ffuf (0 unanswered failures) now report `completeness: "complete"`, while parse failures and skipped files are named as typed `gaps` (`completeness: "gaps"`).
- Cut-short runs of ZAP, Nuclei, Schemathesis, ffuf, and Gitleaks-history now fail with typed `stop` (`tool-limit` or `target-stopped`, exit 4) while preserving partial findings instead of silently reporting `"ran"` or discarding findings.
- Five new fuzzers run on every CI build (`FuzzCheckovJSON`, `FuzzTrivyLog`, `FuzzGitleaksLog`, `FuzzNucleiStats`, `FuzzZAPStats`).
- Named rules not run (ZAP skipped/unstarted rules, Schemathesis skipped operations with reasons, Nuclei template load-failure count) and peak-based memory limits remain for ADR 0067 Build PRs 3 and 4.

## Alternatives considered

- **Leaving Trivy at `INFO` level**: rejected because Trivy `0.76.2` emits lockfile `Walk error` and `Analysis error` messages only at `DEBUG` level.
- **Using Gitleaks `-l trace` for exact scanned-file counts**: rejected under Threat Model T9 and ADR 0067 because Gitleaks `trace` logs unredacted secret values.
- **Running `git` on the host for the `gitleaks-history` commit-count backstop**: rejected under Threat Models T5 and T20 because host `git` reads untrusted `.git/config` (e.g. `log.showSignature` / `gpg.program` or `core.fsmonitor`) and follows symlinks inside `.git/`. Running `git -C /target rev-list --all --no-merges --count` inside the already-pulled Gitleaks container with `Network: "none"` and overridden config isolates untrusted repositories while tolerating small delete-only commit ratios (`total >= 50 && scanned*10 < total*8`, or `total > 0 && scanned == 0 && skippedCount == 0`).
