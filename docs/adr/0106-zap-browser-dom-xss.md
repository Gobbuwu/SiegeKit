# 0106. Opt-in `--zap-browser` for ZAP DOM XSS (rule 40026)

- Status: Accepted
- Date: 2026-12-17
- Serves: DoD 1.16 (opt-in ZAP browser flag for DOM XSS, rule 40026)
- Amends: [0006](0006-sandbox.md) (opt-in executable `/tmp` and larger `/dev/shm`), [0039](0039-known-answers-and-engine-parity.md) (`noexec` remains the default; explicit `exec` on `/tmp` only when `--zap-browser` is set), [0067](0067-checks-finish-or-say-so.md) (browser-mode `activeScan` minute budget and `notTested`), [0091](0091-recheck-tool-findings.md) (rule `40026` stays `tool`), [0103](0103-peak-limits-and-rules-not-run.md) (`notTested` omits DOM XSS only when `zap-active` ran with `--zap-browser` without skipping `40026`)

## Context

Since [ADR 0039](0039-known-answers-and-engine-parity.md), SiegeKit mounts both `/tmp` and `/dev/shm` `noexec` on both Docker and Podman and caps containers at 256 processes and 2,048 MiB for `zap-active`. Under those limits, ZAP 2.17.0's `webdriverlinux` add-on cannot execute its unpacked `geckodriver` binary from `/tmp/zap/webdriver/...`, so ZAP skips rule `40026` (`Cross Site Scripting (DOM Based)`) on every default run and records it as a `not-run` gap (ADR 0103). Before ADR 0039, Podman's default executable `/tmp` allowed headless Firefox to start, exhaust the 256-process limit, and cut `zap-active` short at ~944 requests.

`docs/definition-of-done-1.0.md` item 16 records the owner's decision (2026-11-22): keep the strict `noexec` / 256-process / 2,048 MiB sandbox by default, add an opt-in CLI flag to enable ZAP's browser for rule `40026`, prove the planted DOM XSS in SiegeKit's test app is found on both engines, list DOM XSS as not tested without the flag, prove the looser sandbox settings apply only with the flag, and re-measure Juice Shop's wall-clock and memory costs on current `main`.

## Decision

1. **CLI flag `--zap-browser` (`cmd/siegekit`):**
   - Local URL scans only. Refused with exit code 2 (`exitUsage`) on directory scans and when combined with `--deployed` (because `zap-active` is `localOnly` and `destructive`).
   - When selected, the scan plan explicitly states the relaxed container limits for `zap-active`: `with headless Firefox for DOM XSS (rule 40026; executable /tmp, 2048 processes, 6144 MiB memory)`.
2. **Scoped sandbox relaxation (`internal/sandbox`, `internal/runner`):**
   - Add `Spec.ExecTmp bool` (default `false`) and `Spec.ShmMiB int` (default `0`, meaning `64`) to `sandbox.Spec`.
   - `Spec.validate()` refuses `ExecTmp` whenever `TargetDir != ""`, `ScratchDir != ""`, `DataWritable == true`, or `Network == "egress"` (repository scans, scratch builds, and data updates can never mount executable `/tmp`), and refuses `ShmMiB < 0`, `ShmMiB > MemoryMiB`, or `TmpMiB + ShmMiB > MemoryMiB`.
   - When `ExecTmp` is `true`, `Spec.EngineArgs` writes `--tmpfs /tmp:rw,nosuid,nodev,exec,mode=1777,size=<tmp>m` with `exec` spelled out so Docker does not silently apply its default `noexec`; `/dev/shm` always stays `noexec` with explicit `mode=1777` (`--tmpfs /dev/shm:rw,nosuid,nodev,noexec,mode=1777,size=<shm>m`) so `crun 1.11+` under rootless Podman never inherits `0755` `root:root` permissions from an image rootfs and blocks non-root `shm_open()`.
   - `runner.runActive` applies the browser settings **solely when `opt.ZAPBrowser && m.ID == "zap-active"`**:
     - `ExecTmp: true`
     - `MemoryMiB: 6144` (`6 GiB`), sized above `1.5×` the measured Juice Shop peak (`3,601 MiB` on Docker arm64 with ZAP's default `threadPerHost = 4` concurrent headless Firefox instances alongside `-Xmx1024m`) so peaks stay below the 80% (`4,915.2 MiB`) gate bar (ADR 0067, ADR 0103)
     - `TmpMiB: 1024` (`1 GiB`) and `ShmMiB: 512` (`512 MiB`, `noexec`, `mode=1777`, preventing Firefox multi-process IPC `/dev/shm` exhaustion)
     - `PidsLimit: 2048` (`8×` default `256`, sized above `1.5×` the measured `~1,031`-thread Juice Shop peak so peaks stay below the 80% / `1,638` gate bar)
     - Scoped Firefox environment variables (`MOZ_ASSUME_USER_NS=0`, `MOZ_DISABLE_CONTENT_SANDBOX=1`, `MOZ_DISABLE_GMP_SANDBOX=1`, `MOZ_DISABLE_RDD_SANDBOX=1`, `MOZ_DISABLE_SOCKET_PROCESS_SANDBOX=1`, `MOZ_DISABLE_UTILITY_SANDBOX=1`, `MOZ_CRASHREPORTER_DISABLE=1`) in a fresh `spec.Env` copy: rootless Podman's seccomp allows `CLONE_NEWUSER` inside a `--cap-drop ALL --security-opt no-new-privileges` container, which causes Firefox's inner nested namespace/process sandboxes to crash child processes on startup; SiegeKit's outer OCI container sandbox (`target-only` relay network, `--read-only`, `--cap-drop ALL`, `no-new-privileges`, `noexec` `/dev/shm`, cgroup limits, zero repo/credential mounts) continues to isolate the entire container on both engines.
     - `Timeout: 60m` (within `maxTimeoutSeconds: 7200`), ZAP CLI args `-config rules.domxss.browserid=firefox-headless` before `-autorun`, and AF `activeScan` budgets `maxRuleDurationInMins: 15` and `maxScanDurationInMins: 45` (plumbed to `zapDurationLimitsFromConfig` in `applyActiveCompleteness`).
   - Every other plugin in the same `--zap-browser` scan (`zap`, `nuclei*`, `ffuf`, `schemathesis`) keeps `ExecTmp: false`, `ShmMiB: 0` (`64m`), `PidsLimit: 0` (`256`), its unchanged manifest `MemoryMiB`, and no `MOZ_*` environment variables.
3. **Honest `notTested` reporting (`internal/zap`, `internal/report`, `internal/runner`, `cmd/siegekit`):**
   - Export `report.DOMXSSNotTested` and extend `report.NotTested(urlChecks []string, domXSSTested bool) []string` to include `DOMXSSNotTested` unless `domXSSTested` is `true`.
   - `zap.Status.DOMXSSRan` is set positively from `zap-stats.json` only when `stats.ascan.started > 0`, `stats.ascan.40026.started > 0`, and `stats.ascan.40026.skipped` is absent/zero (avoiding false positives if `p.Gaps()` was truncated past `report.MaxGaps = 200` or `activeScan` never started).
   - `runner.RunURL` sets `report.Run.DOMXSSTested` (`json:"-"`) only when `opt.ZAPBrowser` is `true`, `zap-active` finished with status `ran` and no stop, and `DOMXSSRan` is `true` (returning `false` if `zap-out.txt` is unread or `afPlanErrors` is non-empty). `writeReports` passes `run.DOMXSSTested` to `report.NotTested`, and `store.Compare` routes any prior `zap-active` rule `40026` finding to `NotRechecked` (never `Fixed`) whenever `!cur.DOMXSSTested`, so combining `--zap-browser` with `--profile quick`, `--skip zap-active`, a stopped run, or a skipped rule `40026` continues to list DOM XSS as not tested and never falsely marks an unfixed DOM XSS finding fixed.
4. **Verdict handling (`internal/sarif`):**
   - Rule `40026` remains outside `sarif.evidenceRules` (verdict `tool`), because DOM XSS executes in ZAP's headless browser DOM rather than appearing in raw HTTP response bytes, so Go's HTTP re-checker (ADR 0091) cannot confirm or refute it.
5. **Planted DOM XSS fixture and live Juice Shop gate measurement:**
   - `vulnApp` gains a static client-side `/dom` route linked from `/` (`<a href="/dom?note=hello">Notes</a>`, zero server-side reflection so reflected XSS `40012` never fires on `/dom`), exercised by `TestZAPBrowserFindsPlantedDOMXSS` on both Docker and rootless Podman across `amd64` and `arm64`, alongside `TestExecTmpOnEveryEngine` in `internal/sandbox`.
   - `.github/workflows/gate.yml` adds `zap-browser-juice-shop` (`testdata/known-answers/juice-shop-zap-browser.json`) across Docker and rootless Podman on `amd64` and `arm64`, asserting rule `40026` is not skipped, `40026` is omitted from `notTested`, and memory/process peaks stay within 80% of 6 GiB / 2,048 processes.

## Evidence

| Claim | Backed by |
|---|---|
| Looser sandbox (`exec` `/tmp`, `512m` `noexec` `/dev/shm`, `2048` pids, `6144 MiB`, scoped `MOZ_*` env) applies only to `zap-active` with `--zap-browser` | `TestSpecRejections`, `TestEngineArgsExecTmpAndShm`, `TestExecTmpOnEveryEngine` (`internal/sandbox`); `TestRunURLZAPBrowserSandboxIsolation` (`internal/runner`); `TestScanURLZAPBrowser` (`cmd/siegekit`) |
| Without `--zap-browser` (or when `zap-active` did not run / skipped `40026`), reports list DOM XSS as not tested | `TestNotTestedDOMXSS` (`internal/report`); `TestScanURLZAPBrowser`, `all-checks.golden` (`cmd/siegekit`) |
| Planted DOM XSS (`40026 /dom`) is found on Docker and rootless Podman (`amd64` and `arm64`) | `TestZAPBrowserFindsPlantedDOMXSS` in CI (`pending PR #146 run`) |
| Re-measured Juice Shop `--zap-browser` wall time and memory/process peaks on current `main` | `zap-browser-juice-shop` gate job (`pending PR #146 run`) |

## Consequences

- Default scans retain strict `noexec` `/tmp` and `/dev/shm`, `256` processes, and `2,048 MiB` for `zap-active`, with DOM XSS explicitly listed in `notTested` and `gaps`.
- Users who opt in locally with `--zap-browser` gain DOM XSS testing (rule `40026`) on both Docker and Podman (`amd64` and `arm64`) at higher memory (6 GiB), process (2,048), and wall-time cost scoped strictly to `zap-active`.
- Because `ExecTmp` is refused whenever `TargetDir != ""`, `ScratchDir != ""`, `DataWritable`, or `Network == "egress"`, repository scans and database updates cannot inherit executable `/tmp`.
- Firefox's inner nested Linux process sandboxes are disabled via `MOZ_*` environment variables strictly inside `zap-active` when `--zap-browser` is set; containment relies on SiegeKit's outer OCI container sandbox (`target-only` relay, `--read-only`, `--cap-drop ALL`, `no-new-privileges`, `noexec` `/dev/shm`, cgroup caps).

## Alternatives considered

- **Enable Firefox by default in `zap-active`:** Rejected (owner decision 2026-11-22) because it triples `zap-active`'s memory limit to 6 GiB, raises its process limit to 2,048, relaxes `/tmp` to `exec`, and adds ~15 minutes on large SPAs like Juice Shop.
- **Mount `/dev/shm` `exec` as well as `/tmp`:** Rejected because Firefox IPC in `/dev/shm` needs writable shared memory (`512 MiB`), not execution; keeping `/dev/shm` `noexec` minimizes sandbox relaxation (`TestExecTmpOnEveryEngine`).
- **Separate `zap-dom-xss` plugin ID instead of `--zap-browser`:** Rejected because `DoD 1.16` specifies an opt-in browser flag for `zap-active`'s rule `40026`, avoiding duplicate ZAP crawls and keeping plugin manifests minimal.
