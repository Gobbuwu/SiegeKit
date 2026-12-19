# 0100. Opengrep built-in plugin and detected language reporting

- Status: Accepted
- Date: 2026-12-11
- Serves: DoD 1.9, DoD 3 (static LLM05)
- Amends: [0009](0009-honest-results.md) (reports languages detected versus languages analyzed on repository scans), [0024](0024-pinned-file-downloads.md) (optional `file` name on `kind: "binary"` artifacts for platform-suffixed downloads), [0033](0033-mobile-app-targets.md) (Decision 4: runs `mobsfscan` pure-LGPL Semgrep rules directly in Opengrep with no second engine)

## Context

SiegeKit's M2.9 milestone (`DoD 1.9`) adds static application security testing (SAST) for JavaScript and TypeScript alongside `bandit` (Python) and `gosec` (Go), resolves `ADR 0033` Decision 4 (whether Opengrep can run `mobsfscan`'s pure-LGPL Semgrep rules for Android and iOS source code without shipping a second Semgrep engine), delivers static `LLM05` improper-output-handling detection (`DoD 3`), and fulfills `ADR 0009` Decision 2 by reporting detected repository languages versus languages with a code analyzer that ran.

Five design constraints govern this plugin:

1. **License separation (`opengrep` vs `opengrep-community`).** Opengrep itself (`v2.1.0`) is `LGPL-2.1` and ships as a statically linked Alpine OCaml ELF binary with zero runtime Python or dynamic library dependencies (`ET_EXEC`, no `PT_INTERP`, verified via ELF header inspection). By contrast, `opengrep-rules` carries a `LGPL-2.1` + Commons Clause restriction that requires dedicated user acceptance and must never be downloaded silently under `--yes`. Splitting the base `opengrep` plugin (SiegeKit's own Apache-2.0 JS/TS + `LLM05` rules plus `mobsfscan` `1.2.0`'s 75 pure-`LGPL-3.0-or-later` Semgrep YAML rules) from an opt-in `opengrep-community` plugin (next PR) keeps default CI and `--yes` scans free of Commons Clause restrictions.
2. **Multi-arch binary naming (`Artifact.File`, amending ADR 0024).** Upstream Opengrep publishes Linux release binaries under architecture-suffixed filenames (`opengrep_linux_x86` for `linux/amd64` and `opengrep_linux_aarch64` for `linux/arm64`), whereas a manifest's `run.args` is platform-independent (`/siegekit/files/opengrep/opengrep`). Adding an optional `file` field (`reOutFile`, allowed only on `kind: "binary"` artifacts) lets `files.Fetch` unpack the binary under a stable executable name inside its mount without a wrapper script or platform-branched `run.args`.
3. **Offline sandbox compatibility (`--no-git-ignore`, `inRepoRoot`, SARIF `defaultConfiguration.level`).**
   - `sandbox.RelayImage` (`alpine`) does not include `git`, and `Opengrep v2.1.0` (`Scan_CLI.ml`) invokes git discovery by default unless `--no-git-ignore` is passed (`force_novcs_project = true`). Passing `--no-git-ignore` with explicit `--exclude` flags matching `checks.SkipDir` (`.git`, `node_modules`, `vendor`, `.venv`, `venv`) avoids shelling out to `git`, scans untracked working-tree files consistently with `bandit`/`gosec`/`gitleaks`, and still honors `.semgrepignore` via `run.inRepoRoot: true` (verified in `src/targeting/Semgrepignore.ml` and CI `48730158441`, which showed Opengrep `v2.1.0` reads `.semgrepignore` rather than `.opengrepignore`). Passing `--no-rewrite-rule-ids` keeps rule IDs stable without prepending container mount paths (`/siegekit/input/`, `/siegekit/files/mobsfscan/mobsfscan-1.2.0/...`).
   - `Opengrep v2.1.0` (`Sarif_output.ml`) writes rule severities on `reportingDescriptor.defaultConfiguration.level` (`"error"`, `"warning"`, `"note"`) and omits `result.level` per SARIF 2.1.0 §3.27.10. Adding `defaultConfiguration.level` fallback to `internal/sarif` keeps `output.parser: "sarif"` standard without adding a bespoke parser.
   - `Opengrep v2.1.0` emits `nosemgrep` / `noopengrep` suppressions directly in `--sarif-output` (`suppressions: [{"kind": "inSource"}]`), which `internal/sarif` already counts in `PluginResult.Suppressed`. Therefore `repoIgnores` declares `files: [".semgrepignore"]` and leaves `marker` empty to avoid double-counting inline suppressions.
4. **Mobile source rules (`ADR 0033` Decision 4).** `mobsfscan` `1.2.0` (`LGPL-3.0-or-later`) contains 75 pure Semgrep YAML files under `mobsfscan-1.2.0/mobsfscan/rules/semgrep/` (Java, Kotlin, Swift, Objective-C, `AndroidManifest.xml`, `Info.plist`). Mounting that pinned archive read-only at `/siegekit/files/mobsfscan` and passing its `semgrep/` rule directory to `--config` runs Android and iOS mobile source checks inside Opengrep with no second Semgrep image.
5. **Detected vs analyzed languages (`ADR 0009` Decision 2).** Repository scans walk the target once using `checks.DetectLanguages` (sharing `checks.walkTree` limits and `SkipDir`), intersect detected languages with SAST plugins whose status is `ran`, and record `languages: {detected, analyzed, unanalyzed}` in `report.json`, HTML reports, and terminal output so unanalyzed languages are always explicit.

## Decision

1. **Manifest & file unpack (`internal/manifest`, `schemas/plugin-manifest.schema.json`, `internal/files`):**
   - Add optional `Artifact.File` (`json:"file,omitempty"`, matching `reOutFile`, allowed only when `kind == "binary"`). When set, `files.Fetch` passes `a.File` to `files.Unpack` instead of `u.Path`.
2. **SARIF severity compliance (`internal/sarif`):**
   - Decode `Rule.DefaultConfiguration.Level` and fall back to it in `severity` when `Result.Level` is empty (before SARIF's `"warning"` default).
3. **SiegeKit Apache-2.0 rules (`internal/opengrep`):**
   - Embed Apache-2.0 Semgrep/Opengrep YAML rules (`internal/opengrep/rules.yaml`) covering high-signal JS/TS vulnerabilities (dynamic code execution, OS command injection, DOM XSS, SQL query string concatenation/template injection, unverified `jwt.decode`, path traversal) and `LLM05` improper output handling (LLM completion output passed to `eval`/`Function`, `child_process`, SQL query execution, or `innerHTML`/`dangerouslySetInnerHTML`).
   - Materialize `siegekit.yaml` into a per-run `0755` `InputDir` (`0644` file, mounted read-only at `/siegekit/input`) when running `opengrep`.
4. **Built-in `opengrep` plugin (`plugins/opengrep/plugin.json`):**
   - Pin `sandbox.RelayImage` (`alpine`), `opengrep` `v2.1.0` static Linux binaries (`linux/amd64` and `linux/arm64`, `file: "opengrep"`, `mount: "/siegekit/files/opengrep"`), and `mobsfscan` `1.2.0` (`mount: "/siegekit/files/mobsfscan"`).
   - `family: "sast"`, `mode: "passive"`, `destructive: false`, `targets: ["repo"]`, `network: "none"`, `resources: {cpus: 2, memoryMiB: 2048, timeoutSeconds: 900, maxTimeoutSeconds: 3600}`, `run.inRepoRoot: true`.
   - `appliesTo`: `*.js`, `*.jsx`, `*.mjs`, `*.cjs`, `*.ts`, `*.tsx`, `*.mts`, `*.cts`, `*.java`, `*.kt`, `*.swift`, `*.m`, `AndroidManifest.xml`, `Info.plist`.
   - `repoIgnores`: `files: [".semgrepignore"]` (no `marker`, because Opengrep SARIF reports `suppressions` directly).
5. **Detected language reporting (`internal/checks`, `internal/report`, `internal/runner`, `cmd/siegekit`, `docs/agents.md`):**
   - Add `checks.DetectLanguages` and `report.Run.Languages` (`detected`, `analyzed`, `unanalyzed`), displayed in terminal output and HTML (`What was tested`) and documented in `docs/agents.md`.

## Evidence

| Claim | Backed by |
| --- | --- |
| `Artifact.File` validates binary-only plain filenames and unpacks multi-arch binaries to a fixed name | `internal/manifest/manifest_test.go`, `internal/files/files_test.go`, `schemas/plugin-manifest.schema.json`. |
| SARIF `defaultConfiguration.level` maps `error`/`warning`/`note` to `High`/`Medium`/`Low` and counts `inSource` suppressions | `internal/sarif/sarif_test.go`. |
| Detected vs analyzed language reporting accurately separates ran SAST analyzers from skipped/unanalyzed languages across JSON, HTML, terminal, and redaction | `internal/checks/languages_test.go`, `internal/report/report_test.go`, `internal/report/hideall_test.go`, `docs/embed_test.go`, `internal/runner/runner_test.go`. |
| Live Opengrep `v2.1.0` + `mobsfscan` `1.2.0` container execution, version check, planted JS/TS + `LLM05` + mobile issues, `.semgrepignore` + `nosemgrep` suppression handling, self-scan, and 20-repo 4-leg gate parity | Verified in PR #140 (`TestPinnedImageVersions` and `TestBuiltinPluginsFindPlantedIssues` across `ubuntu-latest` + `ubuntu-24.04-arm`, rootless Podman + rootful Docker; `Real-repo gate` run [48730158424](https://github.com/Gobbuwu/SiegeKit/actions/runs/48730158424) harvested `28` `opengrep` findings across `6` repos, `0` across `4` repos, `skipped` `no-files` across `10` repos, with `0` changes to existing checks; full `5/5` CI + `132/132` gate verified on final commit). |

## Consequences

- JavaScript, TypeScript, `LLM05` sinks, and Android/iOS mobile source code are analyzed offline inside `--network none` with no second Semgrep engine (`ADR 0033` Decision 4 resolved).
- Every repository scan states which languages were detected, which had a code analyzer that ran, and which did not (`ADR 0009` Decision 2).
- `opengrep-rules` (Commons Clause) remains absent from default scans and will be added separately behind explicit non-`--yes` license acceptance (`opengrep-community`).

## Alternatives considered

- **Running `mobsfscan` in a separate Python + Semgrep container image:** duplicates a ~150 MiB SAST engine and adds Python/Semgrep packaging maintenance. Rejected because Opengrep `v2.1.0` runs `mobsfscan`'s pure-LGPL Semgrep YAML rules directly.
- **Bundling `opengrep-rules` into the default `opengrep` plugin:** would either break `--yes` CI workflows or silently accept Commons Clause terms. Rejected in favor of splitting `opengrep-community` into its own opt-in plugin.
- **Writing a shell wrapper script to dispatch `opengrep_linux_x86` vs `opengrep_linux_aarch64`:** adds shell indirection (`T1`) when a 5-line `Artifact.File` field solves multi-arch binary naming cleanly for all future binary plugins.
