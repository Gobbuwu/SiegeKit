# 0099. Syft SBOM and Grype vulnerability scanner built-in plugins

- Status: Accepted
- Date: 2026-12-11
- Serves: DoD 1.8, DoD 5: Supply chain
- Amends: [0007](0007-findings-format.md) (`sbom.cdx.json` output alongside repo scan reports), [0014](0014-offline-tool-data.md) (offline Grype DB update with `GRYPE_DB_VALIDATE_AGE=false` and `3072` MiB memory/`1536` MiB `/tmp`), [0039](0039-known-answers-and-engine-parity.md) (`mode=1777` on `--tmpfs /tmp` so `FROM scratch` images grant UID `65532` write access to `/tmp`), [0080](0080-self-scan-test-targets.md) (self-scan requires all four `sca` checks and validates `sbom.cdx.json`), [0083](0083-advisory-aliases.md) (Grype promotes sorted `CVE-...` aliases to primary `RuleID`)

## Context

SiegeKit's M2.8 milestone (DoD 1.8, DoD 5: Supply chain) completes repository dependency and SBOM coverage by adding Anchore's **Syft** (CycloneDX SBOM generator) and **Grype** (dependency vulnerability scanner) alongside Trivy and OSV-Scanner.

Five tool-specific constraints govern how Syft and Grype run inside SiegeKit's offline, sandboxed architecture:

1. **Independent execution (`--only grype` and `--only syft`).** Rather than coupling `grype` to a prior `syft` run's output file, `syft` and `grype` run as independent built-in plugins in the `sca` family (`syft scan dir:{target}` and `grype dir:{target}`), so `--only grype`, `--only syft`, `--skip syft`, and `--skip grype` all work standalone without hidden ordering dependencies.
2. **SBOM output handling (`sbom.cdx.json`).** Syft inventories packages rather than reporting security vulnerabilities, so it returns 0 findings, sets a deterministic package count summary in `plugins[].result`, and writes a sanitized CycloneDX JSON SBOM to `sbom.cdx.json` (mode `0600`, `O_NOFOLLOW`) inside `--report-dir` on repository scans only (`report.Run.SBOM []byte` with `json:"-"` so `report.json` and `internal/store` stay compact, while `Run.Hide` redacts any secrets automatically). Container mount prefixes (`/target`, `file:///target`) are stripped from `metadata.properties`, `metadata.component.name`, `components[].name` (preserving literal package names without a leading `/`), `syft:*` properties, and `components[].evidence.occurrences[].location` before saving, and JSON re-encoding uses `SetEscapeHTML(false)` behind a `MaxSize`-capped writer so PURLs/version ranges are preserved without HTML-escape amplification.
3. **Offline Grype database lifecycle and `/tmp` headroom (ADR 0014).** Grype's offline vulnerability database (`grype db update`) unpacks to ~1,030 MiB peak in `/tmp` before finalizing under `GRYPE_DB_CACHE_DIR=/data/grype`. Because `runner.Update` sizes `/tmp` to `MemoryMiB / 2`, setting `resources.memoryMiB: 3072` gives `TmpMiB = 1536` MiB. Furthermore, Grype refuses offline scans when its DB is older than 5 days unless `GRYPE_DB_VALIDATE_AGE=false` is set — which is mandatory so ADR 0014's warn-and-scan stale-DB policy works identically to Trivy and OSV-Scanner.
4. **Alias deduplication and T7 linear parsing (ADR 0083).** Grype reports primary `vulnerability.id` alongside `relatedVulnerabilities[].id` and `vulnerability.advisories[].id`, and represents CWEs as objects (`[{"cwe": "CWE-79"}]`) rather than bare strings. Promoting the lexicographically smallest valid `CVE-...` across all IDs to primary `RuleID` keeps `findings.Dedupe` aligned with Trivy and OSV-Scanner without shifting any existing 20-repo known answers. Both `internal/syft` and `internal/grype` enforce `MaxSize`, single-object `json.Unmarshal`, `PATH_MAX` (4,096) location caps, O(1) UTF-8 field clipping, bounded component recursion depth, and linear-time set deduplication.
5. **Version check, telemetry suppression, and `FROM scratch` `/tmp` permissions (ADR 0039).** Both images check for upstream updates by default unless `SYFT_CHECK_FOR_APP_UPDATE=false` and `GRYPE_CHECK_FOR_APP_UPDATE=false` (`GRYPE_DB_AUTO_UPDATE=false`) are set in `run.env`. Because `anchore/grype` and `anchore/syft` are built `FROM scratch` without a `1777` `/tmp` directory in the image layer, both `runc` (Docker) and `crun` (Podman) mount `--tmpfs /tmp` as `0755 root:root` unless `mode=1777` is set, causing `grype db update` to fail with `permission denied` as UID `65532` (measured in CI run `48697119697`). Adding `mode=1777` to `--tmpfs /tmp` preserves `nosuid,nodev,noexec`, `--read-only`, and `--cap-drop ALL` while restoring standard POSIX `/tmp` semantics across all engines.

## Decision

1. **Syft built-in plugin (`plugins/syft/plugin.json`):**
   - Pin `docker.io/anchore/syft@sha256:e97e20b6e6d1699c60296b66ab337941724f9bd06ac279d893eda89601fc4b2a` (`v1.57.2`, Apache-2.0, multi-arch `linux/amd64` and `linux/arm64`).
   - `family: "sca"`, `mode: "passive"`, `destructive: false`, `targets: ["repo"]`, `network: "none"`, `resources.memoryMiB: 2048`.
   - `run.env: {"SYFT_CHECK_FOR_APP_UPDATE": "false"}`, `run.args: ["scan", "dir:{target}", "-q", "-o", "cyclonedx-json={outdir}/sbom.cdx.json"]`, `output: {"format": "json", "parser": "syft-cdx-json", "file": "sbom.cdx.json"}` (no `repoIgnores`, matching `trivy`, because containers run in `/tmp` without `run.inRepoRoot`).
   - `internal/syft` (`syft-cdx-json`) validates `bomFormat == "CycloneDX"` and a bounded `specVersion`, enforces JSON depth cap 32 across the entire document, strips `/target` and `file:///target` mount paths, re-encodes with `SetEscapeHTML(false)` capped at `MaxSize`, records `CycloneDX <specVersion> SBOM: <N> package(s)` in `plugins[].result`, stores sanitized JSON in `report.Run.SBOM`, and returns 0 findings. Stopped `syft` runs record the typed stop without reading partial SBOM output. `cmd/siegekit/scan.go:writeReports` writes `sbom.cdx.json` (mode `0600`, `O_NOFOLLOW`) whenever `len(run.SBOM) > 0`.
2. **Grype built-in plugin (`plugins/grype/plugin.json`):**
   - Pin `docker.io/anchore/grype@sha256:661583704a253c0448ed63998b5ea2cd9d5a76ee71eedc4aed439b8ce3e93a1c` (`v0.122.1`, Apache-2.0, multi-arch `linux/amd64` and `linux/arm64`).
   - `family: "sca"`, `mode: "passive"`, `destructive: false`, `targets: ["repo"]`, `network: "none"`, `resources.memoryMiB: 3072` (`TmpMiB = 1536` during DB updates).
   - `run.env: {"GRYPE_CHECK_FOR_APP_UPDATE": "false", "GRYPE_DB_AUTO_UPDATE": "false", "GRYPE_DB_CACHE_DIR": "/data/grype", "GRYPE_DB_VALIDATE_AGE": "false"}`.
   - `data: {"mount": "/data/grype", "updateArgs": ["db", "update"], "maxAgeDays": 7}`.
   - `run.args: ["dir:{target}", "--by-cve", "-q", "-o", "json", "--file", "{outdir}/grype.json"]`, `output: {"format": "json", "parser": "grype-json", "file": "grype.json"}` (no `repoIgnores`, matching `trivy`).
   - `internal/grype` (`grype-json`) parses `matches[]`, normalizes leading-slash `dir:/target` artifact locations (`"/requirements.txt"` -> `"requirements.txt"`) so deduplication aligns with Trivy and OSV-Scanner, promotes the lexicographically smallest valid `CVE-...` across `vulnerability.id`, `relatedVulnerabilities[].id`, and `vulnerability.advisories[].id` to primary `RuleID`, extracts object-formatted `cwes[].cwe`, UTF-8-bounded sorted fixed versions, and safe HTTPS `HelpURI`, sets `Verdict: findings.Tool`, and enforces all T7 linear-time/size invariants.
3. **Sandbox `/tmp` parity (`internal/sandbox/sandbox.go`):**
   - Pass `mode=1777` on `--tmpfs /tmp:rw,nosuid,nodev,noexec,mode=1777,size=<N>m` (amending ADR 0039) so `FROM scratch` images grant non-root UID `65532` write access to `/tmp` on both Docker and Podman.
4. **CI, self-scan, and documentation:**
   - Add `FuzzSyft` and `FuzzGrype` to `.github/workflows/ci.yml`.
   - Require `trivy`, `osv-scanner`, `syft`, and `grype` to report `status == "ran"` in `.github/self-scan.sh` (`deps` and `fixtures`), and verify `sbom.cdx.json` is non-empty valid CycloneDX JSON.
   - Update `docs/agents.md` (`sbom.cdx.json` and `syft` `plugins[].result`), `docs/threat-model.md` (`T7`, `T9`, `T19`, `T33`), `THIRD_PARTY.md`, `docs/coverage.md`, and `docs/milestones/M2.md`.

## Evidence

| Claim | Backed by |
| --- | --- |
| `syft.Parse` validates CycloneDX JSON, strips `/target` paths (depth-bounded), formats deterministic summary, preserves `<>&` under `MaxSize` cap, rejects malformed/oversize/non-CycloneDX input, and preserves T7 invariants | `internal/syft/syft_test.go` (`TestParse`, `TestParseEmpty`, `TestRejects`, `TestDepthBounded`, `TestNoHTMLEscapingAndEncodedSizeCap`, `TestSanitizeExtendedPaths`, `FuzzSyft`), `internal/runner/runner_test.go` (`TestRunSyftSBOM`), and `TestHideEveryField` (`internal/report`). |
| `grype.ToFindings` normalizes `dir:/target` locations, promotes sorted `CVE-...` to primary `RuleID`, parses object `cwes[].cwe`, validates/sorts/caps `Aliases`, maps severities/bounded fixed versions/HTTPS `HelpURI`, enforces linear time on adversarial inputs, and sets `findings.Tool` | `internal/grype/grype_test.go` (`TestToFindings`, `TestNothingFound`, `TestRejects`, `TestAliases`, `TestLocationNormalization`, `TestAmplificationBounded`, `TestRecordedGolden`, `FuzzGrype`), `internal/runner/data_test.go` (`TestUpdateGrype`), `TestEveryFindingHasAVerdict`, `TestOneOutcomeRule`, and `TestRecordedToolOutput/grype`. |
| Live container version checks, waiter counters, planted vulnerable lockfile detection, SBOM file creation, self-scan, and 20-repo 4-leg gate parity | Verified in PR #139 CI run [48699434465](https://github.com/Gobbuwu/SiegeKit/actions/runs/48699434465) (all 4 Linux legs: `ubuntu-latest` + `ubuntu-24.04-arm`, rootless Podman + rootful Docker — `TestPinnedImageVersions`, `TestContainerWaiterInEveryImage`, `TestBuiltinPluginsFindPlantedIssues`, `self-scan` with all 4 SCA plugins + `sbom.cdx.json`, `FuzzSyft`, `FuzzGrype`, `Staticcheck`, `Dead code`, `Vulnerability check`, `OSV-Scanner`) and `Real-repo gate` run [48699434432](https://github.com/Gobbuwu/SiegeKit/actions/runs/48699434432) (`132/132` green, 100% 4-leg parity across all 80 repo jobs: `syft` `0` findings on all 20 repos, `grype` `2,159` findings across 14 repos and `0` across 6 repos, `0` changes to existing checks). |

## Consequences

- Every repository scan produces a sanitized CycloneDX SBOM (`sbom.cdx.json`, mode `0600`) in `--report-dir` and checks dependencies against Trivy, OSV-Scanner, and Grype offline with cross-tool CVE deduplication.
- `siegekit update` downloads Grype's offline vulnerability DB alongside Trivy and OSV-Scanner.
- Existing 20-repo known answers for all prior checks remain unchanged.

## Alternatives considered

- **Piping `syft`'s SBOM into `grype`:** would break standalone `--only grype` scans and add cross-plugin ordering/artifact coupling in `runner.Run`. Rejected in favor of independent `dir:{target}` execution.
- **Embedding the full CycloneDX SBOM inside `report.json`:** would bloat `report.json` and saved run history (`internal/store`) by megabytes on large monorepos. Rejected in favor of writing `sbom.cdx.json` beside `report.json` (like `ledger.json`, ADR 0094).
- **Leaving `GRYPE_DB_VALIDATE_AGE` at its default (`true`):** breaks offline scans after 5 days, contradicting ADR 0014's warn-and-scan design. Rejected.
