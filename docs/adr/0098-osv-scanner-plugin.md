# 0098. OSV-Scanner built-in plugin

- Status: Accepted
- Date: 2026-12-10
- Serves: DoD 1.8, DoD 5: Supply chain
- Amends: [0014](0014-offline-tool-data.md) (offline OSV database update and readable permissions), [0080](0080-self-scan-test-targets.md) (self-scan uses `--only sca` / `--skip sca`), [0083](0083-advisory-aliases.md) (OSV-Scanner promotes CVE aliases to primary `RuleID`)

## Context

SiegeKit's M2.8 goal (DoD 1.8) adds OSV-Scanner as a built-in repository dependency scanner alongside Trivy so lockfiles are checked against Google's OSV advisory database as well as Aqua's Trivy database.

Four tool-specific constraints shape how OSV-Scanner fits into SiegeKit's offline, sandboxed architecture:

1. **Offline database download scope.** By default, `osv-scanner --offline` queries a local cache populated lazily per ecosystem. Downloading every OSV ecosystem (including OS/distro and GIT feeds) exceeds gigabytes, while SiegeKit scans source repositories (`targets: ["repo"]`) in M2. Meanwhile, `osv-scanner v2.7.1` includes the built-in `osv/osvscannerjson` lockfile extractor, which reads `osv-scanner-custom.json` and accepts `--local-db-path`.
2. **Offline extractor failures for non-downloaded ecosystems.** When scanning offline with a subset of ecosystem databases, `osv-scalibr` returns an error (exit `127`) if a repository contains an SBOM, Conan lockfile, or OS package database whose ecosystem zip is absent from `--local-db-path`.
3. **Directory permissions inside `{data}`.** `osv-scalibr` creates its database subdirectory (`osv-scalibr/`) with mode `0750`, which can block read-only scan containers running as a different non-root user.
4. **Deduplication with Trivy and alias stability (ADR 0083).** OSV-Scanner often lists `GHSA-...`, `PYSEC-...`, `GO-...`, or `RUSTSEC-...` first in `groups[].ids` while carrying the `CVE-...` in `groups[].aliases`. Trivy promotes `CVE-...` to primary `RuleID` and moves vendor IDs to `Aliases`. Because `findings.Dedupe` keys advisory findings on `(URI, StartLine, "advisory:"+RuleID)`, promoting `CVE-...` in `internal/osv` keeps Trivy's fingerprints and 20-repo known answers invariant while merging duplicate advisories reported by both scanners.

## Decision

1. **Built-in plugin manifest (`plugins/osv-scanner/plugin.json`):**
   - Pin `ghcr.io/google/osv-scanner@sha256:a70ffffc2bfd33482953e5d6b64c6fcdb30239717a07b0f0d3ab2859ce3e4cde` (`v2.7.1`, Apache-2.0, multi-arch `linux/amd64` and `linux/arm64`, published 2026-11-09).
   - `family: "sca"`, `mode: "passive"`, `destructive: false`, `targets: ["repo"]`, `network: "none"`, `findingsExitCodes: [1]`, `repoIgnores: {"files": ["osv-scanner.toml"]}`.
   - Pass `--recursive --no-resolve --offline --local-db-path {data} --no-call-analysis=all --allow-no-lockfiles` plus `--x-disable-plugins` for `directory`, `sbom`, `cpp/conanlock`, `os/apk`, and `os/dpkg` so offline scans recursively inspect subdirectory lockfiles without network transitive resolution or invoking `go` on a read-only rootfs, exit `0` with an empty report on lockfile-less repositories, and do not fail on ecosystems deferred to M3.
2. **Offline database update (`internal/runner/data.go`):**
   - When updating `osv-scanner`, `updateOne` writes a read-only `osv-scanner-custom.json` inside `sandbox.Spec.InputDir` (`/siegekit/input`) listing synthetic stub packages (`siegekit-offline-db-stub@0.0.0`) for the 15 verified HTTP-200 source/lockfile ecosystems (~301 MiB total): `CRAN`, `GitHub Actions`, `Go`, `Hackage`, `Hex`, `Maven`, `NuGet`, `OSS-Fuzz`, `Packagist`, `Pub`, `PyPI`, `RubyGems`, `SwiftURL`, `crates.io`, and `npm` (excluding `ConanCenter`, which has no offline zip, and deferring OS/distro/GIT feeds to M3).
   - Forward `m.Run.Env` into `sandbox.Spec.Env` during updates.
   - Because `osv-scalibr` creates subdirectories mode `0750` and rootless engines (Podman) map container UIDs to subordinate host UIDs (preventing host-side `chmod` or `os.RemoveAll`), `sandbox.withWaiter` passes `--open-data=<DataMount>` to `siegekit-waiter` on writable plugin data updates (`s.DataWritable && s.Entrypoint == ""`). After reaping the tool inside the container's user namespace, `siegekit-waiter` opens `<DataMount>` with `os.OpenRoot` (`gosec G122` symlink-escape protection), walks it with `fs.WalkDir` (skipping `"."` and symlinks), and sets subdirectories to `0777` and regular files to `0644` inside the `0700` host data root (mounted `,readonly` in scans). Permission errors are recorded in `Status.OpenDataError` (separate from cgroup counter `Errors`, so they fail the update without being misreported as `StopCountersUnread`). If an update is killed or interrupted before `--open-data` runs, `removeDataTree` falls back to a network-less `OpenDataOnly` container running `siegekit-waiter --open-data-only=<DataMount>` so leftover subuid directories can always be removed.
3. **JSON parser (`internal/osv`, `output.parser: "osv-json"`):**
   - Enforce `MaxSize`, single top-level JSON object with required `"results"` field, and no trailing tokens (threat model T7).
   - Emit one finding per `groups` entry (falling back to one per `vulnerabilities` entry when `groups` is absent), setting `Verdict: findings.Tool`, `StartLine: 1`, and relative URI via `sarif.RelURI`.
   - Promote any valid `CVE-...` across the group's IDs and aliases to primary `RuleID`, placing the remaining validated, deduplicated, sorted IDs (up to `findings.MaxAliases`) in `Aliases`.
   - Map `max_severity` CVSS score (`>=9` Critical, `>=7` High, `>=4` Medium, `>0` Low) falling back to `database_specific.severity` (`MODERATE` -> Medium), else `Info`; extract validated `CWEs`, fixed versions, HTTPS `HelpURI` (preferring `ADVISORY` references), and append `trivy.DevNote` when `dependency_groups` is non-empty and dev-only.
   - Add `FuzzOSV` to `.github/workflows/ci.yml`.
4. **Self-scan update (`.github/self-scan.sh`):**
   - Switch `deps`, `code`, and `fixtures` from `--only trivy` / `--skip trivy` to `--only sca` / `--skip sca` and require both `trivy` and `osv-scanner` to report `status == "ran"` in `deps` and `fixtures`.
5. **Go 1.27.5 security patch (ADR 0008 vulnerability exception):**
   - Bump `GO_VERSION` in `.github/workflows/ci.yml` and `.github/workflows/gate.yml` and `waiterbin.GoVersion` from `1.27.4` to `1.27.5` (with regenerated `waiterbin/bin/*`) to resolve `GO-2026-7037`..`GO-2026-7049` published to `vuln.go.dev` on 2026-12-10, and enforce workflow/`waiterbin.GoVersion` alignment in `docs/workflows_test.go`.

## Evidence

| Claim | Backed by |
| --- | --- |
| `osv.ToFindings` promotes `CVE-...` to primary `RuleID`, validates/sorts/caps `Aliases`, maps CVSS & string severities, extracts CWEs/fixed versions/HTTPS HelpURIs, appends `trivy.DevNote` for dev-only groups, rejects malformed/oversize/trailing input, and sets `findings.Tool` | `TestToFindings`, `TestNothingFound`, `TestRejects`, `TestAliases`, `FuzzOSV` (`internal/osv/osv_test.go`), `TestEveryFindingHasAVerdict` (`internal/findings`), and `TestRecordedToolOutput/osv-scanner` (`internal/runner/golden_test.go`). |
| Offline update writes only the 15 source/lockfile ecosystems via `InputDir`, forwards `Run.Env`, and `siegekit-waiter --open-data` opens container-created subdirectories/files inside the container userns while skipping symlinks | `TestUpdateOSVScanner` (`internal/runner/data_test.go`), `TestWithWaiter` (`internal/sandbox/waiter_test.go`), `TestOpenDataTree` (`internal/waiter/waiter_test.go`), and `TestEmbeddedMatchesSource` (`internal/waiterbin`). |
| Live container version check, waiter counters, planted vulnerable lockfile detection, self-scan, and 20-repo 4-leg gate parity | Verified in PR #138 CI runs [48663218650](https://github.com/Gobbuwu/SiegeKit/actions/runs/48663218650) and [48672567233](https://github.com/Gobbuwu/SiegeKit/actions/runs/48672567233) (including `TestPinnedImageVersions`, `TestContainerWaiterInEveryImage`, `TestBuiltinPluginsFindPlantedIssues`, `TestRemoveLeftoversUsesWaiterOnPermissionDenied`, `self-scan deps` `trivy`+`osv-scanner` 0 findings) and `Real-repo gate` run [48672567124](https://github.com/Gobbuwu/SiegeKit/actions/runs/48672567124) (`132/132`, recursive `--recursive --no-resolve` scan: 3,966 findings across 13 repos, 0 across 7 repos, 100% 4-leg parity across all 80 repo jobs, 0 changes to existing checks), plus final PR #138 CI/gate run after populating recursive known answers. |

## Consequences

- Every repository scan checks lockfiles with both Trivy and OSV-Scanner offline, deduplicating shared CVE findings into single multi-source findings without changing Trivy's fingerprints or known answers.
- `siegekit update` downloads ~301 MiB of OSV offline databases across 15 ecosystems alongside Trivy's database.
- Repositories using Conan, SBOMs, or OS package databases are not scanned by `osv-scanner` until M3 expands ecosystem coverage.

## Alternatives considered

- **Downloading all OSV ecosystems (including OS/distro and GIT):** multi-gigabyte download and slow updates for ecosystems not used by M2 repository scans. Rejected.
- **Keeping `GHSA-...`/`PYSEC-...` as primary `RuleID`:** would create duplicate findings alongside Trivy for the same CVE at the same lockfile unless `findings.Dedupe` were rewritten to alias-merge across all findings (which would risk shifting Trivy's known answers). Rejected.
- **Running a shell script inside the update container to fetch ecosystem zips:** violates ADR 0006 (no shell in container execution) and requires bundling a separate downloader. Rejected in favor of `osv-scanner`'s native `osv-scanner-custom.json` extractor via `InputDir`.
