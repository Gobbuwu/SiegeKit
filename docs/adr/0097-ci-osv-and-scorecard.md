# 0097. CI supply-chain checks: OSV-Scanner and OpenSSF Scorecard

- Status: Accepted
- Date: 2026-12-10
- Serves: DoD 1.8, DoD 5: Supply chain
- Amends: [0008](0008-supply-chain.md) (implements the OSV-Scanner and OpenSSF Scorecard CI checks)

## Context

ADR 0008 commits SiegeKit's own repository to running OSV-Scanner alongside `govulncheck` in CI and running OpenSSF Scorecard on the repository. DoD 1.8 makes both checks part of M2.8.

Two existing project constraints shape how these checks run:

1. **Test-target advisories must not block unrelated PRs (ADR 0080).** `.github/gate/` contains pinned npm lockfiles for CI test fixtures (such as `firebase-tools` and its transitive dependencies) that are never shipped in SiegeKit. Any CI dependency scanner must fail on shipped files (`go.mod`, `go.sum`, and everything outside `.github/gate/`) while surfacing `.github/gate/` advisories as non-blocking warnings.
2. **OpenSSF Scorecard's publishing API and `Pinned-Dependencies` check.**
   - Publishing Scorecard results (`publish_results: true`) requires an isolated workflow with no `env:`, `defaults:`, `run:` steps, containers, or services, and read-only top-level permissions (`contents: read`) so Checkov (`CKV2_GHA_1`) in `.github/self-scan.sh` also passes.
   - Downloading binaries with `curl` inside `.github/workflows/ci.yml` is flagged by Scorecard's `Pinned-Dependencies` check; running a digest-pinned OCI image avoids unpinned shell downloads.

## Decision

1. **OSV-Scanner in CI (`.github/osv-scan.sh`, invoked from `.github/workflows/ci.yml`):**
   - Pin `ghcr.io/google/osv-scanner@sha256:a70ffffc2bfd33482953e5d6b64c6fcdb30239717a07b0f0d3ab2859ce3e4cde` (`v2.7.1`, published 2026-11-09, multi-arch `linux/amd64` and `linux/arm64`, ≥7 days old per ADR 0008) and verify `--version` prints `2.7.1` before scanning.
   - Run on `if: matrix.engine == 'podman'` (covering both `amd64` and `arm64`, matching `Staticcheck`, `Dead code`, and `Vulnerability check`), without renaming any required CI job.
   - Reuse the exact ADR 0080 `git stash create` + `git archive` split (`fixtures=(.github/gate)`, `shipped=(go.mod go.sum)`, `cmp -s` completeness check). Scan `deps` as blocking (exit code must be `0`) and `fixtures` as non-blocking (exit `0` or `1` allowed; any other exit code fails CI; advisories printed as escaped GitHub `::warning` annotations).
   - Pass `--no-call-analysis=all` and `--no-resolve` so the read-only container scans lockfiles directly without trying to build Go packages or write to `/go`. Deliberately omit `--allow-no-lockfiles` because both `deps` (`go.mod`, `go.sum`) and `fixtures` (`.github/gate/**/package-lock.json`) always contain lockfiles, so zero discovered lockfiles fails CI with exit `128` rather than silently passing (ADR 0080 item 4). Keep `$work` private (`0700`) and redirect `--format=json` stdout on the host rather than bind-mounting a writable output directory.
2. **OpenSSF Scorecard workflow (`.github/workflows/scorecard.yml`):**
   - Trigger on `push` to `main`, weekly `schedule` (`31 5 * * 1`), and `branch_protection_rule`.
   - Pin all four actions by 40-hex commit SHA aged ≥7 days:
     - `actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1` (`v7.0.1`)
     - `ossf/scorecard-action@23f22cd43608bae7a1f1fa2603d7314dee9538a5` (`v2.6.0`, 2026-11-19) with `publish_results: true` and `fail_on_publish_error: true`
     - `actions/upload-artifact@cf430e030ddbb5b0abf93d22962f4752f3646cd9` (`v7.0.2`, 2026-10-07)
     - `github/codeql-action/upload-sarif@915412ff23e8b7659517e607487dbeae018f2934` (`v4.39.5`, 2026-11-24)
   - Keep workflow-level `permissions: { contents: read }` and raise `security-events: write` and `id-token: write` only on the `analysis` job.
3. **Workflow supply-chain contract test (`docs/workflows_test.go`):**
   - `TestWorkflowSupplyChain` runs in `go test ./docs/...` on Windows, macOS, and Linux, verifying every workflow's 40-hex SHA pins, read-only top-level permissions, `persist-credentials: false`, Scorecard API constraints, and `.github/osv-scan.sh` wiring.

## Evidence

| Claim | Backed by |
| --- | --- |
| Every workflow (`ci.yml`, `dco.yml`, `gate.yml`, `scorecard.yml`) pins all job/step actions by 40-hex commit SHA, sets read-only top-level permissions, sets `persist-credentials: false`, obeys Scorecard publish API restrictions, and wires `.github/osv-scan.sh` | `TestWorkflowSupplyChain` (`docs/workflows_test.go`, parsed via `go.yaml.in/yaml/v3`), verified RED before implementation and GREEN on Windows 11 host (`go test ./docs/...`, `GOOS=linux go vet`, `staticcheck`, `deadcode`, `govulncheck`, 2026-12-10). |
| Pinned OCI digest and GitHub Action commit SHAs are multi-arch and aged ≥7 days (ADR 0008) | Verified 2026-12-10 against GHCR manifest index (`ghcr.io/google/osv-scanner@sha256:a70ffff...`, created 2026-11-09, `linux/amd64` + `linux/arm64`) and GitHub tag commits (`actions/checkout` v7.0.1, `ossf/scorecard-action` v2.6.0 2026-11-19, `actions/upload-artifact` v7.0.2 2026-10-07, `github/codeql-action` v4.39.5 2026-11-24). |
| Live Linux Podman amd64/arm64 execution of `.github/osv-scan.sh`, Checkov `CKV2_GHA_1` check on `scorecard.yml`, and post-merge `main` Scorecard API publish | Verified in PR #137 CI run [48650068767](https://github.com/Gobbuwu/SiegeKit/actions/runs/48650068767) (`ubuntu-latest` and `ubuntu-24.04-arm` Podman/Docker: Checkov on `scorecard.yml` and `.github/osv-scan.sh` deps exit `0`, fixtures `29` non-blocking warnings) and post-merge `main` Scorecard run [48656699440](https://github.com/Gobbuwu/SiegeKit/actions/runs/48656699440) (`publish_results: true`, `fail_on_publish_error: true`, SARIF upload). Rootful Docker execution of `.github/osv-scan.sh` remains unverified until run under Docker. |

## Consequences

- Every pull request and push to `main` runs OSV-Scanner on both `amd64` and `arm64` against shipped dependencies without breaking on gate test fixtures.
- Every push to `main`, branch-protection change, and weekly schedule publishes OpenSSF Scorecard results and uploads SARIF to GitHub Code Scanning.
- Adding an unpinned action or a forbidden key in `scorecard.yml` now fails `go test ./docs/...` locally before CI.

## Alternatives considered

- **Downloading the `osv-scanner` release binary with `curl` in `ci.yml`:** simpler than running a container, but triggers OpenSSF Scorecard's `Pinned-Dependencies` warning and skips container isolation (`--read-only`, `--cap-drop=ALL`). Rejected.
- **Calling `google/osv-scanner-action`'s reusable workflow:** does not support SiegeKit's ADR 0080 `deps` vs `.github/gate` split cleanly without duplicating lockfile exclusion patterns. Rejected.
- **`publish_results: false` on Scorecard:** avoids API restrictions, but does not publish SiegeKit's public OpenSSF Scorecard badge/results as intended by ADR 0008. Rejected.
