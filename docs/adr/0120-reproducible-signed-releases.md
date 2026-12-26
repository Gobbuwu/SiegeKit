# 0120. Reproducible, signed releases and RC soak pipeline

- Status: Accepted
- Date: 2026-12-26
- Amends: [0008](0008-supply-chain.md)
- Serves: `DoD 4` (reproducible signed builds, release dry-run, 7-day RC soak) and `DoD 6` (release artifacts and clean-machine quick-scan verification)

## Context

[ADR 0008](0008-supply-chain.md) requires SiegeKit releases to be built only in CI from a tag, reproducible across independent runners, signed with Sigstore Cosign using short-lived OIDC identities, accompanied by an SBOM, SLSA build provenance, and checksums, and constructed exclusively from SHA-pinned GitHub Actions and digest-pinned OCI tools. Additionally, [DoD 4](../definition-of-done-1.0.md#4-m4-10-release) requires a documented end-to-end release dry-run and a 7-day daily `Real-repo gate` soak on the release candidate before tagging `v1.0.0`, while [DoD 6](../definition-of-done-1.0.md#6-the-release) requires clean-machine verification of signatures, checksums, and `siegekit scan --profile quick` on Linux and macOS.

## Decision

1. **Dual independent reproducible builds (`build-a` and `build-b`) in `.github/workflows/release.yml`:**
   - Two separate `ubuntu-latest` jobs independently compile all four release targets (`linux/amd64`, `linux/arm64`, `darwin/amd64`, `darwin/arm64`) with `CGO_ENABLED=0`, `-trimpath`, `-buildvcs=false`, `-mod=vendor`, and `-ldflags="-s -w -buildid= -X main.version=${VERSION}"`.
   - Both jobs normalize archive metadata with `SOURCE_DATE_EPOCH` set to the commit timestamp, `TZ=UTC`, `LC_ALL=C`, GNU `tar` (`--sort=name --mtime=@${SOURCE_DATE_EPOCH} --owner=0 --group=0 --numeric-owner --mode='u+rwX,go+rX,go-w'`), and `gzip -n -9`.
   - Cross-compiling macOS (`darwin/amd64`, `darwin/arm64`) on Ubuntu with GNU `tar` and `gzip -n` guarantees deterministic headers and byte-for-byte identity across `build-a` and `build-b`; the extracted `darwin` binary is then executed directly on a clean `macos-latest` runner during verification.
2. **Pre-signing gates and artifact attestation (`vulncheck` + `sign`):**
   - `vulncheck` runs `govulncheck ./...` on the pinned Go `1.27.5` toolchain and repository code before signing proceeds.
   - `sign` compares `build-a` and `build-b` `SHA256SUMS`, raw binary digests (`SHA256SUMS.bins`), and every `.tar.gz` archive with `cmp -s` / `diff -u`, failing on any discrepancy.
   - `sign` generates `siegekit-sbom.cdx.json` offline (`--network=none`) via digest-pinned `anchore/syft`, signs `SHA256SUMS`, all four `.tar.gz` archives, and `siegekit-sbom.cdx.json` with OIDC keyless `.sigstore.json` bundles via digest-pinned `cosign sign-blob`, and records SLSA build provenance via `actions/attest-build-provenance`.
3. **Clean-machine verification before publishing (`verify-linux` and `verify-macos` -> `publish`):**
   - `publish` depends on `sign`, `verify-linux` (`ubuntu-latest`), and `verify-macos` (`macos-latest`), so no GitHub Release is published unless checksums, Cosign bundles, SLSA provenance, `./siegekit version`, and `./siegekit scan --profile quick` succeed on clean Linux and macOS machines.
   - Pre-release tags (`-rc.`, `-dryrun`, or any hyphenated SemVer suffix) are marked `--prerelease`. `workflow_dispatch` executes build, vulnerability checking, reproducibility comparison, signing, provenance attestation, and clean-machine verification without publishing a release.
   - All release workflow text and release notes conform to [ADR 0009](0009-honest-results.md) wording rules and link to `docs/coverage.md`.
4. **Daily RC soak (`rc-soak.yml`):**
   - `.github/workflows/rc-soak.yml` runs daily (`cron`) and on `workflow_dispatch` with read-only workflow defaults (`permissions: contents: read`), elevating `actions: write` strictly on `trigger-gate` to dispatch and watch `gate.yml` (`Real-repo gate`) on the active RC tag (falling back to `main` before the first RC exists), and verifying the latest `-rc.` release (or succeeding cleanly as a no-op before `v1.0.0-rc.1`) in `verify-rc-release`.

## Consequences

- Release integrity is verifiable end-to-end by any user without trusting a single build VM or any long-lived signing key.
- Every workflow file in `.github/workflows/` remains compliant with `TestWorkflowSupplyChain` (SHA-pinned actions, `persist-credentials: false`, read-only top-level permissions, and `waiterbin.GoVersion` alignment).

## Alternatives considered

1. **Building `darwin` archives on `macos-latest` runners:** Rejected because BSD `tar` on macOS differs in header flags and compression metadata from GNU `tar`, complicating deterministic cross-runner comparison; cross-compiling `CGO_ENABLED=0` binaries on `ubuntu-latest` while executing and verifying the extracted `darwin` binary on `macos-latest` preserves both byte-identity and clean-machine macOS execution proof.
2. **Publishing before verification:** Rejected because broken or unverified release assets would be publicly visible before `verify-linux` and `verify-macos` catch regressions.
