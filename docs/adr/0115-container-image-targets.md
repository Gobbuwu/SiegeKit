# 0115. Container-image targets (`siegekit scan image REF_OR_TAR`)

- Status: Accepted
- Date: 2026-12-20
- Serves: `DoD 3` (`Container-image targets: a test image with a planted secret and an outdated OS package is scanned, and Trivy reports both`)
- Amends: [0004](0004-plugin-manifest.md), [0006](0006-sandbox.md), [0007](0007-findings-format.md), [0029](0029-check-selection.md), [0063](0063-repo-gitleaks-rules-supabase-keys-trivy-dev-deps.md)

## Context

`DoD 3` requires SiegeKit to scan a container image containing a planted secret and an outdated OS package and report both through Trivy, alongside layer-aware secret detection across image history. Container images can be provided either as a local engine image reference/digest (already pulled locally or pulled after user consent) or directly as an offline Docker `save` / OCI image layout `.tar` archive (`.tar.gz` layers supported inside archives).

Several container-specific hazards differ from repository scans:
1. **Whiteout deletions and overwritten layer files:** `COPY` or `RUN rm` in a lower image layer can remove or overwrite a file carrying credentials in an upper layer. Scanning only a squashed final rootfs would miss secrets preserved in lower layers.
2. **Symlink escapes and host file permissions (`T5`):** Image layer tars frequently contain arbitrary symlinks or restrictive file modes (`0600`), while SiegeKit runs scanner containers read-only as non-root UID `65532` (or rootless subuid).
3. **Hostile image `.gitleaks.toml` / `.gitleaksignore` (`T22`):** An untrusted image built from third-party layers could drop an allowlist at `/.gitleaks.toml` that suppresses secret findings across the image.
4. **Offline Trivy execution:** Existing `trivy` runs `filesystem` on `/target`; scanning a `.tar` archive requires `trivy image --input /siegekit/input/image.tar --cache-backend memory --offline-scan --scanners vuln,secret --list-all-pkgs` with `/tmp/trivy/db` mounted read-only (keeping layer analysis cache in RAM because Docker/Podman auto-create `/tmp/trivy` with root-owned `0755` permissions for the `/tmp/trivy/db` bind mount).

## Decision

1. **CLI interface (`siegekit scan [flags] image REF_OR_TAR`):**
   - `cmd/siegekit` accepts `image REF_OR_TAR` as the target specifier (`scan.go`, `image.go`). Missing `REF_OR_TAR` (when no `./image` directory exists on disk), invalid flags (`--fuzz`, `--fuzz-time`, `--accept-commons-clause`, URL-only flags), and `.tar` paths that do not exist are rejected cleanly.
   - If `REF_OR_TAR` is an existing regular file, it is treated as an offline Docker/OCI tar archive (no container engine pull is attempted for the target). Otherwise `sandbox.CheckImageRef` validates printable ASCII non-flag characters (`1..256` chars), checks `Engine.HasAnyImage(ctx, ref)`, asks before calling `Engine.PullRef(ctx, ref)` (or honors `--yes` / `--no-install`), and exports via `Engine.SaveImage(ctx, ref, dstTar)` capped at `MaxImageArchiveBytes` (`2 GiB`).

2. **Image-capable plugin selection (`trivy` and `gitleaks`):**
   - `plugins/trivy/plugin.json` (`1.3.0`) and `plugins/gitleaks/plugin.json` (`1.4.0`) declare `"targets": ["repo", "image"]`. `manifest.go` relaxes `run.gitleaksRules`, `run.inRepoRoot`, and `output.gitIgnoredNote` to permit `["repo", "image"]`.
   - `internal/trivy` parses `Results[].Secrets[]` alongside `Vulnerabilities[]`, emitting `family: "secrets"` findings with `CWE-798`, control-character sanitization, deletion notes (`Deleted: true`), credential redaction (`Match` never copied unredacted), and `FuzzToFindings` fuzzing in CI.
   - `grype` and `syft` remain `repo`-only for `v1.0.0` (image-target SBOM generation is out of scope for `DoD 3`).

3. **Bounded Docker/OCI archive staging and extraction (`internal/imagetar`, `internal/runner/image.go`):**
   - `stageImageArchive` opens the source tar with `O_NOFOLLOW` (`<= 2 GiB`, non-empty regular file) and writes an exclusive `0644` copy inside a `0755` subdirectory of SiegeKit's `0700` private work dir so non-root container UID `65532` can always read `/siegekit/input/image.tar`, even when the user's file is `0600`.
   - `imagetar.Extract` uses `os.OpenRoot` to unpack Docker `save` (`manifest.json`) and OCI layout (`index.json` + blobs, nested OCI indexes up to depth `4`, optional gzip layer streams) into a `0755`/`0644` tree while:
     - refusing all symlinks and hardlinks (never creating links on disk and recording `SkipSymlink` -> `report.GapSymlink`);
     - skipping whiteout deletion markers (`.wh.*`, `.wh..wh..opq`) so deleted lower-layer files remain intact;
     - preserving overwritten prior layer versions under `_layers/<layerIdx>/...`;
     - enforcing caps (`maxFileBytes = 64 MiB`, `maxFiles = 200,000`, `maxTotalBytes = 1 GiB`, `maxTarEntries = 500,000`) with `SkipTooLarge` -> `report.GapTooLarge` and `TooManyFiles` -> `report.StopFileLimit` on `gitleaks`.
   - `gitleaksImageConfig` writes only SiegeKit's pinned default rules and extra rules (`useDefault = true` + `m.Run.GitleaksRules`), never reading `.gitleaks.toml` or `.gitleaksignore` from the image (`T22`). Both `trivy` and `gitleaks` run with `--network none`.

## Consequences

- `siegekit scan image <ref|tar>` finds both outdated OS/language packages and secrets (including secrets overwritten or deleted by upper layers) offline via `trivy` and `gitleaks`, with zero image code executed.
- Parser/extractor invariants are continuously fuzzed in CI via `FuzzToFindings` (`./internal/trivy`) and `FuzzExtractImageTar` (`./internal/imagetar`).
- Container E2E verification (`TestImageScanFindsPlantedSecretAndVuln`) exercises both `0600` `.tar` input and `SaveImage` export across rootless Podman and rootful Docker on `amd64` and `arm64`.
