# 0116. Mobile app static scans with offline MobSF (`v1.0` decision on dynamic testing)

- Status: Accepted
- Date: 2026-12-20
- Serves: `DoD 3` (`Mobile apps: MobSF static analysis finds planted issues in a test .apk, .aab and .ipa, offline in the sandbox; an encrypted App Store .ipa is refused`)
- Amends: [0033](0033-mobile-app-targets.md), [0004](0004-plugin-manifest.md), [0006](0006-sandbox.md), [0007](0007-findings-format.md), [0067](0067-checks-finish-or-say-so.md), [0107](0107-supply-chain-update-egress-and-signatures.md)

## Context

[ADR 0033](0033-mobile-app-targets.md) approved adding mobile application archives (`.apk`, `.aab`, `.ipa`) in M3 with offline MobSF static analysis, FairPlay-encrypted `.ipa` refusal, explicit reporting when an app's package falls under MobSF's 26 `SKIP_CLASS_PATH` prefixes, and a measured dynamic emulator decision on GitHub's CI runners.

Before building PR `#161`, Phase A measured MobSF `v4.7.1` and Android KVM availability directly across SiegeKit's four Linux CI environments (`ubuntu-latest` / `amd64` and `ubuntu-24.04-arm` / `arm64`, each on rootless Podman and rootful Docker; runs `50652060140`, `50652554341`, `50653236051`, `50653744982`):

1. **Pinned upstream image (`mobsf` `v4.7.1`):**
   - `docker.io/opensecurity/mobile-security-framework-mobsf@sha256:1b45341273da0e3e520a979903b5c75a5814d165e31e3093fe20540ae70dec96` (published `2026-12-07T03:01:09Z`, `GPL-3.0-only`), multi-arch manifest list supporting `linux/amd64` (`sha256:7d35ec80...`) and `linux/arm64` (`sha256:ed38c5fd...`).
   - Cosign verification confirmed **zero** upstream Cosign signatures or attestations (`UNSIGNED_IMAGES`, alongside `trufflehog`, `syft`, `grype`, `zap`, `nuclei`, `ffuf`, `schemathesis`, `opengrep`, `osv-scanner`, `go-fuzz`, `atheris`, `cargo-fuzz`, and `alpine` relay per [ADR 0107](0107-supply-chain-update-egress-and-signatures.md)).
2. **Offline server startup under `--read-only --network=none --cap-drop=ALL --user 65532:65532`:**
   - Setting `HOME=/tmp`, symlinking `/tmp/.MobSF/tools/* -> /home/mobsf/.MobSF/tools/*`, running `python3 -c "import mobsf.MobSF.settings"` so `first_run()` writes `/tmp/.MobSF/config.py` (preserving `JAVA_DIRECTORY`), appending `MIGRATION_MODULES = {'StaticAnalyzer': None}`, initializing the ephemeral SQLite schema (`manage.py migrate --run-syncdb --noinput`, `createsuperuser --noinput --email ""`, `create_roles`), and running `gunicorn` on `127.0.0.1:8000` with `MOBSF_API_KEY` completed `.apk`, `.aab`, and `.ipa` static scans in `20–36 s` with `~559 MiB` peak memory across all 4 `(amd64, arm64) x (podman, docker)` targets.
   - Because `bundletool-all-1.17.2.jar` embeds only an `x86_64` `linux/aapt2` and extracts it into `/tmp` (`noexec` under [ADR 0039](0039-known-answers-and-engine-parity.md)), `drive_mobsf.py` pre-builds `/tmp/.MobSF/uploads/{hash}/{hash}.apks` with `bundletool build-apks --mode=universal --aapt2=/usr/bin/aapt2` using the native `amd64`/`arm64` `aapt2` installed on the executable rootfs before calling `/api/v1/scan`.
   - Because `sandbox.CheckEnv` requires `^[A-Z][A-Z0-9_]{0,63}$`, JVM tmp/intrinsics configuration uses `JAVA_TOOL_OPTIONS` and `TMPDIR` (never `_JAVA_OPTIONS`).
3. **Dynamic emulator / Frida feasibility on CI runners (`ADR 0033` Decision 5):**
   - `ubuntu-24.04-arm` has no `/dev/kvm` device and no preinstalled Android SDK.
   - On `ubuntu-latest` (`amd64`), installing `emulator` and `system-images;android-30;google_apis;x86_64` added `40 s` and `+4,136 MiB` of disk, `/dev/kvm` (`0660 root:kvm`, `kvm:x:991`) denied unprivileged runner access without modifying runner device permissions, and MobSF's `FridaServerUpdater` attempts runtime downloads from GitHub, which contradicts SiegeKit's `--network=none` offline container contract.

## Decision

1. **CLI and runner surface (`siegekit scan [flags] APP.(apk|aab|ipa)`):**
   - Direct positional files ending in `.apk`, `.aab`, or `.ipa` (case-insensitive) run `runner.Select(..., "mobile", ...)` -> `runner.RunMobile(...)`.
   - Archives are validated via `os.Lstat` and opened with `O_RDONLY|O_NOFOLLOW|O_NONBLOCK`, rejecting symlinks, non-regular files, empty files, and archives above `MaxMobileArchiveBytes` (`512 MiB`). The staged read-only `/siegekit/input/app.<ext>` input and `/siegekit/scratch/drive_mobsf.py` script run inside `--network=none`, `--read-only`, `2560 MiB` memory, `1024 MiB` writable `/tmp`, and `600 s` timeout.
2. **Pre-flight and post-scan FairPlay encrypted `.ipa` refusal:**
   - `mobsf.CheckUnencryptedIPA` inspects every Mach-O slice (thin 32/64-bit and fat/universal, while skipping Java `.class` archives sharing `0xcafebabe`) in an `.ipa` zip before initializing any container engine and during `RunMobile` staging, refusing any binary with `LC_ENCRYPTION_INFO` / `LC_ENCRYPTION_INFO_64` `cryptid != 0`.
   - As defense in depth, `mobsf.Parse` also fails if MobSF's JSON report sets encrypted binary/macho flags (`encrypted: true`).
3. **Host-side parser hardening (`internal/mobsf`) and `SKIP_CLASS_PATH` completeness:**
   - `mobsf.Parse` reads at most `MaxSize` (`50 MiB`), validates a single JSON object, strips control characters and internal mount/hash paths, never echoes raw secret values from MobSF's `secrets` array (emitting one aggregated `CWE-798` `secrets-found` count finding plus credential masking), and deterministically deduplicates findings by `Fingerprint`.
   - When the APK/AAB `package_name` matches any of MobSF `v4.7.1`'s 26 `SKIP_CLASS_PATH` prefixes, `RunMobile` records `report.GapNotRun` on the package and suppresses `MarkComplete()` so reports never claim full code coverage.
4. **Static-only mobile scope for `v1.0`:**
   - Dynamic emulator/device execution and Frida instrumentation remain out of scope for `v1.0` because unprivileged KVM virtualization is unavailable on `arm64` and unprivileged `amd64` runners and MobSF Frida updates violate offline container isolation. Dynamic mobile checks move to `M5+`.

## Consequences

- `siegekit scan APP.(apk|aab|ipa)` runs offline on Linux `amd64` and `arm64` across rootless Podman (`5.7.0`, `4.9.3`) and rootful Docker (`29.4.2`, `28.0.4`), cgroup v2 (`CI` `50652060140`, `50652554341`, `50653236051`, `50653744982`, `51705972134`) with zero container network access and zero modification of the host archive; macOS (Colima) container execution is supported in code and remains unverified until the M4 macOS gate (Milestone Rule 16, [ADR 0038](0038-run-environment.md)).
- Reports carry `notTested` wording making clear that mobile scans are static-only and exclude runtime behavior, network APIs (scanned separately via URL scans), packed/obfuscated native logic outside static metadata/protections, and FairPlay-encrypted App Store `.ipa` files.
