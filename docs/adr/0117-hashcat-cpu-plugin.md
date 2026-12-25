# 0117. Offline Hashcat CPU Auditing Plugin

- Status: Accepted
- Date: 2026-12-25
- Serves: `DoD 3` (`hashcat on the CPU cracks a known test hash`)
- Amends: [0004](0004-plugin-manifest.md), [0006](0006-sandbox.md), [0007](0007-findings-format.md), [0024](0024-pinned-file-downloads.md), [0034](0034-weak-passwords.md), [0067](0067-checks-finish-or-say-so.md)

## Context

SiegeKit's M3 scope includes auditing user-supplied password hash files offline on the CPU with `hashcat` (GPU detection and pass-through move to M5 or later). Unlike static code scanners that ship as official single-purpose OCI images, running `hashcat` reproducibly on CPU across both Linux `amd64` and `arm64` inside SiegeKit's hardened sandbox (`--network=none`, `--read-only`, `--cap-drop=ALL`, `--security-opt=no-new-privileges`, UID `65532:65532`, `noexec` `/tmp` and `/dev/shm`) requires an OpenCL CPU ICD runtime (`PoCL`) plus its runtime toolchain libraries without installing packages at scan time or relying on mutable base packages.

Additionally, shipping a brand-new custom GHCR package would be private by default unless manually published outside `Gobbuwu/SiegeKit`, whereas ADR 0024 and ADR 0114 already establish deterministic, SHA-256-verified GitHub release archive bundles mounted read-only under `/siegekit/files/<id>` inside an already-pinned OCI image.

Finally, password hash auditing creates two distinct T7/T9 hazards:
1. Input hash files are attacker/user data (symlinks, binary blobs, huge dumps, `<account>:<hash>` or `/etc/shadow` prefixes, mixed algorithms).
2. Cracked plaintext passwords and raw password hashes must never be persisted to disk or echoed into JSON/SARIF/HTML reports.

## Decision

1. **Reproducible CPU bundle via ADR 0024 inside pinned Python image:**
   - Reuse the already-pinned `docker.io/library/python@sha256:e32be0e55814a08977501ca863271d9bd02443710db8f2afaf8372e2c4508530` (`3.13.17-slim-bookworm`) OCI image.
   - Ship deterministic multi-arch tarballs (`hashcat v8.1.0` MIT + `PoCL 6.0` MIT + `lld` + bundled OpenCL/runtime libraries via `RPATH`, zero symlinks) under GitHub release [`tools-hashcat-2026-12-25`](https://github.com/Gobbuwu/SiegeKit/releases/tag/tools-hashcat-2026-12-25), built reproducibly from source by [`tools/hashcat-bundle/build.sh`](../../tools/hashcat-bundle/build.sh) and verified byte-identical across Docker and rootless Podman builds (`amd64` and `arm64`, CI run `51734644709`) plus offline Docker and rootless Podman smoke tests (`-m 1400`, `-m 0`, `-m 3200`).
   - Run with `OPENCL_VENDOR_PATH=/siegekit/files/hashcat/etc/OpenCL/vendors` and `POCL_CACHE_DIR=/siegekit/scratch/pocl-cache` (avoiding forbidden `LD_*` variables).

2. **CLI & manifest shape (`siegekit scan [flags] hashfile FILE`):**
   - Use an explicit `hashfile FILE` target sub-noun (preserving plain non-directory rejection in directory scans) with optional `--hash-mode N` override (`1000` NTLM, etc.) alongside auto-detection across 10 hash families (`0`, `100`, `500`, `1400`, `1600`, `1700`, `1800`, `3200`, `7400`, `10900`).
   - Validate inputs in `internal/hashcat` on the host before staging (`os.Lstat` + `O_NOFOLLOW` symlink refusal, `16 MiB` and `10,000`-hash caps, `GapNotParsed` / `GapOverLimit` completeness tracking).

3. **Zero-plaintext output & CWE accuracy (T7/T9):**
   - Stage SiegeKit's bundled SecLists 10k + vendor-defaults wordlist (`checks.WeakPasswordWordlist()`) and normalized per-mode hash lists read-only under `/siegekit/input`.
   - Drive `hashcat -a 0 -D 1 --potfile-disable --logfile-disable --hwmon-disable --restore-disable --outfile-format=1` via `internal/runner/drive_hashcat.py` so plaintext passwords never touch disk or JSON output — only matched hash tokens are emitted and mapped back to host lines/accounts with `findings.MaskSecret(...)` redaction and `findings.Tool` verdict.
   - Report `CWE-521` on every cracked hash, and add `CWE-916` only on fast/legacy algorithms (`0`, `100`, `500`, `1000`, `1400`, `1600`, `1700`) or under-parameterized KDFs (`bcrypt` cost `< 10`, `PBKDF2-HMAC-SHA256` iterations `< 100000`, `sha256crypt`/`sha512crypt` `rounds < 5000`).
   - Clean container scratch (`POCL_CACHE_DIR` in driver `finally:` plus `removeScratch` in Go `defer`) and run `FuzzParse` + `FuzzParseInput` in CI.

## Consequences

- Zero new OCI image pulls or registry ACL work required; Docker and rootless Podman run identical offline CPU audits on `amd64` and `arm64`.
- GPU cracking, rule mutations, mask/brute-force attacks, and custom external wordlists remain explicitly out of scope until M5+, documented in `report.json` / `report.html` `notTested`.
- Upgrading `hashcat` or `PoCL` is performed cleanly by re-running `tools/hashcat-bundle/build.sh` and pinning new release checksums in `plugins/hashcat/plugin.json` and `THIRD_PARTY.md`.

## Alternatives considered

1. **Publishing a new custom GHCR container image:** Rejected because new GHCR images add registry maintenance/visibility gates whereas reusing the already-pinned Python runtime with ADR 0024 bundles keeps image count constant and preserves Cosign supply-chain tracking.
2. **Detecting hashfiles implicitly by file extension or `.txt` sniffing:** Rejected because text files given to `siegekit scan` have an established contract returning `"not a directory"`; explicit `hashfile FILE` mirrors `image REF_OR_TAR` without ambiguity.
3. **Writing `--outfile-format=1,2` (plaintext) and redacting later in Go:** Rejected because `--outfile-format=1` ensures recovered plaintexts never exist outside `hashcat` process memory, enforcing T9 by construction.
