# 0114. Offline fuzzing plugins (`go-fuzz`, `atheris`, `cargo-fuzz`) and `AFL++` exclusion

- Status: Accepted
- Date: 2026-12-20
- Serves: `DoD 3` (`Go native fuzzing, Atheris and cargo-fuzz each find a seeded crash in a fixture, in CI. AFL++ only if the owner keeps it in`)
- Amends: [0004](0004-plugin-manifest.md), [0006](0006-sandbox.md), [0008](0008-supply-chain.md), [0029](0029-check-selection.md)

## Context

`DoD 3` requires Go native fuzzing, Python Atheris, and Rust `cargo-fuzz` to run inside SiegeKit and each find a seeded crash in CI, while keeping `AFL++` only if needed. Unlike passive directory checks (which never execute repository code), fuzzers compile and execute target code and run time-bounded random mutation (`--fuzz-time`). Furthermore:

1. **Host repository isolation (`TargetDir`) and `noexec` `/tmp`:** Go `testing` fuzzers (`writeToCorpus`) attempt `MkdirAll("testdata/fuzz/<FuzzName>")` in the package directory upon finding a crash, `cargo-fuzz` creates `fuzz/corpus/<target>` and `fuzz/artifacts/<target>` plus writable `$CARGO_HOME` metadata even offline, and compilers execute compiled fuzz binaries. Meanwhile `/tmp` and `/dev/shm` remain `noexec` (`ADR 0039`), and SiegeKit must never modify the user's `TargetDir`.
2. **LeakSanitizer vs. `--cap-drop ALL`:** AddressSanitizer's default `LeakSanitizer` invokes `ptrace` at exit and aborts inside `--cap-drop ALL` containers unless `ASAN_OPTIONS=detect_leaks=0:symbolize=1` is configured.
3. **Public multi-arch distribution (`linux/amd64` and `linux/arm64`):** Upstream `google/atheris` (`3.1.0`) publishes only `x86_64` PyPI wheels and no official OCI image, and `rust-fuzz/cargo-fuzz` (`0.13.2`) publishes only `x86_64` binaries, no official OCI image, and requires pre-vendored `libfuzzer-sys` and `arbitrary` crates under `--network none`. Newly pushed GHCR container packages also default to private visibility and cannot be pulled anonymously without UI steps.

## Decision

1. **Add three opt-in `offline` fuzzing plugins in `family: "fuzz"` (`plugins/{go-fuzz,atheris,cargo-fuzz}/plugin.json`):**
   - `go-fuzz`: Go `1.27.5` (`BSD-3-Clause`) using `docker.io/library/golang@sha256:73ccbb50bd7aee45389a12248d61e76f144a841429551fd6208201b535b09868` (`1.27.5-alpine3.24`, multi-arch) with `run.goModules: true`.
   - `atheris`: Atheris `3.1.0` (`Apache-2.0`) running inside `docker.io/library/python@sha256:e32be0e55814a08977501ca863271d9bd02443710db8f2afaf8372e2c4508530` (`3.13.17-slim-bookworm`, multi-arch) with reproducible multi-arch bundles `atheris-3.1.0-cp313-linux-{amd64,arm64}.tar.gz` (`auditwheel repair` embedding `$ORIGIN` `DT_RUNPATH` so zero `LD_LIBRARY_PATH` is required).
   - `cargo-fuzz`: `cargo-fuzz` `0.13.2` (`MIT OR Apache-2.0`) running inside `docker.io/rustlang/rust@sha256:166d7cf30451ab5bc12fa29b291ec7d6f43638541c61acc8e173938b7ce45b85` (`nightly-bookworm-2026-12-10`, multi-arch) with reproducible multi-arch bundles `cargo-fuzz-0.13.2-bundle-linux-{amd64,arm64}.tar.gz` containing the `cargo-fuzz` binary and offline-vendored `libfuzzer-sys` + `arbitrary` crates.
   - Reproducible bundle build script [`tools/fuzz-bundles/build.sh`](../../tools/fuzz-bundles/build.sh) verifies source archive SHA-256 digests (`atheris` `df444341…`, `cargo-fuzz` `88e17980…`) and is verified bit-for-bit identical across CI runs `50597066737` and `50597567513`, published under pre-release tag `tools-fuzz-2026-12-20` on `github.com/Gobbuwu/SiegeKit` (`ADR 0024`).

2. **Selection and CLI UX (`--fuzz`, `--fuzz-time`, `--only fuzz`):**
   - Fuzz plugins set `optIn: true` in `family: "fuzz"` so default `siegekit scan DIR` remains passive and deterministic.
   - Users run fuzzing via `siegekit scan --fuzz DIR`, `--only fuzz`, or individual plugin IDs, with `--fuzz-time DURATION` (`1s`..`24h`, default `30s` per target). Combining fuzzing with `--profile quick`, URL targets, or `--fuzz` + `--only` is rejected as a usage error.
   - `runner.Select` treats a family whose every target-matching member is `optIn: true` (`fuzz`) as selectable by family name (`--only fuzz`), while families with non-opt-in members (`sast`) continue excluding consent-gated `optIn` plugins (`opengrep-community`).

3. **Ephemeral `ScratchDir/repo` staging and sandbox (`internal/fuzz`, `internal/sandbox`, `internal/runner/fuzz.go`):**
   - Before each fuzz target invocation, `fuzz.StageRepo` copies regular files from `TargetDir` using `os.OpenRoot` (`O_NOFOLLOW`) into a per-run disposable `ScratchDir/repo` on host disk (skipping `.git/`, recording symlinks as `symlink` gaps, and keeping `/tmp` and `/dev/shm` `noexec`).
   - Containers run with `TargetDir: ""`, `ScratchDir` mounted at `/siegekit/scratch`, `InScratchRepo: true` (`--workdir /siegekit/scratch/repo`), `Network: "none"`, `ASAN_OPTIONS=detect_leaks=0:symbolize=1`, combining stdout+stderr (since Atheris writes Python exceptions to `stdout` and libFuzzer writes crash summaries to `stderr`), stripping `/siegekit/scratch/repo` prefixes, redacting credentials, and marking compilation/startup/instrumentation failures as incomplete (`exit 4`) rather than clean.
   - `removeScratch` deletes every entry inside `ScratchDir` (including container-owned UID `65532` / rootless subuid subdirectories via the cleanup container when host removal returns `EACCES`).

4. **Exclude `AFL++` for `v1.0`:**
   - `AFL++` (`afl-fuzz`) is licensed under `AGPL-3.0-or-later`, requires intrusive per-project C/C++ compiler substitution (`CC=afl-clang-fast`), and relies on host `core_pattern` and shared-memory assumptions incompatible with locked-down rootless containers. Go, Python (`Atheris`), and Rust (`cargo-fuzz`) satisfy `DoD 3` across `amd64` and `arm64` inside SiegeKit's existing sandbox.

## Consequences

- Default directory scans stay passive, offline, and deterministic; fuzzing compiles and runs harness code only inside `--network none` disposable containers and leaves the host `TargetDir` untouched.
- Parser and discovery code (`FuzzParseGoFuzz`, `FuzzParseAtheris`, `FuzzParseCargoFuzz`, `FuzzDiscoverGo`) is fuzzed in CI.
