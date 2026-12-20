# Reproducible Fuzz Tool Bundles (`tools-fuzz-2026-12-20`)

Upstream `google/atheris` (`3.1.0`) and `rust-fuzz/cargo-fuzz` (`0.13.2`) publish only `x86_64` PyPI/GitHub binaries, no container images, and `cargo-fuzz` requires pre-vendored `libfuzzer-sys` + `arbitrary` crates when running offline (`--network none`).

`build.sh` builds deterministic multi-architecture (`linux/amd64`, `linux/arm64`) bundles inside digest-pinned official builder images, verifies SHA-256 digests of the downloaded source archives, checks dual-pack byte identity, and runs offline sandbox smoke tests matching SiegeKit's container constraints:

```sh
./tools/fuzz-bundles/build.sh --arch amd64 --out ./dist
./tools/fuzz-bundles/build.sh --arch arm64 --out ./dist
```

See [ADR 0114](../../docs/adr/0114-fuzzing-plugins.md).
