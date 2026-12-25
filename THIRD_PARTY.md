# Third-party tools

SiegeKit runs these tools as separate processes inside containers. It does not include their code in its own binary or release archives; each tool is downloaded from its publisher at a pinned version and checksum (see [ADR 0003](docs/adr/0003-wrap-external-tools.md) and [ADR 0008](docs/adr/0008-supply-chain.md)). Each tool keeps its own license.

Versions are the latest published versions checked on 2026-11-18. Rows marked "Pinned" are used by a built-in plugin at exactly that version; the others are **not yet pinned**. Licenses were read from each project's LICENSE file on that date.

## Go libraries compiled into SiegeKit

SiegeKit's own binary includes one library, vendored in `vendor/` so a build needs no download (owner's choice, 2026-11-22; [ADR 0052](docs/adr/0052-route-sweep.md)). Its LICENSE and NOTICE files are kept in `vendor/`.

| Library | Version | Used for | License |
| --- | --- | --- | --- |
| `go.yaml.in/yaml/v3` (maintained by the YAML organization, per its README; a fork of go-yaml) | v3.0.6 (checksums in `go.sum`) | Reading YAML OpenAPI specs for the route sweep of `access-control` | MIT (the files ported from libyaml) and Apache-2.0 (the rest), per its LICENSE and NOTICE |

## Pinned images

These are the publishers' official images on Docker Hub or the GitHub Container Registry. Each tag was resolved to its multi-architecture index digest (linux/amd64 and linux/arm64), and the plugin manifest refers to the image only by that digest. CI verifies upstream Cosign signatures and attestations for every signed publisher image in [`.github/verify-signatures.sh`](.github/verify-signatures.sh) using pinned `ghcr.io/sigstore/cosign/cosign` `v3.1.6` (`sha256:7d08ec40d6f6fd9ced81a498c367ee6d4dd90d73218f58a791f78661bdbef769`, published 2026-11-25; [ADR 0107](docs/adr/0107-supply-chain-update-egress-and-signatures.md)). `TestWorkflowSupplyChain` fails if any pinned OCI image is omitted from `.github/verify-signatures.sh` or this table.

| Plugin | Image | Tag resolved | Signature / provenance |
| --- | --- | --- | --- |
| [gitleaks](plugins/gitleaks/plugin.json) | `docker.io/zricethezav/gitleaks@sha256:c00b6bd0aeb3071cbcb79009cb16a60dd9e0a7c60e2be9ab65d25e6bc8abbb7f` | `v8.30.1` | Not published by upstream (checked 2026-12-17: no `.sig`, `.att`, or OCI referrers) |
| [gitleaks-history](plugins/gitleaks-history/plugin.json) | Same image and digest as gitleaks | `v8.30.1` | Same as gitleaks |
| [checkov](plugins/checkov/plugin.json) | `docker.io/bridgecrew/checkov@sha256:122602cf32cc72286155d39f1f234b7b594818f7b8d7fdf490701620e521368b` | `3.4.5` | **Verified in CI** (`cosign verify-attestation --new-bundle-format=false --type=cyclonedx`): GitHub Actions OIDC (`https://token.actions.githubusercontent.com`), identity `https://github.com/bridgecrewio/gha-reusable-workflows/.github/workflows/publish-image.yaml@refs/heads/main` |
| [trivy](plugins/trivy/plugin.json) | `docker.io/aquasec/trivy@sha256:8f6bb947dbc528902e11f2f5be52f7b519f6a39d5d148f41166f2040499768fb` | `0.76.2` (released 2026-11-05, after the [March 2026 compromise](https://www.docker.com/blog/trivy-supply-chain-compromise-what-docker-hub-users-should-know/) of Docker Hub tags 0.69.4 to 0.69.6) | **Verified in CI** (`cosign verify`, Sigstore OCI bundle): GitHub Actions OIDC (`https://token.actions.githubusercontent.com`), identity `https://github.com/aquasecurity/trivy/.github/workflows/reusable-release.yaml@refs/tags/v0.76.2` |
| [osv-scanner](plugins/osv-scanner/plugin.json) | `ghcr.io/google/osv-scanner@sha256:a70ffffc2bfd33482953e5d6b64c6fcdb30239717a07b0f0d3ab2859ce3e4cde` (published by Google; multi-arch `linux/amd64` and `linux/arm64`) | `v2.7.1` (published 2026-11-09, resolved 2026-12-10; [ADR 0098](docs/adr/0098-osv-scanner-plugin.md)) | Not published by upstream (checked 2026-12-17: no `.sig`, `.att`, or OCI referrers on GHCR) |
| [syft](plugins/syft/plugin.json) | `docker.io/anchore/syft@sha256:e97e20b6e6d1699c60296b66ab337941724f9bd06ac279d893eda89601fc4b2a` (published by Anchore; multi-arch `linux/amd64` and `linux/arm64`) | `v1.57.2` (resolved 2026-12-10; [ADR 0099](docs/adr/0099-syft-and-grype.md)) | Not published on Docker Hub (checked 2026-12-17: no `.sig`, `.att`, or OCI referrers) |
| [grype](plugins/grype/plugin.json) | `docker.io/anchore/grype@sha256:661583704a253c0448ed63998b5ea2cd9d5a76ee71eedc4aed439b8ce3e93a1c` (published by Anchore; multi-arch `linux/amd64` and `linux/arm64`) | `v0.122.1` (resolved 2026-12-10; [ADR 0099](docs/adr/0099-syft-and-grype.md)) | Not published on Docker Hub (checked 2026-12-17: no `.sig`, `.att`, or OCI referrers) |
| [bandit](plugins/bandit/plugin.json) | `ghcr.io/pycqa/bandit/bandit@sha256:b405a808f5d50156aee921a77fb17c044d69d90ecef6499447a037678967c936` | `latest` (the publisher tags no versions; CI checks that the image reports 1.9.4) | **Verified in CI** (`cosign verify --new-bundle-format=false`): GitHub Actions OIDC (`https://token.actions.githubusercontent.com`), identity `https://github.com/PyCQA/bandit/.github/workflows/build-publish-image.yml@refs/heads/main` |
| [gosec](plugins/gosec/plugin.json) | `ghcr.io/securego/gosec@sha256:7bcf1edbab3e80d8006a28d53e7031a9c9775be8eec30679e4adc1f51d272121` | `2.30.0` (released 2026-10-23; the binary in this image reports version "dev", so the version rests on the tag the digest was resolved from) | **Verified in CI** (`cosign verify --key`, Sigstore OCI bundle + Rekor): verified against `securego/gosec` `v2.30.0` `cosign.pub` ([`.github/keys/gosec-cosign.pub`](.github/keys/gosec-cosign.pub), SPKI SHA-256 `xwn3IPXzCD0V8sCJh+Q/MWHTtXLBJRYWNJ9RoPrhklg=`) |
| relay for active tests ([ADR 0021](docs/adr/0021-built-in-relay.md)) | `docker.io/library/alpine@sha256:f59abe656b692d901e184be3445e084786602108599d2a51d229c0f5a48c71bf` (Docker Official Image; used only as a root file system for SiegeKit's own relay binary; busybox GPL-2.0, musl MIT, other packages under their own licenses) | `3.24.4` (published 2026-11-08) | Not published by upstream (checked 2026-12-17: no `.sig`, `.att`, or OCI referrers) |
| [zap](plugins/zap/plugin.json) and [zap-active](plugins/zap-active/plugin.json) | `docker.io/zaproxy/zap-stable@sha256:9624669db72f54d86c4b46a7064518bd9bf79d8c61a4c31befa9923489f328af` (published by the ZAP organization, ZAProxy Ltd; about 1.1 GB) | `2.17.0` (published 2026-11-03) | No external verification root (checked 2026-12-17: index unsigned; per-arch child manifests carry a CrashOverride Chalk bundle whose public key is not published by ZAProxy) |
| [nuclei](plugins/nuclei/plugin.json), [nuclei-intrusive](plugins/nuclei-intrusive/plugin.json) and [nuclei-default-login](plugins/nuclei-default-login/plugin.json) | `docker.io/projectdiscovery/nuclei@sha256:582d5546902e67052097cb2d07296c642d50a1afc5e44623cb038845df9a32eb` (published by ProjectDiscovery; about 350 MB) | `v3.11.1` (published 2026-08-08) | Not published by upstream (checked 2026-12-17: no `.sig`, `.att`, or OCI referrers) |
| [schemathesis](plugins/schemathesis/plugin.json) | `docker.io/schemathesis/schemathesis@sha256:708d934c8208a8f785bdf1b1610476e691f1efda0b7a3cb9ce7536d0f3280eec` (published by the Schemathesis project; about 160 MB) | `v4.33.4` (image built 2026-11-12) | Not published by upstream (checked 2026-12-17: index unsigned; child manifests hold unsigned BuildKit attestation manifests only) |
| [go-fuzz](plugins/go-fuzz/plugin.json) | `docker.io/library/golang@sha256:73ccbb50bd7aee45389a12248d61e76f144a841429551fd6208201b535b09868` (Docker Official Image; multi-arch `linux/amd64` and `linux/arm64`) | `1.27.5-alpine3.24` (published 2026-12-08) | Not published by upstream (checked 2026-12-20 in CI `cosign tree`: no `.sig`, `.att`, or OCI referrers) |
| [atheris](plugins/atheris/plugin.json) | `docker.io/library/python@sha256:e32be0e55814a08977501ca863271d9bd02443710db8f2afaf8372e2c4508530` (Docker Official Image; multi-arch `linux/amd64` and `linux/arm64`) | `3.13.17-slim-bookworm` (published 2026-10-21) | Not published by upstream (checked 2026-12-20 in CI `cosign tree`: no `.sig`, `.att`, or OCI referrers) |
| [cargo-fuzz](plugins/cargo-fuzz/plugin.json) | `docker.io/rustlang/rust@sha256:166d7cf30451ab5bc12fa29b291ec7d6f43638541c61acc8e173938b7ce45b85` (official Rust nightly toolchain image; multi-arch `linux/amd64` and `linux/arm64`) | `nightly-bookworm-2026-12-10` (published 2026-12-10) | Not published by upstream (checked 2026-12-20 in CI `cosign tree`: no `.sig`, `.att`, or OCI referrers) |
| [mobsf](plugins/mobsf/plugin.json) | `docker.io/opensecurity/mobile-security-framework-mobsf@sha256:1b45341273da0e3e520a979903b5c75a5814d165e31e3093fe20540ae70dec96` (published by OpenSecurity; multi-arch `linux/amd64` and `linux/arm64`, 746 MB download) | `v4.7.1` (published 2026-12-07; [ADR 0033](docs/adr/0033-mobile-app-targets.md), [ADR 0116](docs/adr/0116-mobile-mobsf-targets.md)) | Not published by upstream (checked 2026-12-20 in CI run `50652060140` `cosign tree` and `cosign verify`: no `.sig`, `.att`, or OCI referrers) |

The two GitHub Container Registry digests were resolved on 2026-11-19. Every pinned image's reported version is checked by `TestPinnedImageVersions` in CI.

## Pinned files

Downloaded by SiegeKit itself after the user agrees, from the publisher's GitHub releases, and checked against the exact size and SHA-256 before use ([ADR 0024](docs/adr/0024-pinned-file-downloads.md)).

| Plugin | File | Size and SHA-256 | Source of the checksum |
| --- | --- | --- | --- |
| [nuclei](plugins/nuclei/plugin.json), [nuclei-intrusive](plugins/nuclei-intrusive/plugin.json) and [nuclei-default-login](plugins/nuclei-default-login/plugin.json) | nuclei-templates `v10.5.2` (published 2026-11-12, MIT), GitHub's archive of the tag: `https://github.com/projectdiscovery/nuclei-templates/archive/refs/tags/v10.5.2.tar.gz` | 10,105,056 bytes, `016b7abbf931d4d1a851a5a568e44510dc61691dc8a5202e3b24e701515ec574` | Downloaded twice on a GitHub Actions runner on 2026-11-19, identical both times; the publisher attaches no release files ([ADR 0026](docs/adr/0026-nuclei.md)) |

| [ffuf](plugins/ffuf/plugin.json) | ffuf `2.3.0` (MIT; files in the archive dated 2026-09-09), `https://github.com/ffuf/ffuf/releases/download/v2.3.0/ffuf_2.3.0_linux_amd64.tar.gz` | 4,367,536 bytes, `b2a3c725fcb9da175159682f54d6e9149f2905b00d84d155e7efc5d599975ceb` | The publisher's `ffuf_2.3.0_checksums.txt` on the release (accompanied by a detached OpenPGP `.sig` whose signing key is not published in the repo); matched by a download on 2026-11-20 |
| [ffuf](plugins/ffuf/plugin.json) | the same, `ffuf_2.3.0_linux_arm64.tar.gz` | 3,950,470 bytes, `e2d712615d53da797ee929006e41f2df5a7960a5353133db9c150ddaa22ae4e8` | As above |
| [opengrep](plugins/opengrep/plugin.json) and [opengrep-community](plugins/opengrep-community/plugin.json) | Opengrep `2.1.0` (LGPL-2.1, published 2026-11-25, static Linux ELF binary), `https://github.com/opengrep/opengrep/releases/download/v2.1.0/opengrep_linux_x86` | 161,695,104 bytes, `d6a68a84c01a3d8ee933f60847decf1b4d0fd7791a26833b32b95922baf28974` | GitHub release API digest and direct download verified on 2026-12-11 ([ADR 0100](docs/adr/0100-opengrep-plugin.md)); release also publishes Cosign Fulcio `.sig`/`.cert` (`https://github.com/opengrep/opengrep/.github/workflows/rolling-release.yml@refs/heads/main`, OIDC `https://token.actions.githubusercontent.com`) and GitHub SLSA Build Provenance attestation |
| [opengrep](plugins/opengrep/plugin.json) and [opengrep-community](plugins/opengrep-community/plugin.json) | the same, `opengrep_linux_aarch64` | 165,911,416 bytes, `3abfc87d66f208efd143a1b408d489af934cea7d9968ab1f37dca001f9886092` | As above |
| [opengrep](plugins/opengrep/plugin.json) | mobsfscan `1.2.0` (LGPL-3.0-or-later, published 2026-11-14; pure Semgrep YAML rules under `mobsfscan/rules/semgrep`), `https://github.com/MobSF/mobsfscan/archive/refs/tags/1.2.0.tar.gz` | 178,388 bytes, `2054d5d6dc63b928c0468383242d8ae1eae88ef514cc1bbe8dc435b6a908d149` | Downloaded and hashed on 2026-12-11 ([ADR 0100](docs/adr/0100-opengrep-plugin.md), [ADR 0033](docs/adr/0033-mobile-app-targets.md) Decision 4) |
| [opengrep-community](plugins/opengrep-community/plugin.json) (opt-in) | opengrep-rules commit `f1d2b562b414783763fd02a6ed2736eaed622efa` (committed 2025-01-26; LGPL-2.1 with Commons Clause License Condition v1.0; downloaded only after explicit Commons Clause acceptance, never under `--yes`), `https://github.com/opengrep/opengrep-rules/archive/f1d2b562b414783763fd02a6ed2736eaed622efa.tar.gz` | 1,144,289 bytes, `9a5f1cd5c625418cc1c776120123e2d4371df9bb66e099426b17c3488e13619d` | Downloaded and hashed on 2026-12-11 ([ADR 0101](docs/adr/0101-opengrep-community-rules.md)) |
| [atheris](plugins/atheris/plugin.json) (opt-in) | Atheris `3.1.0` (Apache-2.0; compiled reproducibly from `google/atheris@352d5f29d811e0b51807ca57ed5551dd08ece528` source tarball SHA-256 `df444341ce94a116757b9f9a56c174a5a9f0d4285f07242451aa0acbe641262b` by [`tools/fuzz-bundles/build.sh`](tools/fuzz-bundles/build.sh)), `https://github.com/Gobbuwu/SiegeKit/releases/download/tools-fuzz-2026-12-20/atheris-3.1.0-cp313-linux-amd64.tar.gz` | 14,924,909 bytes, `79b5a066a14887c9e4c8fee803b04a98f9cc71bfaab840ec9286dfc2672490bf` | Reproducibly built identically twice across CI runs `50597066737` and `50597567513` (`SHA256SUMS` on `tools-fuzz-2026-12-20`, [ADR 0114](docs/adr/0114-fuzzing-plugins.md)) |
| [atheris](plugins/atheris/plugin.json) (opt-in) | the same, `atheris-3.1.0-cp313-linux-arm64.tar.gz` | 14,498,890 bytes, `14849b48b0254656738f7b2ffa3e02c0359a3efe47367da0c8571bd4b1cbd784` | As above |
| [cargo-fuzz](plugins/cargo-fuzz/plugin.json) (opt-in) | cargo-fuzz `0.13.2` + vendored `libfuzzer-sys` / `arbitrary` crates (MIT OR Apache-2.0; compiled reproducibly from `rust-fuzz/cargo-fuzz` tag `0.13.2` source tarball SHA-256 `88e179805e4fe4c9903720a004ef6903b0f28b27a22e74660cd72f58612f6b46` by [`tools/fuzz-bundles/build.sh`](tools/fuzz-bundles/build.sh)), `https://github.com/Gobbuwu/SiegeKit/releases/download/tools-fuzz-2026-12-20/cargo-fuzz-0.13.2-bundle-linux-amd64.tar.gz` | 2,925,321 bytes, `b0deb90cac64b9f96ef2bd2e89d9e9b3ac98a66fff1e616e1777fce7f3f49016` | Reproducibly built identically twice across CI runs `50597066737` and `50597567513` (`SHA256SUMS` on `tools-fuzz-2026-12-20`, [ADR 0114](docs/adr/0114-fuzzing-plugins.md)) |
| [cargo-fuzz](plugins/cargo-fuzz/plugin.json) (opt-in) | the same, `cargo-fuzz-0.13.2-bundle-linux-arm64.tar.gz` | 2,895,061 bytes, `a0b0f7ed2f275d16c0740a2c42bf21016ab5fa69996e4731ab6ce870b0373677` | As above |

ffuf and opengrep run in the relay's pinned Alpine image (`docker.io/library/alpine@sha256:f59abe65…`, ADR 0021).

## Shipped data

Part of SiegeKit's binary, copied byte for byte ([ADR 0027](docs/adr/0027-ffuf.md), [ADR 0034](docs/adr/0034-weak-passwords.md)).

| Used by | File | Source | License |
| --- | --- | --- | --- |
| [ffuf](plugins/ffuf/plugin.json), local targets | [`internal/wordlists/seclists-common.txt`](internal/wordlists/seclists-common.txt) | [SecLists](https://github.com/danielmiessler/SecLists) `Discovery/Web-Content/common.txt`, tag `2026.2` (commit `145f1f45ba7bc5fd6b3966d3a79bf95654deb20e`), 38,536 bytes, SHA-256 `47fb86ca6fb3f97e5491161581900d6d99851fb16764eacddf16aa85617c956a` | MIT, Copyright (c) 2018 Daniel Miessler; full text in [`internal/wordlists/SECLISTS-LICENSE`](internal/wordlists/SECLISTS-LICENSE) |
| Built-in `weak-passwords` check ([ADR 0034](docs/adr/0034-weak-passwords.md)) | [`internal/checks/data/seclists-10k-most-common.txt`](internal/checks/data/seclists-10k-most-common.txt) | [SecLists](https://github.com/danielmiessler/SecLists) `Passwords/Common-Credentials/10k-most-common.txt`, tag `2026.2` (commit `145f1f45ba7bc5fd6b3966d3a79bf95654deb20e`), 73,026 bytes, SHA-256 `68782d6a4a19a4768d5f15dd66bd534e7a33055cc755411e33f16d18c50fdcce` | MIT, Copyright (c) 2018 Daniel Miessler; full text in [`internal/wordlists/SECLISTS-LICENSE`](internal/wordlists/SECLISTS-LICENSE) |

## Test fixtures (CI only)

These run only in SiegeKit's own CI. They are not shipped or downloaded by SiegeKit.

| Fixture | Image | Tag resolved | License |
| --- | --- | --- | --- |
| [OWASP Juice Shop](https://github.com/juice-shop/juice-shop), scanned by URL in the [real-repo gate](.github/workflows/gate.yml) (M2.4b) | `docker.io/bkimminich/juice-shop@sha256:9bbaecc41791f00b002bc65931cc5ff355fbdb941fa72b06558c18dace43197b` (published under the maintainer's Docker Hub account; image labels name OWASP as vendor and source revision `266448a`, the commit the gate's source scan pins) | `v20.4.0` (resolved 2026-11-19; the app inside reports `20.4.0-SNAPSHOT`) | MIT (image label and `package.json`) |
| Firebase Storage emulator's runtime, in the [storage gate](.github/gate/storage/gate.sh) (ADR 0059) | `docker.io/library/eclipse-temurin@sha256:d77e090ae1f6970c047b443c6f0a6c1358b0426d44432bb5a7753408cd43de0d` (Docker official image; `IMPLEMENTOR="Eclipse Adoptium"`) | `21-jre`, Java `21.0.13.1+2-LTS` (resolved 2026-11-23) | GPL-2.0 with the Classpath Exception (`legal/java.base/LICENSE` in the image) |
| Firebase Storage emulator, storage gate (ADR 0059) | npm `firebase-tools`, pinned in [`package-lock.json`](.github/gate/storage/package-lock.json), with its rules runtime `cloud-storage-rules-runtime-v1.1.3.jar` checked by SHA-256 | `15.37.0` | MIT (npm) |
| The storage gate's two apps, built with esbuild (ADR 0059) | npm `firebase`, `@supabase/supabase-js`, `esbuild`, pinned in the same lockfile | `12.19.0`, `2.49.4`, `0.25.0` | Apache-2.0, MIT, MIT (npm) |
| Supabase Storage, storage gate (ADR 0059) | `docker.io/supabase/storage-api@sha256:8a211c1024d661aafee98178d26a2da8d1f43d0b9cddb76b0d6445bee70acdaa` | `v1.94.2` | ISC (`/app/package.json` in the image) |
| Supabase's database, storage gate (ADR 0059) | `docker.io/supabase/postgres@sha256:d15ecf03474e4f5437002f3951f758b8fbfb182c3be311a998873c768ff53d37` | `15.19.0.019` (PostgreSQL 15.19) | PostgreSQL itself: PostgreSQL License; the image has no license file of its own (unverified beyond that) |

Trivy's, OSV-Scanner's, and Grype's vulnerability databases are not pinned: `siegekit update` lets each tool download its offline database from its publisher (ADR 0014, ADR 0098, ADR 0099).

## All tools

| Tool | Purpose | Latest version seen | License | Status |
| --- | --- | --- | --- | --- |
| [Semgrep CE](https://github.com/semgrep/semgrep) | SAST | 1.186.0 | LGPL-2.1 | Not planned; Opengrep chosen instead (its rules allow only internal business use) |
| [Semgrep community rules](https://github.com/semgrep/semgrep-rules) | SAST rules | n/a | [Semgrep Rules License v1.0](https://semgrep.dev/legal/rules-license): "only for your own internal business purposes", no distribution | Not bundled; needs a decision before any download |
| [Opengrep](https://github.com/opengrep/opengrep) and [opengrep-rules](https://github.com/opengrep/opengrep-rules) | SAST, many languages | 2.1.0 | Engine LGPL-2.1; SiegeKit JS/TS + LLM05 rules Apache-2.0; mobsfscan rules LGPL-3.0-or-later; opengrep-rules LGPL-2.1 with Commons Clause | Engine + Apache-2.0 + mobsfscan rules pinned (`opengrep`, M2.9, ADR 0100); `opengrep-rules` pinned in opt-in `opengrep-community` after Commons Clause acceptance (M2.9, ADR 0101) |
| [Bandit](https://github.com/PyCQA/bandit) | SAST, Python | 1.9.4 | Apache-2.0 | Pinned (M1) |
| [gosec](https://github.com/securego/gosec) | SAST, Go | 2.30.0 | Apache-2.0 | Pinned (M1) |
| [OSV-Scanner](https://github.com/google/osv-scanner) | Dependency vulnerabilities | 2.7.1 | Apache-2.0 | Pinned (M2.8, ADR 0098) |
| [Syft](https://github.com/anchore/syft) | SBOM | 1.57.2 | Apache-2.0 | Pinned (M2.8, ADR 0099) |
| [Grype](https://github.com/anchore/grype) | Vulnerabilities, dependencies | 0.122.1 | Apache-2.0 | Pinned (M2.8, ADR 0099) |
| [Trivy](https://github.com/aquasecurity/trivy) | Images, IaC, dependencies | 0.76.2 | Apache-2.0 | Pinned (M1, dependencies) |
| [Gitleaks](https://github.com/gitleaks/gitleaks) | Secrets | 8.30.1 | MIT | Pinned (M1) |
| [TruffleHog](https://github.com/trufflesecurity/trufflehog) | Secrets with verification | 3.99.9 | AGPL-3.0 | Optional |
| [Checkov](https://github.com/bridgecrewio/checkov) | IaC | 3.4.5 | Apache-2.0 | Pinned (M1) |
| [KICS](https://github.com/Checkmarx/kics) | IaC | not checked | Apache-2.0 | Later |
| [Hadolint](https://github.com/hadolint/hadolint) | Dockerfiles | not checked | GPL-3.0 | Optional |
| [ZAP](https://github.com/zaproxy/zaproxy) | DAST | 2.17.0 | Apache-2.0 | Pinned (M2) |
| [Nuclei](https://github.com/projectdiscovery/nuclei) and [templates](https://github.com/projectdiscovery/nuclei-templates) | DAST, known CVEs | 3.11.1, templates 10.5.2 | MIT | Pinned (M2.5b) |
| [ffuf](https://github.com/ffuf/ffuf) | Content discovery | 2.3.0 | MIT | Pinned (M2.5c) |
| [Schemathesis](https://github.com/schemathesis/schemathesis) | API fuzzing | 4.33.4 | MIT | Pinned (M2.5d) |
| [sqlmap](https://github.com/sqlmapproject/sqlmap) | SQL injection | 1.10.12 | GPL-2.0-or-later with custom copyright-holder preamble asserting that any non-GPL program that executes sqlmap and parses its results is a GPL derived work (`LICENSE` lines 17–40) | Excluded (M2.10, ADR 0108) |
| [Nikto](https://github.com/sullo/nikto) | Web server checks | 2.6.1 | GPL-3.0 (code); `db_tests` database is non-GPL and "may not be used with any software product without written permission from Chris Sullo" | Excluded (M2.10, ADR 0108) |
| [Atheris](https://github.com/google/atheris) | Python fuzzing | 3.1.0 | Apache-2.0 | Pinned (M3, opt-in `--fuzz`, ADR 0114) |
| [cargo-fuzz](https://github.com/rust-fuzz/cargo-fuzz) | Rust fuzzing | 0.13.2 | MIT OR Apache-2.0 | Pinned (M3, opt-in `--fuzz`, ADR 0114) |
| [Go native fuzzing](https://go.dev/doc/security/fuzz/) | Go fuzzing | 1.27.5 | BSD-3-Clause | Pinned (M3, opt-in `--fuzz`, ADR 0114) |
| [MobSF](https://github.com/MobSF/Mobile-Security-Framework-MobSF) | Mobile static analysis (`.apk`, `.aab`, `.ipa`) | 4.7.1 | GPL-3.0-only (executed as an isolated container server over loopback in `--network none`; JSON parsed, no code linked; [ADR 0003](docs/adr/0003-wrap-external-tools.md)) | Pinned (M3, [ADR 0033](docs/adr/0033-mobile-app-targets.md), [ADR 0116](docs/adr/0116-mobile-mobsf-targets.md)) |
| [AFL++](https://github.com/AFLplusplus/AFLplusplus) | Native fuzzing | not checked | AGPL-3.0-or-later (afl-fuzz) | Excluded (M3, ADR 0114) |
| [garak](https://github.com/NVIDIA/garak) | LLM prompt-injection probing | 0.17.1 | Apache-2.0 | Optional (M3) |
| [promptfoo](https://github.com/promptfoo/promptfoo) | LLM prompt-injection probing | 0.126.0 | MIT | Optional (M3) |
| [hashcat](https://github.com/hashcat/hashcat) | Hash strength audit, GPU | 8.0.0 | MIT | Optional (M3) |
| [John the Ripper](https://github.com/openwall/john) | Hash strength audit, CPU | not checked | Mixed, per file | Optional (M3) |
| [Nmap](https://github.com/nmap/nmap) | Port and service discovery | not checked | Nmap Public Source License (not OSI-approved) | Not planned. SiegeKit never runs tools installed on the host (ADR 0016) |
| [CodeQL CLI](https://github.com/github/codeql-cli-binaries) | SAST | not checked | GitHub CodeQL Terms and Conditions (not open source) | Excluded |
