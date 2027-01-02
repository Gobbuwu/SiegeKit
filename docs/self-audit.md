# SiegeKit 1.0 Self-Audit Gate Report

- Date: 2027-01-01
- Candidate baseline commit: `5a1c60a97541cf17a0dd5d4aeb59e179a909b5b1` (`PR #180` / [`v1.0.0-rc.3`](https://github.com/Gobbuwu/SiegeKit/releases/tag/v1.0.0-rc.3); followed by this zero-code `DoD 4`/`5` sign-off PR ahead of tagging `v1.0.0`)
- Gate criteria: [DoD 4](definition-of-done-1.0.md#4-m4-10-release) and [DoD 5 (Self-audit gate)](definition-of-done-1.0.md#5-self-audit-gate)
- Status: **Complete** — signed off by owner on `2027-01-01`. Automated code, supply-chain (including 7-day age maturation of both `tools-fuzz-2026-12-20` on `2026-12-27T07:45:00Z` and `tools-hashcat-2026-12-25` on `2027-01-01T05:17:28Z`), fuzzing, release verification (`v1.0.0-rc.3` `52448785390` `7/7`), multi-platform E2E, `5/5` consecutive `v1.0.0-rc.3` `RC soak` + `Real-repo gate` cycles (`2026-12-29` through `2027-01-01` per the owner's `2026-12-29` soak-window amendment), owner `--deployed` staging E2E (`2026-12-28`), owner own-project usage (`2026-12-28`), trust-boundary review, deep security scan gates (`0` open High or Critical issues), and ADR 0121 static noise reduction (`PR #180`) are complete. External lawyer sign-off was waived for the non-commercial open-source `1.0` release by owner decision on `2026-12-26` ([legal-review-packet.md](legal-review-packet.md); deferred until any commercial offering).

## Summary of the 7 DoD 5 Gate Items

| # | DoD 5 Gate | Evidence | Status |
| --- | --- | --- | --- |
| 1 | Self-scan (repo + release binaries) | [`.github/self-scan.sh`](../.github/self-scan.sh) in `CI` (`51949850187`, `51987092770`, `52422352048`; post-merge `main` `51957887378`, `51994765357`, `52441864677`) + `verify-linux` unpacked 4-platform archive scan in [`.github/workflows/release.yml`](../.github/workflows/release.yml) (`51957897020`, `52057364314`, `52448785390`) | Complete (`0` shipped findings) |
| 2 | Fuzzing (`>= 1h` per target + corpora) | [`.github/workflows/fuzz-audit.yml`](../.github/workflows/fuzz-audit.yml): initial run `51957890028` (`29/30` shards / `58/59` targets × `1h`, caught `FuzzFFUF` `httP://0` -> fixed in `PR #172`); full re-run `51994769447` across all `59` targets in `30` shards × `1h` on `e071b22` (`docs/fuzz_audit_workflow_test.go`) | Complete (`30/30` shards green) |
| 3 | Trust-boundary review | Line-by-line review of boundaries `B1`–`B7` and [threat-model.md](threat-model.md) rows `T1`–`T37`; regressions tested and merged in `PR #171` (`016452b`) and `PR #172` (`e071b22`) | Complete |
| 4 | Supply chain (`govulncheck`, SBOM, reproducible build, digests, signatures, 7-day rule) | Dual independent build comparison + `govulncheck` + CycloneDX SBOM + Cosign OIDC + SLSA provenance in [`release.yml`](../.github/workflows/release.yml) (`51957897020`, `52057364314`, `52448785390`); `.github/verify-signatures.sh`; `tools-fuzz-2026-12-20` matured `2026-12-27`; `tools-hashcat-2026-12-25` matured `2027-01-01T05:17:28Z` | Complete (all pinned dependencies & tool bundles >= 7 days old) |
| 5 | End-to-end matrix (Docker & rootless Podman) | Linux `amd64`/`arm64` (`Real-repo gate` `51949850179`, `51987092774`, `52104849217`, `52422352058`, `52433438959`, `53147602384`, `140/140`); Intel macOS Colima (`macos-colima.yml` `51939034198`, `51987092794`, `52057316961`, `52433438958`, `52441864548`); negative tests (`CI` `51949850187`, `52057317022`, `52422352048`, `52441864677`); owner `--deployed` + own-project WSL2 E2E (`2026-12-28`, Docker Desktop `29.9.3` & rootless Podman `4.9.3`) | Complete; Apple-chip macOS listed untested per DoD 5 |
| 6 | Deep security scan | Multi-agent code audit of `main` (`PR #171`, `17` findings) + 1h fuzz audit finding (`PR #172`, `1` `ffuf` finding); all `18` verified findings fixed with regression tests | Complete (`0` open High/Critical) |
| 7 | Write-up & owner sign-off | This document + [milestones/M4.md](milestones/M4.md) + [milestones/m4-triage-2026-12-28.md](milestones/m4-triage-2026-12-28.md) + [definition-of-done-1.0.md](definition-of-done-1.0.md) + non-blocking limits `#176`–`#178` | Complete (owner signed off `2027-01-01`) |

---

## 1. Self-Scan (Repository and Release Binaries)

- **Repository scan ([`.github/self-scan.sh`](../.github/self-scan.sh)):** Runs on every `ubuntu-latest` CI leg (`CI` `51949850187`, `ADR 0080`, `ADR 0098`, `ADR 0099`). Splits tracked files cleanly into `deps` (blocking SCA via `trivy`, `osv-scanner`, `syft`, `grype`), `code` (all non-SCA checks across the full working tree), and `fixtures` (`.github/gate` isolated test targets only), requiring `status == "ran"` on all 4 SCA tools, valid `sbom.cdx.json`, and exit code `0` (`--fail-on info`).
- **Release binaries scan ([`.github/workflows/release.yml`](../.github/workflows/release.yml) `verify-linux`):** Unpacks all four cross-compiled release tarballs (`linux/amd64`, `linux/arm64`, `darwin/amd64`, `darwin/arm64`) produced by reproducible build A and runs `./siegekit scan --yes --update --fail-on info --no-save` across the unpacked binaries and bundled legal/documentation files. Requires `0` findings, `trivy`, `osv-scanner`, `syft`, `grype`, and `gitleaks` at `status == "ran"`, and zero unskipped/incomplete failures (verified in `release.yml` dry-run `51957897020` and enforced by [`docs/release_workflow_test.go`](release_workflow_test.go)).

---

## 2. Fuzzing (`>= 1h` per Target and Real-Output Seed Corpora)

Every parser and input boundary (`59` `func Fuzz*` targets across `33` packages) runs for `-fuzztime=1h` per target across `30` parallel `ubuntu-latest` shards in [`.github/workflows/fuzz-audit.yml`](../.github/workflows/fuzz-audit.yml), enforced 1-to-1 against the repository's `func Fuzz*` AST declarations by [`docs/fuzz_audit_workflow_test.go`](fuzz_audit_workflow_test.go). Seed corpora across M2, M3, and M4 parsers incorporate real tool outputs and adversarial edge cases (`mobsf`, `hashcat`, `fuzz`, `imagetar`, `aiendpoint`, `osv`, `syft`, `grype`, `trivy`, `gitleaks`, `gosec`, `bandit`, `checkov`, `nuclei`, `zap`, `schemathesis`, `authz`, `graphql`, `websocket`, `target`, `waiter`, and `egress`).

- **1-hour audit runs:**
  - Initial run [`51957890028`](https://github.com/Gobbuwu/SiegeKit/actions/runs/51957890028) on `016452b`: `29/30` shards completed clean (`58/59` fuzz targets × `1h`, including shard 11 `FuzzParseGoFuzz` at `50,540,710` execs); shard 11 `FuzzFFUF` uncovered a bug after `42m53s` (`87,854,212` execs) where `"httP://0"` lowercased `u.Scheme` inside `net/url.Parse` while keeping raw mixed-case `"httP://0"` in `Location.URI` and `Message`. Fixed in `PR #172` (`e071b22`).
  - Full post-fix run [`51994769447`](https://github.com/Gobbuwu/SiegeKit/actions/runs/51994769447) on `e071b22`: `30/30` shards completed `success` (`59/59` `func Fuzz*` targets × `1h`, `0` crashes or hangs).
- **Per-PR CI regression gate:** Every CI run also executes all `59` fuzz targets across two sharded jobs (`Fuzz parsers (1/2)` and `(2/2)`) at `-fuzztime=15s` on `ubuntu-latest`.

---

## 3. Trust-Boundary Line-by-Line Review ([threat-model.md](threat-model.md))

Each boundary `B1`–`B7` and threat row `T1`–`T37` in [docs/threat-model.md](threat-model.md) was audited line by line against the Go implementation and regression tests:

| Boundary | Rows Covered | Core Enforcement & Regression Proof |
| --- | --- | --- |
| `B1` CLI & inputs | `T1`, `T2`, `T15`, `T20`, `T24`–`T29`, `T31` | Argv-only execution (`internal/sandbox`); target classification & typed confirmation prompts (`internal/target`, `internal/urlcheck`, `cmd/siegekit/urltarget.go`, `TestURLChecksGolden`, `TestScanHelpGolden`); `SIEGEKIT_LOGIN_PASSWORD` & `SIEGEKIT_EXTRA_HEADERS` secret handling (`hideableSessionValues`, `TestScanURLHidesSessionSecrets`); `os.Lstat` + `O_NOFOLLOW` + depth/file-count caps in `internal/checks` & `internal/hashcat`. |
| `B2` Sandbox & waiter | `T5`, `T6`, `T30`, `T32` | Non-root `65532:65532`, `--cap-drop ALL`, `no-new-privileges`, read-only target mounts (or isolated `ScratchDir/repo` for offline fuzzing), `noexec` `/tmp` & `/dev/shm` (`TestSameSandboxOnEveryEngine`, `TestExecTmpOnEveryEngine`, opt-in `--zap-browser` isolation in `TestRunURLZAPBrowserSandboxIsolation`); `internal/imagetar` `os.OpenRoot` + `openArchiveNoFollow` (`O_NOFOLLOW`) extraction caps; `internal/mobsf` FairPlay Mach-O pre-flight refusal (`TestCheckUnencryptedIPA`); `internal/waiter` PID-1 `cgroup.procs` accounting, OOM score adjustment, status-inode guard (`os.SameFile`), and host-page block watch (`TestScanURLHostBlocked`). |
| `B3` Egress & relay | `T3`, `T4`, `T13`, `T16`, `T18`, `T19`, `T21`, `T35`–`T37` | Verified-IP pinning and link-local/private blocking (`internal/target/url.go` `Unmap`, `internal/egress/egress.go` `validateDirectConfig`, `TestScanURLDeployed`, `TestDirectCallsValidateConfig`, `TestConnectURLHostMismatchRefused`, `TestSessionBlocked`); Linux `--network none` Unix-socket relay (`TestRelayStartStop`) and macOS Colima TLS 1.3 + 256-bit constant-time token relay (`internal/relay/token.go`, `internal/sandbox/darwin_relay.go`, `internal/waiter/waiter.go`, `TestDarwinListenEgressAndRelayLifecycle`, `ADR 0119`); deployed-mode GET/HEAD restriction, `10 req/s` / `MaxServerErrors: 10` (`TestHungTargetStops`), and local-only enforcement (`write.go`, `TestDeployedNoControl`, `TestOriginTestConsent`, `recheck`). |
| `B4` Parsers & reports | `T7`, `T8`, `T9`, `T17`, `T18`, `T22`, `T34` | Bounded single-object JSON/XML/log parsers across all 23 plugins + native checks (`fuzzed` in `fuzz-audit.yml`); CSP & HTML escaping (`TestHTMLEscapesToolOutput`); single-pass `[]byte` redaction in `internal/report/hide.go` covering exported and unexported fields (`TestHideEveryField`); ADR 0063 Gitleaks `.gitleaks.toml` ordering + image ignore refusal (`T22`); single `compare` / `content` engine (`TestCompareOnly`, `ADR 0093` 12-read escalation); `check-by-hand`, `refuted`, and `inconclusive` separation. |
| `B5` Supply chain downloads | `T10`, `T19`, `T23` | `data.allowedHosts` strict hostname matching + `allowlistProxy` (`TestAllowlistProxyAllowsMatchingHTTPS`, `TestAllowlistProxyBlocksNonPublicIPsAndFallsBackDualStack` on Linux & macOS); HTTPS GitHub-host download restriction + exact byte length & SHA-256 verification before unpack (`internal/deps`, `TestPlanAndInstall`, `TestInstallPullFailure`); bounded stall/retry limits (`TestInstallStopsAfterStall`, `TestPullHidesSignedURL`, `ADR 0081`, `ADR 0086`). |
| `B6` Source & CI/CD | `T11`, `T12`, `T33` | 40-hex commit-SHA pinned GitHub Actions, read-only default `permissions`, `persist-credentials: false` (`TestWorkflowSupplyChain`); `.github/verify-signatures.sh`; reproducible dual-build + Cosign + SLSA provenance (`.github/workflows/release.yml`, `docs/release_workflow_test.go`). |
| `B7` Non-target hosts | `T24`–`T29`, `T31` | `--backend-url`, `--storage-url`, and `--mail-catcher` provenance/key checks (`internal/backend`, `internal/storage`, `cmd/siegekit/urltarget.go`), refusing `service_role`/`sb_secret_` keys and omitting target `SIEGEKIT_EXTRA_HEADERS` (`TestScanURLExtraHeaders`, `TestExtraHeadersSessionNames`, `TestWellKnownExtraHeader`); append-only local audit log (`T14`, `internal/audit`). |

---

## 4. Supply Chain Re-Verification

- **Pinned digests & signatures:** `17` container image rows (`16` unique pinned OCI digests across `amd64`/`arm64`, plus Cosign in the intro) and all pinned binary/archive assets match [THIRD_PARTY.md](../THIRD_PARTY.md) verbatim (`TestWorkflowSupplyChain`). Upstream Cosign signatures/attestations are re-verified in CI via [`.github/verify-signatures.sh`](../.github/verify-signatures.sh) (`trivy`, `bandit`, `gosec`, `checkov`); unsigned upstream publishers are documented in [THIRD_PARTY.md](../THIRD_PARTY.md).
- **Reproducible tool bundles & 7-day adoption delay:**
  - Every Linux/macOS binary & archive is built offline using `-mod=vendor` (`go.yaml.in/yaml/v3` v3.0.6), `CGO_ENABLED=0`, `-trimpath`, `-buildvcs=false`, `-buildid=`, deterministic `SOURCE_DATE_EPOCH`, and `gzip -n` (`.github/workflows/release.yml`).
  - Previously pinned upstream images/archives are > 7 days old. Both SiegeKit-built reproducible tool releases cut during M3 have now completed their 7-day supply-chain maturation delay:
    - [`tools-fuzz-2026-12-20`](https://github.com/Gobbuwu/SiegeKit/releases/tag/tools-fuzz-2026-12-20) (`publishedAt` `2026-12-20T07:45:00Z`) reached 7 days on `2026-12-27T07:45:00Z` (**matured**).
    - [`tools-hashcat-2026-12-25`](https://github.com/Gobbuwu/SiegeKit/releases/tag/tools-hashcat-2026-12-25) (`publishedAt` `2026-12-25T05:17:28Z`) reached 7 days on `2027-01-01T05:17:28Z` (**matured**).
- **Vulnerability scan, SBOM, & reproducible release verification:** `.github/workflows/release.yml` (`51957897020` dry-run; `52448785390` on `v1.0.0-rc.3`, `7/7` green) executes `govulncheck@v1.9.0` on Go `1.27.5` and `./...`, compares `build-a` vs `build-b` (`linux/amd64`, `linux/arm64`, `darwin/amd64`, `darwin/arm64`) byte-for-byte with `cmp`, generates CycloneDX SBOM `siegekit-sbom.cdx.json`, signs artifacts with keyless Cosign OIDC (`*.sigstore.json`) and SLSA build provenance (`actions/attest-build-provenance`), and verifies checksums/signatures/quick-scan/release-binaries self-scan on clean `ubuntu-latest` and `macos-latest` runners. Recorded dry-run `SHA256SUMS`:
  - `siegekit_v0.99.0-dryrun_linux_amd64.tar.gz`: `7f1acb9aa5803a24125ed7908fd36adc096531e293aa87843926a668ea2c29aa`
  - `siegekit_v0.99.0-dryrun_linux_arm64.tar.gz`: `64931c1e959aefbd007c7aae3df5de2650ebf4b75c894361d64c9b12c53d216d`
  - `siegekit_v0.99.0-dryrun_darwin_amd64.tar.gz`: `e1988f602a7070f2f394e69445c06366129a1c488e3486c6928d0e3c8a2d7c29`
  - `siegekit_v0.99.0-dryrun_darwin_arm64.tar.gz`: `e579d0e0ea2723948e50867c80a89d681b54e8f0774a9307b61febc7bac72e6e`

---

## 5. End-to-End Platform & Engine Matrix

| Platform & Engine | Scope Verified | Evidence |
| --- | --- | --- |
| Linux `amd64` — rootless Podman `5.7.0`, cgroup v2 | Full unit + container suite, negative egress/target tests, self-scan, `Real-repo gate` (`Juice Shop`, `Gitea`, `Kanboard`, `Rocket.Chat`, `Next.js`, `storage`, `pages`, `mail`, `logins`, `headers`), M3/M4 fixtures | `CI` `51949850187`, `52422352048`, `52441864677`, `Real-repo gate` `51949850179`, `52422352058`, `53147602384` (`140/140`) |
| Linux `amd64` — rootful Docker `29.4.2`, cgroup v2 | Same full suite + clean-runner release verification + release-binaries self-scan | `CI` `51949850187`, `52422352048`, `52441864677`, `Real-repo gate` `51949850179`, `52422352058`, `53147602384`, `Release` `51957897020`, `52057364314`, `52448785390` |
| Linux `arm64` — rootless Podman `4.9.3`, cgroup v2 | Same full suite + `Real-repo gate` (`arm64` jobs) | `CI` `51949850187`, `52422352048`, `52441864677`, `Real-repo gate` `51949850179`, `52422352058`, `53147602384` |
| Linux `arm64` — rootful Docker `28.0.4`, cgroup v2 | Same full suite + `Real-repo gate` (`arm64` jobs) | `CI` `51949850187`, `52422352048`, `52441864677`, `Real-repo gate` `51949850179`, `52422352058`, `53147602384` |
| macOS Intel (`macos-15-intel`) — Colima | `TestDescribe`, `TestContainerUpdateAllowlist`, live `--network none` TLS 1.3 + 256-bit-token relay URL scan (`ffuf`, `served-secrets`, `public-maps`, `4,756` HTTP requests, `0` refusals), release clean-runner verification | `macOS Colima container tests` `51939034198`, `51949850280`, `52422352066`, `52441864548`, `Release` `51957897020`, `52057364314`, `52448785390` |
| macOS Apple silicon (arm64) | Untested locally (no runner or hardware available yet; non-container Go tests & cross-compile run in CI) | Listed untested per [DoD 5](definition-of-done-1.0.md#5-self-audit-gate) until owner test |
| Deployed target (`--deployed`) staging E2E & own-project WSL2 verification | Verified `2026-12-28` on `v1.0.0-rc.2` (`f52a839`, WSL2 Ubuntu 24.04 `x86_64`, cgroup v2) by owner against Vercel Pro + Supabase staging copy of Porchlet on both **Docker Desktop `29.9.3` (rootful)** and **Podman `4.9.3` (rootless)**: identical `0` confirmed / `83` tool findings (all `83` hand-reviewed, `0` Porchlet weaknesses; Nuclei `262` unrun templates gap); separate `backend-live` with public key tried `7` tables in `31` requests (`7` refused, `0` findings); own-project repo scan of Porchlet (rootless Podman `4.9.3`: exit `3`, `53` findings [`6` high, `11` medium, `36` low — all in tests/CI/dev scripts, `0` app code], `12/13` checks ran, `gosec` `no-files`); `-race -p 1` container suite: `61/61` packages on Podman `4.9.3`, `60/61` on Docker Desktop `29.9.3` ([`#176`](https://github.com/Gobbuwu/SiegeKit/issues/176)) | Complete (`2026-12-28`; `login-throttle`, `rate-limit`, `access-control` not given target inputs in staging run) |

---

## 6. Deep Security Scan & Fuzz Audit Findings (`PR #171` `016452b` & `PR #172` `e071b22`)

Multi-agent security inspection of `main` (`PR #171`, `17` findings) plus the 1h fuzz audit (`PR #172`, `1` `ffuf` parser finding) produced `18` actionable findings across parsers, container/image handling, authentication/authorization checks, egress proxy, verification, and report redaction. Every finding below was fixed with unit/regression tests, leaving `0` open High or Critical issues:

| # | Area | Severity | Issue Verified & Fix Implemented (`016452b`) | Regression Test |
| --- | --- | --- | --- | --- |
| 1 | `internal/mobsf/ipa.go` | High | Thin Mach-O header count bounds, non-64 header skip size, fat-binary slice range/integer overflow, and zero-slice handling could misread FairPlay `cryptid` or truncate inspection | `internal/mobsf/mobsf_test.go` |
| 2 | `internal/imagetar` | High | Archive extraction opened user-supplied tar path without `O_NOFOLLOW`, risking symlink redirection outside `OpenRegularArchive` | `internal/imagetar/open_unix.go`, `open_other.go`, `imagetar_test.go` |
| 3 | `internal/egress/egress.go` | High | Direct HTTP clients could omit pinned-address / scheme / TLS checks unless validated consistently; `validateDirectConfig` enforced before transport use + `CONNECT` `r.URL.Host` verification | `internal/egress/egress_test.go` |
| 4 | `internal/egress/websocket.go` | Medium | `Upgrade(...)` omitted `validateDirectConfig(cfg)` validation before opening WebSocket connections; added `validateDirectConfig(cfg)` guard at `Upgrade` entry | `internal/egress/egress_test.go` |
| 5 | `internal/target/url.go` | Medium | IPv4-mapped IPv6 addresses (`::ffff:127.0.0.1`) required `.Unmap()` before loopback/private/blocked classification | `internal/target/target_test.go` |
| 6 | `internal/verify/verify.go` | Medium | Token comparison, `.well-known` host validation, and `os.Lstat` regular-file verification needed `subtle.ConstantTimeCompare` and strict host/link checks | `internal/verify/verify_test.go` |
| 7 | `internal/fuzz/discover.go` | High | `go-fuzz` / `cargo-fuzz` package and target names starting with `-` could pass as tool flags instead of positional names (`hasLeadingDashComponent`) | `internal/fuzz/discover_test.go` |
| 8 | `cmd/siegekit/urltarget.go` | High | `SIEGEKIT_SESSION_B`, `SIEGEKIT_SESSION_C`, `SIEGEKIT_SESSION_CODE`, and HAR Cookie/Authorization secret tokens needed dedicated extraction and redaction (`hideableSessionValues`, `hideableHARSessionValues`) | `cmd/siegekit/urltarget_test.go` (`TestScanURLHidesSessionSecrets`) |
| 9 | `internal/runner/url.go` | Medium | URL findings emitted without `Hide` could expose sibling credential substrings before CLI finish; added `RedactCredentialsSlice` call | `internal/runner/url_test.go` |
| 10 | `internal/report/hide.go` | Medium | `hide()` masked `[]byte` slices with sequential `bytes.ReplaceAll` loops risking multi-pass distortion; replaced with single-pass `r.Replace` matching string fields | `internal/report/hide_test.go` |
| 11 | `internal/authz/write.go` | High | GraphQL operation classifier (`graphQLOp`) could be fooled by `"""..."""` triple-quoted block strings, comments, or fragment names (`sanitizeGraphQLDoc`), plus CSRF/echo/lockout/ID fixes | `internal/authz/write_test.go`, `graphql_reads_test.go` |
| 12 | `internal/authz/write_rpc.go` | Medium | SockJS frame envelopes with multi-element arrays (`sockJSArray`) and `actionJSONMethod` envelopes needed strict unpacking without panic or false method names | `internal/authz/write_test.go` |
| 13 | `internal/authz/websocket_reads.go` | Medium | Outbound setup frames on WebSocket channels could trigger account lockouts unless screened by `wsSetupIsLockout` before replay | `internal/authz/websocket_reads_test.go` |
| 14 | `internal/gosec/gosec.go` | Medium | Unbounded gosec log reads / SSA directory lists needed `MaxLogBytes` (`64 MiB`), `maxSSASkipped` (`1024`), and `logparse` control-character sanitization in `SSAReason` | `internal/gosec/gosec_test.go` |
| 15 | `internal/bandit`, `grype`, `trivy`, `osv` | Medium | Log/warning and metadata strings (`bandit` skip reasons, `grype` titles/URIs/versions, `trivy` rule/secret titles, `osv` fixed versions) needed consistent `logparse` sanitization & UTF-8 bounds | `bandit_test.go`, `grype_test.go`, `trivy_test.go`, `osv_test.go` |
| 16 | `internal/hashcat/hashcat.go` & `internal/htmltag/htmltag.go` | Low | `hashcat` input parser needed `report.MaxGaps` gap cap with `GapOverLimit` summary instead of overflowing `out.Gaps`; `htmltag` needed guard for negative `maxValue` | `hashcat_test.go`, `htmltag_test.go` |
| 17 | `internal/recheck/recheck.go` & `recheck_test.go` | Low | Empty result slices and integer overflow / rate-calculation edge cases tightened, plus stale duplicate markdown row cleanup in `recheck` & `THIRD_PARTY.md` | `internal/recheck/recheck_test.go` |
| 18 | `internal/ffuf/ffuf.go` (`PR #172` `e071b22`) | Medium | Uncovered by `FuzzFFUF` in 1h run `51957890028` (`42m53s`, `87.8M` execs): raw mixed-case URL scheme (`httP://0`), embedded `u.User` credentials, and unsanitized `ContentType`/`Redirect` headers could enter `Location.URI` and `Message`; canonicalized via `u.User = nil; u.String()` + `logparse.CleanText` | `internal/ffuf/ffuf_test.go` (`TestCanonicalizesURLAndSanitizesHeaders`, `FuzzFFUF`) |

---

## 7. Non-Blocking Post-`1.0` Known Limits & Pre-`v1.0.0` Gate Sign-Off

External lawyer sign-off (`DoD 4`) was waived for the free, non-commercial open-source `1.0` release by owner decision on `2026-12-26` ([legal-review-packet.md](legal-review-packet.md); deferred until any commercial offering), and owner `--deployed` staging E2E plus own-project Porchlet verification completed on `2026-12-28` (`v1.0.0-rc.2` `f52a839`).

### Deferred Issues Listed as Known `1.0` Limits (Post-`1.0`)

Three issues filed during the `2026-12-28` Porchlet WSL2 verification are intentionally deferred past `v1.0.0` (requiring no code changes to `v1.0.0-rc.2`):

1. **[`#176`](https://github.com/Gobbuwu/SiegeKit/issues/176) — `TestPullStallRealEngine` on Docker Desktop (WSL2):** Test-only loopback limitation (`docker-desktop` runs in its own WSL2 VM whose `127.0.0.1` differs from the Ubuntu distro where the test HTTP registry listens — the same loopback class already skipped for rootless Docker in `internal/sandbox/progress_test.go`). Production image pulls and full `--deployed` scans on Docker Desktop `29.9.3` functioned normally and matched rootless Podman `4.9.3`.
2. **[`#177`](https://github.com/Gobbuwu/SiegeKit/issues/177) — `backend-live` aggregate summary & `not-proven` label:** Reporting granularity enhancement rather than a missed finding (`backend-live` already emits a finding naming any readable table; `7/7` refused tables reported aggregate totals). Per-table schema fields in `report.json` (`schemaVersion: 1`) / `docs/agents.md` and completeness-status adjustments are queued post-`1.0` to avoid breaking frozen schema/known-answer contracts on the RC.
3. **[`#178`](https://github.com/Gobbuwu/SiegeKit/issues/178) — `backend-live` lacks PostgREST `/rest/v1/rpc/*` check and omits RPC/`storage-write` from `notTested`:** Disclosed as a documented boundary in [`docs/coverage.md`](coverage.md) (`Not tested live: ... PostgREST database functions (/rest/v1/rpc/*, #178)`). Because calling `POST /rest/v1/rpc/<fn>` (`SECURITY DEFINER`) can mutate data on `--deployed` backends even with empty inputs, RPC probing needs a dedicated post-`1.0` ADR and local-vs-deployed design before implementation.

### RC Soak, Bundle Maturation, & Owner Sign-Off (Complete)

The pre-`v1.0.0` soak and bundle age maturation gates are complete:

1. **Release-candidate soak (`v1.0.0-rc.3`) & `tools-hashcat-2026-12-25` 7-day age maturation:** Following the owner's `2026-12-29` amendment shortening the `v1.0.0-rc.3` quiet-window soak to end upon supply-chain maturation on `2027-01-01`, `5` consecutive `rc-soak.yml` + `Real-repo gate` cycles on [`v1.0.0-rc.3`](https://github.com/Gobbuwu/SiegeKit/releases/tag/v1.0.0-rc.3) (`5a1c60a`) finished green with zero failures (`52452502360`/`52452527132`, `52533935668`/`52533966714`, `52754978666`/`52755011234`, `52971839915`/`52971868395`, `53147586130`/`53147602384` `140/140`), and `tools-hashcat-2026-12-25` reached its 7-day age maturation mark at `2027-01-01T05:17:28Z` (joining `tools-fuzz-2026-12-20`, matured `2026-12-27T07:45:00Z`; owner `--deployed` & own-project usage completed `2026-12-28` on `v1.0.0-rc.2`, with `PR #180` changing only directory-scan paths/filters).

Owner sign-off on `2027-01-01` closes `DoD 4` and `DoD 5` (via zero-code docs sign-off `PR #181` before tagging `v1.0.0` on `main`).
