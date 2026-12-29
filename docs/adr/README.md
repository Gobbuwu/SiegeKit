# Architecture decision records

Each significant design decision is recorded as a short ADR before code is written. An ADR is never edited after it is accepted; a later ADR supersedes it.

| ADR | Title | Status |
| --- | --- | --- |
| [0001](0001-record-architecture-decisions.md) | Record architecture decisions | Accepted |
| [0002](0002-implementation-language.md) | Implementation language and platforms | Accepted |
| [0003](0003-wrap-external-tools.md) | Wrap external tools as sandboxed processes | Accepted |
| [0004](0004-plugin-manifest.md) | Plugin manifest | Accepted |
| [0005](0005-target-authorization.md) | Target modes and authorization | Accepted |
| [0006](0006-sandbox.md) | Sandbox and network egress control | Accepted |
| [0007](0007-findings-format.md) | Findings format and storage | Accepted |
| [0008](0008-supply-chain.md) | Supply chain of SiegeKit and its tools | Accepted |
| [0009](0009-honest-results.md) | Honest results: coverage, not a "secure" verdict | Accepted |
| [0010](0010-login-checks.md) | Login protection and secret-exposure checks | Accepted |
| [0011](0011-app-logic-and-ai-checks.md) | Access-control, backend-rules and AI-feature checks | Accepted |
| [0012](0012-manifest-file-format.md) | Plugin manifest file format and validator (amends 0004) | Accepted |
| [0013](0013-run-storage.md) | Run storage as JSON files (amends 0007) | Accepted |
| [0014](0014-offline-tool-data.md) | Offline tool data and update containers (amends 0006) | Accepted |
| [0015](0015-built-in-checks.md) | Built-in static checks run in-process (amends 0006, 0011) | Accepted |
| [0016](0016-dependency-consent.md) | Ask before installing dependencies (amends 0006, 0014) | Accepted |
| [0017](0017-target-rule-details.md) | Target rule details (amends 0005) | Accepted |
| [0018](0018-egress-proxy.md) | Egress proxy design (amends 0006) | Accepted |
| [0019](0019-egress-relay.md) | Egress through a relay with no network (amends 0018) | Accepted |
| [0020](0020-repository-suppressions.md) | Suppressions in the scanned repository (amends 0009) | Accepted |
| [0021](0021-built-in-relay.md) | The relay runs SiegeKit's own binary (amends 0019) | Accepted |
| [0022](0022-plan-confirmation.md) | Ask before running only for URL targets (amends 0004) | Accepted |
| [0023](0023-active-web-scans.md) | Running active web scans: ZAP as the first active plugin (amends 0004) | Accepted |
| [0024](0024-pinned-file-downloads.md) | Pinned file downloads (amends 0004, 0008, 0016) | Accepted |
| [0025](0025-m2-5-web-tools.md) | Nuclei, ffuf and Schemathesis (M2.5) (amends 0023) | Accepted |
| [0026](0026-nuclei.md) | Running Nuclei (amends 0004, 0018, 0021, 0023, 0025) | Accepted |
| [0027](0027-ffuf.md) | Running ffuf (amends 0004, 0024) | Accepted |
| [0028](0028-schemathesis.md) | Running Schemathesis (amends 0004, 0025) | Accepted |
| [0029](0029-check-selection.md) | Choosing checks by family and profile (amends 0004) | Accepted |
| [0030](0030-login-throttling.md) | The login throttling check (amends 0010, 0029) | Accepted |
| [0031](0031-default-logins.md) | Default credentials with Nuclei (amends 0010, 0026, 0029) | Accepted |
| [0032](0032-served-secrets.md) | Secrets in served files (amends 0010) | Accepted |
| [0033](0033-mobile-app-targets.md) | Mobile app targets (amends 0004, when built in M3) | Accepted |
| [0034](0034-weak-passwords.md) | Weak passwords written into files | Accepted |
| [0035](0035-access-control-replay.md) | The access-control check: replaying a recording as another account (amends 0011) | Accepted |
| [0036](0036-rate-limit-check.md) | The rate-limit check (amends 0011, 0029) | Accepted |
| [0037](0037-backend-live-check.md) | The live hosted-backend check (amends 0011) | Accepted |
| [0038](0038-run-environment.md) | Every run and result names its environment (amends 0006) | Accepted |
| [0039](0039-known-answers-and-engine-parity.md) | Known-answer tests, and one sandbox on every engine (amends 0006, 0038) | Accepted |
| [0040](0040-tools-that-skip-work.md) | A tool that skips part of its work makes the run incomplete (amends 0009, 0039) | Accepted |
| [0041](0041-typed-skip-causes.md) | Every skipped check has a typed cause (amends 0016, 0039) | Accepted |
| [0042](0042-one-origin-check.md) | One origin check for every URL flag (amends 0005) | Accepted |
| [0043](0043-zap-reports-every-alert.md) | ZAP reports every alert instance (amends 0023, 0040) | Accepted |
| [0044](0044-typed-confirmations-limit.md) | What a typed confirmation can and cannot stop (amends 0035, 0037) | Accepted |
| [0045](0045-gosec-one-package-at-a-time.md) | gosec checks one package at a time (amends 0040) | Accepted |
| [0046](0046-public-api-maps.md) | Public API specs and source maps (amends 0028, 0032) | Accepted |
| [0047](0047-recorded-requests-to-zap.md) | Recorded requests in ZAP's attack scan (amends 0004, 0023, 0035) | Accepted |
| [0048](0048-get-replay-skips-actions.md) | Access-control replay skips GETs that name an action (amends 0035) | Accepted |
| [0049](0049-write-replay.md) | Replaying recorded writes as another account (amends 0035) | Accepted |
| [0050](0050-method-calls-sent-as-post.md) | Method calls sent as POST in the write replay (amends 0049) | Accepted |
| [0051](0051-outsider-account-c.md) | Account C: an outsider to the spaces A shares (amends 0035, 0049) | Accepted |
| [0052](0052-route-sweep.md) | Route sweep: every GET route of the API spec, as outsider C (amends 0035, 0051) | Accepted |
| [0053](0053-routes-from-server-code.md) | Routes read from the app's server code for the route sweep (amends 0037, 0052) | Accepted |
| [0054](0054-write-replay-known-answers.md) | Known answers for the write replay in CI, and IDs replaced by their place (amends 0039, 0049) | Accepted |
| [0055](0055-rate-limit-pages.md) | Rate limits on reset, sign-up and code pages, and password spraying (amends 0029, 0030, 0036) | Accepted |
| [0056](0056-mail-catcher-count.md) | Emails counted at a mail catcher for the reset and sign-up checks (amends 0055) | Accepted |
| [0057](0057-page-checks-known-answers.md) | Known answers for the reset, sign-up and code pages on Juice Shop, and no answer that depends on map order (amends 0055, 0036) | Accepted |
| [0058](0058-storage-write-test.md) | The storage write test: one test file uploaded, read back and deleted in Firebase and Supabase Storage buckets (amends 0037, 0044) | Accepted |
| [0059](0059-storage-write-known-answers.md) | Known answers for the storage write test on the Firebase emulator and local Supabase Storage, on both engines (amends 0058) | Accepted |
| [0060](0060-arm-linux-ci.md) | CI and the gates on GitHub's ARM Linux runner, rootless Podman and Docker (amends 0039) | Accepted |
| [0061](0061-backends-the-scripts-do-not-name.md) | Backends the app's scripts do not name: `SIEGEKIT_SUPABASE_KEY`, the kind from `--source`, the project must accept the key (amends 0037, 0058, 0059) | Accepted |
| [0062](0062-form-logins.md) | Logins that are page forms (`--login-page`), a right-password guard, and limits seen in the redirect (amends 0030, 0055) | Accepted |
| [0063](0063-repo-gitleaks-rules-supabase-keys-trivy-dev-deps.md) | The repository's Gitleaks rules in both scans, Supabase key rules, Trivy's development dependencies, and "not run this time" for checks left out (amends 0013, 0039) | Accepted |
| [0064](0064-static-supabase-rules.md) | Static Supabase rules (migrations replayed: RLS, policies, views, grants, storage policies), Firebase rules that never check the caller, `crypt()` seed passwords, `supabase/config.toml` auth settings, and one definition of a test (amends 0011, 0034, 0053, 0058, 0059) | Accepted |
| [0065](0065-recorded-request-bodies-framed.md) | Recorded request bodies reach ZAP framed and unchanged (amends 0047) | Accepted |
| [0066](0066-go-module-download.md) | Consented Go module download, a scratch folder on disk for gosec, `--ca-file` and `--proxy` for the update containers, engine mirrors for Docker Hub's limit (amends 0014, 0016, 0045) | Accepted |
| [0067](0067-checks-finish-or-say-so.md) | Every check compares what it was given with what it checked: run stops fail, file gaps named, Gitleaks archives opened, ZAP's passive cap removed, limits from measured peaks, rules not run named, a shared URL list for both ZAP checks (amends 0009, 0040, 0043) | Accepted |
| [0068](0068-tools-run-from-repo-root.md) | Gitleaks and Bandit run from the repository's top level, so its allowlists, `.gitleaksignore` and `.bandit` apply as in its own runs; findings in git-ignored, untracked files say so, read from git's index (amends 0020, 0063) | Accepted |
| [0069](0069-reset-and-signup-page-forms.md) | Reset and sign-up pages given as their forms (`--reset-page`, `--signup-page`), limits seen in the redirect on 3xx only, and a guard that the requests reached the app (amends 0055, 0056, 0062) | Accepted |
| [0070](0070-extra-headers.md) | `SIEGEKIT_EXTRA_HEADERS`: headers such as a preview host's bypass header, sent on every request to the target's origin (proof fetch, own checks, proxy), never to another host; login and connection headers refused; values hidden in every report (amends 0005, 0018) | Accepted |
| [0071](0071-host-block-detector.md) | A check is stopped (`host-blocked`) when the host stops serving the app partway through: the start page before and after each check (D1) and when 10 answers in a row share a shape (D3); findings read from the block page dropped (F2) (amends 0007, 0018, 0067) | Accepted |
| [0072](0072-weak-passwords-value-grammar.md) | `weak-passwords` reads each config format's values by its own grammar: `:=` is one separator; SQL takes single-quoted literals only, Terraform and TOML quoted values only, so expressions such as PL/pgSQL `:= ''` or `var.pw` are not read as passwords (amends 0034) | Accepted |
| [0073](0073-rate-limit-login-wall.md) | `rate-limit` and the code page stop at a first redirect to a login page from a URL that is not one (issue #94); the login-page test is shared with access-control-write (amends 0036, 0055, 0049) | Accepted |
| [0074](0074-server-actions-and-rsc-prefetch.md) | A Server Action is accepted only with A's success header or a change in A's page (A5); Next.js router prefetches are not compared (R3); answers compared outside page noise and layouts; writes sent with no login first (amends 0007, 0035, 0049, 0051) | Accepted |
| [0075](0075-redact-when-reading.md) | A tool's findings get every step on every exit path: credentials are masked when its report is read (`readReport`), and a local run cut short gets the same steps as one that ends (git-ignored note, suppressed count, ignore settings, unreadable files, input note, old data); served-secrets keeps a stopped Gitleaks run's findings and stop (amends 0007, 0067, 0071) | Accepted |
| [0076](0076-failures-counted-and-bounded.md) | Failures are counted by kind (typed `errkind`): each check's failed requests (5xx, timeout, refused, reset, other) are in its row and the headline, a request the tool gave up on is not counted, and public-maps' failed spec paths are gaps; every engine metadata command and registry request has a 30 s limit (pulls not yet); a relay left running is said; one folder-walk rule for the checks and coderoutes (amends 0005, 0016, 0067) | Accepted |
| [0079](0079-download-retry.md) | A pinned file's download is retried when GitHub's answer can change: up to 4 attempts (waits 1, 2, 4 s) on transport or read errors and any status but 200, 403 and 404, never on a refused redirect, a cancel or a pin mismatch; one 30-minute limit; errors name hosts, never a signed URL (amends 0024) | Accepted |
| [0080](0080-self-scan-test-targets.md) | The self-scan fails on SiegeKit's code and shipped dependencies; Trivy's advisories in the gate's test apps (`.github/gate/`, an explicit list) are warnings, and every run checks the split and that `go.mod`/`go.sum` are in the blocking scan (amends 0059) | Accepted |
| [0081](0081-image-pull-retry.md) | A container image pull is retried when another attempt can change the answer: up to 4 attempts (waits 1, 2, 4 s), never on not found, refused, a pull limit, a full disk or a cancel; same digest every attempt; the gate pulls its own images through `.github/gate/pull.sh` (amends 0016) | Accepted |
| [0082](0082-target-session.md) | SiegeKit's own URL checks send through a target session (`egress.Session`): `SendHeader`, one pacing rule, an injected clock and one place that decides each request's outcome; limit, login-wall and size judgements and request counting stay with each check (plan 03a) | Accepted |
| [0083](0083-advisory-aliases.md) | An advisory is matched by any of its IDs: the scanner's aliases (Trivy `VendorIDs`, validated) let a known answer and the previous-run comparison follow a GHSA that got a CVE (amends 0039) | Accepted |
| [0084](0084-session-counts.md) | Each URL check counts its requests and failures on its target session: one rule for every row, a new NotSent outcome, every session tallied on every exit (amends 0082, 0076) | Accepted |
| [0085](0085-outcome-rule-by-type.md) | The outcome rule by type: every request status is an `errkind.Status`, converted where `StatusCode` is read; PR 2 finds decisions by that type (amends 0076) | Accepted |
| [0086](0086-pull-progress-limit.md) | An image pull runs on a pseudo-terminal and is ended, then repeated within ADR 0081's attempts, after 5 minutes with no new progress line (amends 0081, 0076) | Accepted |
| [0087](0087-url-check-caps-are-gaps.md) | What SiegeKit's own URL checks leave out for a cap is a named gap (amends 0067, 0032 and others) | Accepted |
| [0088](0088-porchlet-pr-c.md) | Linked pages for the start-page checks, an Origin test for ZAP's anti-CSRF alert, per-check counts after merging (amends 0032, 0043, 0087) | Accepted |
| [0089](0089-typed-verdicts.md) | Every finding says who stands behind it: confirmed, tool or check by hand with a blocker and a step | Accepted |
| [0090](0090-refuted-candidates-kept.md) | Refuted and inconclusive candidates are kept in the report and counted, each with a fixed cause | Accepted |
| [0091](0091-recheck-tool-findings.md) | SiegeKit re-checks a wrapped tool's URL findings next to a control: confirmed, refuted or left as the tool's claim | Accepted |
| [0093](0093-zap-gitea-recheck-and-ssti.md) | Re-checking ZAP 90035 template probes and tolerating timing-sensitive refuted heuristics on Gitea (amends 0038, 0039, 0091) | Accepted |
| [0094](0094-per-route-ledger.md) | Per-route HTTP coverage ledger (`ledger.json`) written on URL scans (amends 0007, 0009, 0067, 0087, 0089, 0090) | Accepted |
| [0095](0095-macos-tmpdir.md) | Container temporary directories on macOS live under `$HOME` (`$XDG_DATA_HOME/siegekit/tmp` or `~/.local/share/siegekit/tmp`, mode `0700`) so Colima/Lima/Podman Machine VMs can mount them (amends 0006, 0060, 0066) | Accepted |
| [0096](0096-shared-login-limit.md) | Detecting shared login rate limits by probing from a second loopback address (`127.0.0.2`) when `login-spray` hits an immediate limit (`shared-login-limit`, amends 0030, 0055, 0062, 0089) | Accepted |
| [0097](0097-ci-osv-and-scorecard.md) | CI supply-chain checks: OSV-Scanner (digest-pinned OCI image with ADR 0080 split) and OpenSSF Scorecard workflow (amends 0008) | Accepted |
| [0098](0098-osv-scanner-plugin.md) | OSV-Scanner built-in plugin: offline 15-ecosystem DB update via `InputDir`, `osv-json` parser promoting `CVE-...` to primary `RuleID`, and `--only sca` self-scan (amends 0014, 0080, 0083) | Accepted |
| [0099](0099-syft-and-grype.md) | Syft SBOM (`sbom.cdx.json`, `syft-cdx-json`) and Grype (`grype-json`, offline DB with `GRYPE_DB_VALIDATE_AGE=false`, `3072` MiB) built-in plugins (amends 0007, 0014, 0080, 0083) | Accepted |
| [0100](0100-opengrep-plugin.md) | Opengrep `v2.1.0` built-in plugin (Apache-2.0 JS/TS + `LLM05` rules + `mobsfscan` `1.2.0` pure-LGPL Semgrep rules), `Artifact.File`, SARIF `defaultConfiguration.level`, and detected vs analyzed language reporting (amends 0009, 0024, 0033) | Accepted |
| [0101](0101-opengrep-community-rules.md) | Opt-in `opengrep-community` plugin (`opengrep-rules`), manifest `optIn`, and dedicated Commons Clause license acceptance never implied by `--yes` (amends 0004, 0012, 0016, 0100) | Accepted |
| [0102](0102-tool-completeness-signals.md) | Tool completeness signals, skipped-file gaps, and early-stop detection across Bandit, Checkov, Trivy, Gitleaks, ZAP, Nuclei, Schemathesis, and ffuf (`StopToolLimit`, `GapBinary`, `GapSymlink`, manifest `stdoutFile`/`stderrFile`; ADR 0067 Build PR 2, amends 0007, 0043, 0067) | Accepted |
| [0103](0103-peak-limits-and-rules-not-run.md) | Measured `80%` peak memory/process gate bar (`knownanswers.Compare`), Nuclei `2256 MiB` (`1.5×` peak), `notTested` in `report.json`, and `GapNotRun` (`not-run`) for ZAP, Schemathesis (`--report-junit-path`), and Nuclei (ADR 0067 Build PRs 3 & 4, amends 0067) | Accepted |
| [0104](0104-shared-zap-url-list.md) | Shared GET URL list for ZAP plugins extracted once from the start page, linked pages, inline scripts, and JS bundles (`manifest.URLListMount`, `MaxSeedURLs = 200`, action/static filtering, `zap-juice-shop` no-HAR gate; ADR 0067 Build PR 5, amends 0047, 0048, 0053, 0067) | Accepted |
| [0105](0105-porchlet-checks-and-engine-breaker.md) | Porchlet checks (`--code-page` + `SIEGEKIT_SESSION_CODE` for `#125`, `setup-page` + `--setup-path` for `#132`), dynamic `plugins list`, container-engine hang circuit breaker (`Engine.Hung()`), and ZAP `-autorun` warning exit code `2` (amends 0043, 0055, 0069, 0076, 0104) | Accepted |
| [0106](0106-zap-browser-dom-xss.md) | Opt-in `--zap-browser` for ZAP DOM XSS rule `40026` (scoped `exec` `/tmp`, `512 MiB` `noexec` `mode=1777` `/dev/shm`, `2048` processes, `6144 MiB` memory, and `MOZ_*` inner-sandbox env for `zap-active` only; `DOMXSSTested` / `NotTested`; amends 0006, 0039, 0067, 0091, 0103) | Accepted |
| [0107](0107-supply-chain-update-egress-and-signatures.md) | Supply-chain image signature verification (`cosign v3.1.6`) and Linux update container HTTPS `CONNECT` SNI/Host allowlist proxy (`data.allowedHosts`; amends 0008, 0014, 0066) | Accepted |
| [0108](0108-m2-10-rates-deployed-and-dropped-scanners.md) | M2.10 measured request rates (`LocalLimits`/`DeployedLimits`), permanent local-only destructive rule, opt-in `--deployed` `login-throttle` (HTTPS, `<= 20`, `"lock test account"`) and `GET` `rate-limit` (`<= 20`), and dropping `sqlmap` and `Nikto` (amends 0005, 0010, 0011, 0018, 0023, 0025, 0030, 0036) | Accepted |
| [0109](0109-outsider-post-reads.md) | Outsider reads sent as POST: read-named DDP and JSON-RPC method calls replayed as A, C, B and no-login in `access-control-write` on local targets with envelope unwrapping and `control.go` `params` ID swap (amends 0035, 0049, 0050, 0051) | Accepted |
| [0110](0110-outsider-id-guessing.md) | Outsider ID guessing: capped neighbor-ID probing (`<= 50` requests) around predictable sequential and prefixed IDs in `access-control` on local targets with `controlGuessSwap` confirmation (amends 0035, 0051, 0052) | Accepted |
| [0111](0111-unrecorded-spec-writes-and-workflow-flows.md) | Unrecorded spec writes (up to 30 object-scoped operations when `--openapi` is explicitly passed) and multi-step workflow step-skipping checks (up to 10 flows, `CWE-841`) in `access-control-write` on local targets (amends 0049, 0052) | Accepted |
| [0112](0112-graphql-check.md) | Native Go `graphql` URL check: `--graphql-url` and `--har` GraphQL gating (`CauseNoInput` skip otherwise), `--deployed` `GET`-only `__schema` introspection, local `POST`/`GET` introspection + bounded 20-alias/10-array batching (skipped on `--profile quick`), and read-only HAR GraphQL `query` differential replay reusing `control.go` ID swaps and `rpcGraphQL` unwrapping (amends 0035, 0049, 0050) | Accepted |
| [0113](0113-websocket-check.md) | Native Go `websocket` URL check and `egress.Upgrade` RFC 6455 transport: `--ws-url` and `--har` WebSocket gating (`CauseNoInput` skip otherwise), 4-probe cookie-bound CSWSH handshake check (`websocket-cross-origin`, `CWE-1385`) on `--deployed` and local targets, and local-only HAR `_webSocketMessages` DDP/SockJS/Socket.IO/JSON-RPC read differential replay (amends 0035, 0049, 0050, 0088) | Accepted |
| [0114](0114-fuzzing-plugins.md) | Opt-in offline fuzzing plugins (`go-fuzz`, `atheris`, `cargo-fuzz`), repo discovery/staging, `--fuzz`/`--fuzz-time`, and exclusion of `AFL++` | Accepted |
| [0115](0115-container-image-targets.md) | Container-image scanning (`siegekit scan image REF_OR_TAR`) via offline `trivy` and `gitleaks` over extracted layer tarballs (`internal/imagetar`) | Accepted |
| [0116](0116-mobile-mobsf-targets.md) | Mobile application static analysis (`siegekit scan APP.(apk\|aab\|ipa)`) via offline `mobsf`, FairPlay `.ipa` refusal, and `SKIP_CLASS_PATH` completeness | Accepted |
| [0117](0117-hashcat-cpu-plugin.md) | Offline `hashcat` CPU password hashfile audit (`siegekit scan hashfile FILE`, `--hash-mode N`) via reproducible multi-arch `hashcat 8.1.0` + `PoCL 6.0` ADR 0024 bundle and `--outfile-format=1` zero-plaintext reporting (amends 0004, 0006, 0007, 0024, 0034) | Accepted |
| [0118](0118-ai-endpoint-check.md) | Native Go `ai-endpoint` local-only check (`--ai-url`, `--ai-body`, `"spend ai credits"` terminal confirmation, bounded baseline-controlled `LLM01`/`LLM07`/`LLM02`/`LLM05` canary probes) and exclusion of `garak`/`promptfoo` containers (amends 0011 item 4) | Accepted |
| [0121](0121-static-scan-noise-reduction.md) | Static scan noise reduction and transparent filtering: `testpath` examples/docs/templates, SAST test/example counting + Bandit `B101`/`B110`/`B403`/`B404`/`B603`, `gosec` `G103`/`G104`/`G115` + `//nolint`, `gitleaks` unprefixed & UUID/20-byte `0x` filtering, `dotenv-gitignore` app-marker gating, and Firestore read-only `check-by-hand` (amends 0015, 0063, 0064, 0068, 0100, 0101) | Accepted |

ADRs 0002 to 0011 were accepted at the M0 design sign-off on 2026-11-18.

## Template

```markdown
# NNNN. Title

- Status: Proposed | Accepted | Superseded by NNNN
- Date: YYYY-MM-DD
- Serves: DoD items (`DoD 1.7`, `DoD 5: Self-scan`), or `DoD: none` and why

## Context
What problem or force requires a decision.

## Decision
What we will do.

## Consequences
What becomes easier, harder, or riskier.

## Alternatives considered
Options rejected and why.
```
