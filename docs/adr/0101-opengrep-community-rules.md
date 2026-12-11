# 0101. Opt-in `opengrep-community` plugin and Commons Clause license acceptance

- Status: Accepted
- Date: 2026-12-11
- Serves: DoD 1.9, DoD 4
- Amends: [0004](0004-plugin-manifest.md) and [0012](0012-manifest-file-format.md) (adds optional `optIn` boolean on manifests), [0016](0016-dependency-consent.md) (adds dedicated Commons Clause acceptance never implied by `--yes`), [0100](0100-opengrep-plugin.md) (adds `opengrep-community` alongside the default `opengrep` plugin)

## Context

[ADR 0100](0100-opengrep-plugin.md) shipped the default `opengrep` plugin using only Apache-2.0 SiegeKit rules (JS/TS + `LLM05`) and `mobsfscan` `1.2.0` pure-`LGPL-3.0-or-later` Semgrep YAML rules so default scans and `--yes` CI workflows stay free of Commons Clause restrictions.

`DoD 1.9` also calls for offering `opengrep-rules` (multi-language community SAST rules covering C, C#, Clojure, Go, HTML, Java, JavaScript, Kotlin, OCaml, PHP, Python, Ruby, Rust, Scala, Shell, Solidity, Swift, and TypeScript) **only after explicit license acceptance**, with a negative test proving `opengrep-rules` is never downloaded without acceptance. `opengrep/opengrep-rules` carries `LGPL-2.1` subject to the Commons Clause License Condition v1.0, which prohibits selling a product or service whose value derives substantially from the rules (`DoD 4` lawyer review covers this license handling).

Two operational constraints shape the design:

1. **Zero silent opt-in or `--yes` bypass.** `--yes` authorizes dependency downloads (`ADR 0016`), never commercial-restriction licenses. Running `siegekit scan --yes DIR` (including SiegeKit's own `.github/self-scan.sh` and the 20-repository `Real-repo gate`) must neither select nor download `opengrep-rules`, and `siegekit scan --yes --only opengrep-community DIR` without explicit Commons Clause acceptance must download zero bytes of `opengrep-rules` and record `opengrep-community` as `skipped` (`cause: "not-confirmed"`).
2. **Valid OSS rule directories only.** Upstream `opengrep/opengrep-rules/Makefile` documents that passing the repository root fails on `stats/`, `scripts/`, and `.github/workflows/`, and that `apex/` and `elixir/` require Semgrep Pro parsers. Additionally, `yaml/semgrep/` contains meta-rules for authoring Semgrep YAML files rather than application code. Passing explicit `--config` paths for the OSS language/pack directories avoids parse errors and meta-rule noise.

## Decision

1. **Manifest `optIn` (`internal/manifest`, `schemas/plugin-manifest.schema.json`, `internal/runner`):**
   - Add optional `OptIn bool` (`json:"optIn,omitempty"`) to `manifest.Manifest` and `"optIn": {"type": "boolean"}` to `schemas/plugin-manifest.schema.json`.
   - `runner.Select` includes an `optIn: true` plugin **only** when its exact ID appears in `--only` (not on default empty `--only` and not via a family name such as `--only sast`).
2. **Built-in `opengrep-community` plugin (`plugins/opengrep-community/plugin.json`):**
   - `id: "opengrep-community"`, `family: "sast"`, `mode: "passive"`, `destructive: false`, `optIn: true`, `targets: ["repo"]`, `network: "none"`, `run.inRepoRoot: true`, `output: {format: "sarif", parser: "sarif", file: "opengrep-community.sarif"}`, `repoIgnores: {files: [".semgrepignore"]}`.
   - Shares the exact pinned `alpine` OCI image and `Opengrep v2.1.0` static Linux binaries (`linux/amd64` and `linux/arm64`, `file: "opengrep"`) with `plugins/opengrep/plugin.json` so `files.Dir` and `deps.Plan` reuse the cached binary without downloading it twice.
   - Pins `opengrep/opengrep-rules` commit `f1d2b562b414783763fd02a6ed2736eaed622efa` (committed `2025-01-26`, > 7 days old per `ADR 0008`), `size: 1144289`, `sha256: 9a5f1cd5c625418cc1c776120123e2d4371df9bb66e099426b17c3488e13619d`, mounted read-only at `/siegekit/files/opengrep-rules`, license `"LGPL-2.1 AND LicenseRef-Commons-Clause-1.0"`.
   - Passes explicit `--config` directories under `/siegekit/files/opengrep-rules/opengrep-rules-f1d2b562b414783763fd02a6ed2736eaed622efa/` for the 24 SAST code and web-template packs (`bash`, `c`, `clojure`, `csharp`, `generic/gradle`, `generic/html-templates`, `generic/nginx`, `generic/unicode`, `generic/visualforce`, `go`, `html`, `java`, `javascript`, `kotlin`, `ocaml`, `php`, `problem-based-packs`, `python`, `ruby`, `rust`, `scala`, `solidity`, `swift`, `typescript`) with Opengrep's default path-rewritten rule IDs enabled so colliding bare rule IDs across languages (`117` rules across `68` bare IDs, such as `tainted-sql-string` and `hardcoded-jwt-secret`) are not dropped; `internal/sarif` strips the `siegekit.files.opengrep-rules.opengrep-rules-<40hex>.` container mount prefix from `RuleID` and `Title` (keeping stable path-scoped IDs like `php.lang.security.exec-use` across archive updates) and prefers matching in-range `ruleIndex` entries per SARIF 2.1.0 §3.27.6. Passes `--exclude-rule` (using exact rewritten rule IDs) for 17 non-credential-CWE SAST rules that capture literal secrets (`check-rails-secret-yaml`, `check-rails-session-secret-handling`, `check-secrets`, `avoid_hardcoded_config_SECRET_KEY`, `swift-user-defaults`, `reqwest-set-sensitive`, `pyramid-authtkt-cookie-httponly-unsafe-default`, `pyramid-authtkt-cookie-httponly-unsafe-value`, `pyramid-authtkt-cookie-secure-unsafe-default`, `pyramid-authtkt-cookie-secure-unsafe-value`, `pyramid-authtkt-cookie-samesite`, `mongo-client-bad-auth`, `create-de-cipher-no-iv`, `gcm-no-tag-length`, `aead-no-final`, `jwt-simple-noverify`, `unvalidated-password`) and 2 pathless doc-scanning rules (`detect-insecure-websocket`, `robots-denied`). Adds `CWE-522`, `CWE-523`, and `CWE-532` plus escaped-quote, line-continuation, and multi-line quoted-string masking to `findings.Finding.RedactCredentials()`, and adds `findings.RedactCredentialsSlice()` (called per report in `runner.readReport` and cross-plugin in `runner.Run`, `T9`) so non-secret findings whose source snippets overlap a credential-flagged line also have their snippets removed. Excludes `apex`, `elixir`, `stats`, `scripts`, `.github`, `yaml/semgrep`, `ai` (non-security shadow-AI inventory), `generic/hugo` (pathless non-security best-practice rules), `generic/secrets`, and IaC packs (`dockerfile`, `generic/bicep`, `generic/ci`, `generic/dockerfile`, `json`, `terraform`, `yaml/*`) so IaC stays under `checkov` (`family: "iac"`, `--compact`) and multi-line IaC resource blocks never dump embedded environment variables into SARIF snippets (`T9`).
   - Registers `"opengrep-community"` in `runner.analyzerLanguages` so detected-vs-analyzed language reporting reflects its language coverage when it runs.
3. **Dedicated Commons Clause consent (`cmd/siegekit/scan.go`, `docs/agents.md`):**
   - Add `--accept-commons-clause` flag to `siegekit scan` (directory scans only; refused on URL targets).
   - Persist acceptance at `$XDG_DATA_HOME/siegekit/consents/opengrep-rules-commons-clause` (mode `0700` dir, `0600` regular file created with `O_NOFOLLOW`, verified with `os.Lstat` on the data root, `consents` parent directory, and stamp file so symlinks are refused), unless `--no-save` is set.
   - When Commons Clause is already accepted (via `--accept-commons-clause` or persisted stamp), default directory scans and `--only sast` automatically include `opengrep-community` unless `--skip opengrep-community` or `--skip sast` is given.
   - When Commons Clause is **not** accepted and the user explicitly requests `--only opengrep-community`:
     - In an interactive terminal (and without `--no-install`), SiegeKit prints the Commons Clause summary and asks the user to type `accept commons clause` (sharing a single `bufio.Reader` with dependency prompts so subsequent answers are not swallowed).
     - Without a terminal, with `--no-install`, or on any other typed answer — **even when `--yes` is passed** — `opengrep-community` is removed before `deps.Plan` / `deps.Install` so `opengrep-rules` is never downloaded, and `runner.Run` records it as `skipped` (`cause: "not-confirmed"`).
   - `docs/agents.md` forbids AI coding assistants from passing `--accept-commons-clause` or typing `accept commons clause` without explicit user instruction.

## Evidence

| Claim | Backed by |
| --- | --- |
| `optIn` parses in Go and JSON Schema and keeps opt-in plugins out of default and family selection | `internal/manifest/manifest_test.go`, `internal/runner/runner_test.go`, `schemas/plugin-manifest.schema.json`. |
| `opengrep-rules` is never downloaded without Commons Clause acceptance, even with `--yes` (negative tests); typed `accept commons clause` and `--accept-commons-clause` work and persist `0600` stamps refusing symlinks | `cmd/siegekit/commons_test.go`. |
| Live `opengrep-community` runs offline in sandbox on `amd64` and `arm64`, Docker and rootless Podman, and finds planted PHP (`exec-use`) and C (`insecure-use-gets-fn`) issues | `internal/runner/container_test.go` (`TestPinnedImageVersions`, `TestOpengrepCommunityFindsPlantedIssues`) and CI runs. |

## Consequences

- Default CI and `--yes` scans remain 100% free of Commons Clause software and require zero changes to existing self-scan or 20-repository known answers.
- Users who accept the Commons Clause terms gain multi-language SAST across 15+ languages offline inside `--network none`, reusing the cached `Opengrep v2.1.0` binary.
- `optIn: true` provides a reusable manifest primitive for future opt-in plugins (such as `sqlmap`).

## Alternatives considered

- **Downloading `opengrep-rules` under `--yes`:** violates `DoD 1.9` and silently exposes commercial CI users to Commons Clause terms. Rejected.
- **Showing `opengrep-community` as `skipped` (`not-confirmed`) on every default scan:** would break `.github/self-scan.sh` and every 20-repository gate check expecting only `ran` or `skipped (no-files)` on default scans, and would clutter every report for users who never opted in. Rejected in favor of `optIn: true`.
- **Passing `--config /siegekit/files/opengrep-rules/opengrep-rules-<sha>` (archive root):** loads non-rule YAML in `.github/`, `stats/`, `scripts/`, Semgrep Pro `apex`/`elixir`, and `yaml/semgrep` meta-rules. Rejected in favor of explicit OSS rule directories.
