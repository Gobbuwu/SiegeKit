# 0121. Static scan noise reduction and transparent filtering

- Status: Accepted
- Date: 2026-12-28
- Serves: DoD 2, DoD 3, DoD 4
- Amends: [0015](0015-built-in-checks.md), [0063](0063-repo-gitleaks-rules-supabase-keys-trivy-dev-deps.md), [0064](0064-static-supabase-rules.md), [0068](0068-tools-run-from-repo-root.md), [0100](0100-opengrep-plugin.md), [0101](0101-opengrep-community-rules.md)

## Context

Hand triage of 370 findings from `Real-repo gate` run [51764066432](https://github.com/Gobbuwu/SiegeKit/actions/runs/51764066432) (`docs/milestones/m3-triage-2026-12-25.md`, `19,739` total findings across 20 pinned repositories) measured a sharp precision gap across repository-mode static scanners:

- **Test and example trees dominated SAST and generic secret noise:** `bandit` (`25/28` sampled false positives), `gosec` (`26/30`), `gitleaks` (`38/40`), `gitleaks-history` (`37/40`), and `opengrep` (`5/23` plus `2` unclear, including minified bundles `*.min.js`) reported test fixtures, documentation examples, `.env.*.example` multi-dot templates, example directories (`_examples/`, `examples/`), and RFC 4122 UUID tokens in `generic-api-key`. Meanwhile, SiegeKit's built-in `weak-passwords` check ([ADR 0034](0034-weak-passwords.md), [ADR 0064](0064-static-supabase-rules.md)) already skipped test, documentation, i18n, and template paths while transparently counting every skipped match in `PluginResult.Result`, achieving **`0.0%` (`0/20`)** false positives in the same triage.
- **`gosec` `G104` and Go `//nolint:gosec` comments:** `G104` (unhandled error returns such as `defer f.Close()` or `fmt.Fprintf`) accounted for 100% (`22/22`) of sampled `G104` findings in M2 and M3 triages and is disabled by default in `golangci-lint`. In addition, `gosec` recognizes `// #nosec` natively (`T22`), whereas Go repositories commonly write `//nolint:gosec` (or bare `//nolint` / `//nolint:G401`), leaving annotated suppressions unreported as suppressions and surfaced as live findings.
- **`dotenv-gitignore` (`11/20` false positives):** Multi-dot templates such as `.env.local.example` were treated as live `.env.*` files, test-only `.env` fixtures under `test/`/`tests/` were reported as missing from `.gitignore`, and pure libraries (`go.mod` or Python packages with zero `.env*` usage and zero application/deployment markers) were flagged with `gitignore-missing-env`.
- **`backend-rules` (`4/7` false positives):** Cloud Firestore read-only `allow read: if true;` rules in public-catalog collections were emitted as `high` / `confirmed`, inconsistent with `supabase-policy-always-true` `SELECT using (true)` ([ADR 0064](0064-static-supabase-rules.md), `low`).

## Decision

To keep all filtering honest, deterministic, and visible to the operator:

1. **Extend the shared path classifier (`internal/testpath`).**
   Add `IsExample(rel)` for slash-separated directory segments `example`, `examples`, and `_examples` (case-insensitive; deliberately excluding `_archived` and generic `*test` suffixes such as `attest/` or `latest/`), and `IsDocOrTemplate(rel)` for directory segments `doc`, `docs`, `guides`, extensions `.md`, `.rst`, `.adoc`, `.txt`, and template suffixes `.example`, `.sample`, `.template`, `.dist` (case-insensitive).

2. **Transparently filter test, example, and low-signal lint findings for repository SAST plugins (`internal/runner/noise.go`).**
   On directory (`repo`) scans, drop `bandit`, `gosec`, `opengrep`, and `opengrep-community` findings whose `Location.URI` satisfies `testpath.IsTest` or `testpath.IsExample`, and record exact excluded counts in `PluginResult.Result` (for example, `"42 finding(s) not reported: 35 in tests, 7 in examples"`). Exclude `*.min.js` in `plugins/opengrep/plugin.json` and `plugins/opengrep-community/plugin.json` (`--exclude *.min.js`). For `bandit`, filter six low-signal syntactic/import/duplicate rules (`B101` `assert`, `B105` variable-name heuristic covered by `weak-passwords`/`gitleaks`, `B110` `try/except/pass`, `B403`/`B404` module imports where call-site rules `B301`/`B602` remain active, `B603` `shell=False`) post-parse and count them in `Result` (`"low-signal lint rules"`) rather than passing CLI `-s` (which would override the repository's `.bandit` `skips`, [ADR 0068](0068-tools-run-from-repo-root.md)). **Why:** test helpers and Python type-narrowing asserts flood real scans; counting exclusions in `Result` prevents silent blind spots while preserving high-signal security sinks (`B102`, `B104`, `B201`, `B301`, `B307`, `B324`, `B602`, etc.).

3. **Exclude `gosec` `G103`/`G104`/`G115` and honor `//nolint` directives (`T22`).**
   - Pass `"-exclude=G103,G104,G115"` in `plugins/gosec/plugin.json`. **Why:** `G104` (unhandled error returns on `Close`/`Write`, `22/22` FP in M2/M3 triages), `G103` (`unsafe.Pointer` audit), and `G115` (unchecked-style integer casts even immediately beneath bounds clamps) dominate Go AST noise while real taint/crypto/permission rules (`G201`-`G204`, `G304`, `G401`-`G402`, `G701`-`G710`) remain active (`G304` stays enabled so file-inclusion sinks in web services are never hidden).
   - Inspect the finding's `StartLine` and contiguous preceding `//` comment lines inside `TargetDir` (`os.OpenRoot`, non-symlink regular file `<= 1 MiB`) for Go `//nolint` directives covering `gosec` (bare `//nolint` or a comma-separated list naming `gosec` or the finding's `Gxxx` rule ID). Matching findings are omitted and counted in `PluginResult.Suppressed` (`T22`), matching how `#nosec` comments are reported.

4. **Filter non-production unprefixed rules, UUIDs, and 20-byte hex addresses in `gitleaks` / `gitleaks-history` on directory scans only.**
   - **Never filter OCI container image scans (`RunImage`):** container layer scans target deployed/runtime artifacts where test-like paths or fixtures should still surface at full severity.
   - **Keep all provider-prefixed secret rules and Kubernetes `Secret` manifests everywhere:** rules with distinctive provider formats (`aws-*`, `github-*`, `stripe-*`, `slack-*`, `gcp-*`, `siegekit-supabase-secret-key`, `hashicorp-tf-password`, etc.) and `kubernetes-secret-yaml` in production/archive YAML stay active at full severity so real provider credentials or committed Kubernetes `Secret` manifests are never masked.
   - **Filter unprefixed/fixture rules on non-production paths:** on `"repo"` scans only, filter `generic-api-key`, `jwt`, `private-key`, `pkcs12-file`, `curl-auth-header`, `kubernetes-secret-yaml`, and `env-file-committed` when `IsTest`, `IsDocOrTemplate`, or `IsExample` holds, counting every filtered match in `PluginResult.Result` (`"in tests"`, `"in docs or templates"`, `"in examples"`). Update `plugins/gitleaks-history/plugin.json`'s `env-file-committed` allowlist regex to permit multi-dot templates such as `.env.local.example`.
   - **Filter RFC 4122 UUIDs and 20-byte `0x` public hex addresses flagged as `generic-api-key`:** when reading the target line in `TargetDir` (`os.OpenRoot`, `<= 1 MiB`) finds an RFC 4122 UUID or word-bounded `\b0x[0-9a-fA-F]{40}\b` public address (never matching 64-hex private keys) and stripping those non-secret identifiers leaves no non-UUID/address candidate credential, `Bearer`/`Basic`, URL userinfo, or query token on that line, drop the finding and count it in `PluginResult.Result` (`"UUID or public-address values"`). If a history file no longer exists in the working tree or contains a real secret alongside a UUID/address, keep the finding conservatively.

5. **Tighten `dotenv-gitignore` to actual environment usage and multi-dot templates (`internal/checks/dotenv.go`).**
   - `IsEnvFile` returns `false` when the trailing extension after the last dot of `.env.*` is `example`, `sample`, `template`, or `dist` (ignoring `.env.local.example` and `.env.production.sample`).
   - `.env` files inside `testpath.IsTest(rel)` are skipped when collecting `env-file-not-ignored`.
   - `gitignore-missing-env` is emitted only when the repository either contains a non-test `.env*` file (including `.env.example` templates), carries an app/IaC/deployment marker (`Dockerfile`, `Containerfile`, `compose.y*ml`/`docker-compose*`, `package.json`, `composer.json`, `Gemfile`, `Procfile`, `vercel.json`, `netlify.toml`, `fly.toml`, `serverless.y*ml`, `database.rules.json`, `*.tf`, `*.rules`, `supabase/`), or references `dotenv` in `go.mod`/`requirements*.txt`. **Why:** pure Go, Python, or Rust libraries do not load `.env` files at runtime and gained nothing from `gitignore-missing-env` noise (`11/20` triage FPs), and optional library extras in `pyproject.toml` (such as `flask[dotenv]`) should not re-introduce that false positive.

6. **Align Cloud Firestore public-read rules with SQL `SELECT using (true)` (`internal/checks/backendrules.go`).**
   When `service cloud.firestore` declares `allow read;` or `allow get, list: if true;` (no write/create/update/delete operation), emit `firebase-public-access` at `Severity: Low` with verdict `CheckByHand` (`Blocker: MaybeByDesign`, instructing the developer to confirm the collection is intentionally public). Write rules remain `Critical` / `Confirmed`, and `service firebase.storage` rules remain `High` / `Confirmed`.

## Consequences

- **Easier:** Repository scans surface real application vulnerabilities, leaked provider tokens, open writes, and unprotected `.env` deployments with far fewer false positives (`testdata/known-answers/*__*.json` re-baselined and re-triaged in M4).
- **Clear suppression accounting:** Every excluded test/example/doc/UUID count stays visible in `PluginResult.Result`, and `//nolint:gosec` increments `PluginResult.Suppressed` (`T22`), so auditability under [ADR 0009](0009-honest-results.md) is preserved.
- **Unchanged active surface:** None of SiegeKit's URL, container-image, mobile, hashcat, or fuzzing pipelines change behavior.

## Alternatives considered

- **Silently drop findings inside tool configs (`.bandit`, `.gitleaks.toml`) with zero report trace:** Rejected because it violates [ADR 0009](0009-honest-results.md) and [ADR 0020](0020-repository-suppressions.md); teams would not see how many test or example findings were skipped.
- **Filter all `gitleaks` rules inside `tests/` and `docs/`:** Rejected because real leaked GitHub/AWS/Stripe/Supabase keys in test files are genuine compromises; restricting path filtering to unprefixed/fixture rules keeps real provider secrets flagged everywhere.
- **Remove `gitignore-missing-env` completely:** Rejected because application and deployment repos without `.env` in `.gitignore` genuinely risk accidental commits the next time a developer runs `vercel env pull` or creates a local `.env`.
