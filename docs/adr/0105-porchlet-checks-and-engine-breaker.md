# 0105. Porchlet checks (`--code-page`, `setup-page`) and engine-hang circuit breaker

- Status: Accepted
- Date: 2026-12-11
- Serves: `DoD 1.1` (Porchlet issue closure `#79`, `#83`, `#84`, `#125`, `#132`), `DoD 2` (reliability on hung container engines)

## Context

Five open Porchlet-derived GitHub issues and one reliability item in `docs/milestones/M2.md` remained before M2 completion:

1. **Issues `#79`, `#83`, `#84`**: already resolved on `main` (`#79` in PR #75 / ADR 0062 item 7; `#83` and `#84` in PR #127 / ADR 0088) and ready to close with commit and gate evidence.
2. **Issue `#125` (`code-limit` on form pages behind a login)**: `--reset-page` and `--signup-page` (ADR 0069) supported Next.js Server Action and CSRF HTML forms, but `code-limit` had no `--code-page` flag and no way to carry a signed-in first-factor test session (`SIEGEKIT_SESSION_CODE`) needed by second-factor verification pages.
3. **Issue `#132` (first-run setup and install pages left open)**: SiegeKit had no dedicated GET-only check for well-known first-run setup/install routes (OWASP WSTG-CONF-05) or user-named setup paths (`--setup-path`), nor a way to verify whether a setup page hidden from anonymous visitors remains reachable to a non-admin outsider account (`SIEGEKIT_SESSION_C`).
4. **Engine-hang circuit breaker (`M2.md` item 11, ADR 0076)**: when the container engine itself hung mid-scan and tripped `sandbox.Engine`'s metadata/command limit (`errEngineLimit`), every subsequent container plugin and database update waited out its own 30-60 s engine timeout instead of failing immediately.
5. **`siegekit plugins list` drift (`M2.md` line 366)**: `cmd/siegekit/main.go` manually listed URL checks and omitted `access-control-write`.

## Decision

1. **`--code-page` and `SIEGEKIT_SESSION_CODE` (Issue `#125`)**:
   - Extend `(p Page) PageFlag()` in `internal/ratelimit` so `Code` exposes `--code-page` alongside `--code-url` and `--code-body`.
   - Add `ratelimit.CodeSessionEnv` (`SIEGEKIT_SESSION_CODE`) parsed via `authz.ParseSessionFrom` before any DNS lookup or network request, forbidden from overlapping `SIEGEKIT_EXTRA_HEADERS`, named without its value in plans/warnings/report inputs, and redacted from reports via `Run.Hide`.
   - Merge session headers and cookies (`webform.MergeCookies`, letting fresh page CSRF cookies take precedence on duplicate names) on the form page GET, the form POST, and any followed 301/302/303 redirect GET (skipping redirect follow on `Code` login walls).
   - Omit `--code-page` from `urlcheck.Scan.namedPages()` when `SIEGEKIT_SESSION_CODE` is set so `served-secrets` does not make a pointless unauthenticated GET to an auth-gated 2FA page.
   - Keep `code-limit` under `ChangesData` confirmation (matching `login-throttle` with `SIEGEKIT_LOGIN_PASSWORD`) and preserve the 1-request JSON behavior of `juice-shop-pages`.

2. **`setup-page` check and `--setup-path` (Issue `#132`)**:
   - Add `internal/setuppage` (`ID = "setup-page"`, `Family = "dast"`, `Watch = WholeRun`, `Attack = false`) running on both local and `--deployed` targets and in `--profile quick` (GET requests only, capped at `MaxSize = 2 MiB`).
   - Probe 10 well-known setup/install routes (`/setup`, `/install`, `/installer`, `/install.php`, `/setup.php`, `/wp-admin/install.php`, `/wp-admin/setup-config.php`, `/_setup`, `/admin/setup`, `/admin/install`) plus up to `MaxCustomPaths = 20` unique same-origin paths from `--setup-path` (validated before any network call via `target.OnOrigin`).
   - Compare every 200 response against a random non-dot control path (`/siegekit-not-found-<16hex>`) after stripping the probed path and `webform.Strip` noise to suppress SPA catch-all shells.
   - Require `webform.Page.HasNonLoginPostForm` on default paths (preventing false positives on static documentation routes like `/install`), while custom `--setup-path` routes report `High` with a non-login POST form and `Medium` (`OutcomeUnseen`) without one.
   - Read `SIEGEKIT_SESSION_C` even when `--har` is not given; when set, `setup-page` requires `TestAccounts` confirmation (`Type "test accounts"`) and re-probes any path not already open anonymously as account C.
   - Stop probing on the first timeout and record all remaining routes as named `report.Gap` entries; attach `findings.Answer` so host-block filtering (ADR 0071) drops block-page hits.
   - Emit `SourceFlag` ledger events only for explicit `--setup-path` routes (with query strings stripped via `report.URLGapPath`).

3. **Container-engine hang circuit breaker (`M2.md`)**:
   - Track a sticky `hung string` state on `sandbox.Engine` (`Hung() string`), tripped only inside `engineCmd.failure` when `c.limit > 0 && errors.Is(context.Cause(c.ctx), errEngineLimit)` — never on a tool's `Spec.Timeout`, image pull stalls, or caller cancellation.
   - Check the breaker before launching later container steps in `runner.Run`, `runner.RunURL` (via `URLOptions.EngineHung`), `runner.Update`, `runner.removeScratch`, `runner.removeDataTree`, and `deps.Install`, failing remaining plugins immediately without stalling on further daemon calls while preserving `Engine` methods for cleanup/removal.

4. **Dynamic `siegekit plugins list`**:
   - Drive the active URL check rows of `siegekit plugins list` directly from `urlcheck.Checks()` so every built-in URL check (`access-control-write`, `setup-page`, and future checks) is always listed.

5. **ZAP Automation Framework warning exit code `2`**:
   - Add `"findingsExitCodes": [2]` to `plugins/zap/plugin.json` and `plugins/zap-active/plugin.json` (which already set `"failOnError": true, "failOnWarning": false`). In ZAP 2.17.0 `-cmd -autorun`, exit code `1` signals plan errors and exit code `2` signals a completed plan with warnings even when `failOnWarning` is `false` (observed during ADR 0104's 90-URL `import` job on Juice Shop). Accepting exit `2` lets `applyActiveCompleteness` inspect `zap-stats.json` and `zap-out.txt` — still failing on `afPlanErrors`, still marking `StopToolLimit` on job/scan caps, and still recording skipped rules as `GapNotRun` gaps — while exit `1` continues to fail immediately.

## Consequences

- **Positive**: Second-factor HTML forms behind first-factor sessions can be rate-limit tested; leftover first-run setup wizards are checked on every URL scan (local and deployed) with SPA catch-all suppression; hung container engines fail fast instead of stalling for minutes; `siegekit plugins list` stays aligned with `urlcheck.Checks()`.
- **Trade-offs**: Default URL scans add 11 GET requests (22 when `SIEGEKIT_SESSION_C` is set) for `setup-page`; JavaScript-only setup wizards without a static `<form>` are only reported when explicitly named via `--setup-path`.

## Alternatives considered

- **Reporting any 200 on default `/install` or `/setup` paths without checking for a POST form**: rejected because marketing and documentation pages commonly serve 200 HTML at `/install` or `/setup`, producing high-severity false positives.
- **Tripping the engine breaker on `Spec.Timeout` or `Engine.Run` itself**: rejected because a single slow tool container (such as ZAP hitting its per-plugin timeout) does not mean the container daemon is wedged, and blocking `Engine.Remove` would prevent cleanup of stopped containers.

## Evidence

- Unit & integration tests: `internal/ratelimit` (`--code-page`, `SIEGEKIT_SESSION_CODE`), `internal/setuppage`, `internal/sandbox` (`Hung()`, `errEngineLimit` circuit breaker), `internal/runner` (circuit breaker across `Run`, `RunURL`, `Update`), and `cmd/siegekit` (`plugins list` driven by `urlcheck.Checks()`).
- PR `#145` (`03276c9`): CI run [`50025486950`](https://github.com/Gobbuwu/SiegeKit/actions/runs/50025486950) (success) and Real-repo gate run [`50025486836`](https://github.com/Gobbuwu/SiegeKit/actions/runs/50025486836) (success).
