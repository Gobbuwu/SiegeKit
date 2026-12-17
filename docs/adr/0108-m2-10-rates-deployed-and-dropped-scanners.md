# 0108. M2.10 measured request rates, deployed-mode scope, and dropping sqlmap and Nikto

- Status: Accepted
- Date: 2026-12-17
- Serves: DoD 1.10
- Amends: [0005](0005-target-authorization.md) (permanent local-only boundary for destructive plugins; finalized deployed-mode limits), [0010](0010-login-checks.md) (`login-throttle` allowed on `--deployed` HTTPS targets with `<= 20` attempts and typed `"lock test account"` confirmation), [0011](0011-app-logic-and-ai-checks.md) (`rate-limit` GET allowed on `--deployed` targets with `<= 20` requests), [0018](0018-egress-proxy.md) (default local and deployed rate, burst, connection, and consecutive-error limits finalized from measurements), [0023](0023-active-web-scans.md) (replaces provisional `M2.10` wording for `LocalLimits`/`DeployedLimits` and `zap-active`), [0025](0025-m2-5-web-tools.md) (makes no-`--allow-destructive` on `--deployed` permanent rather than deferred to `M2.10`), [0030](0030-login-throttling.md) (enables opt-in `--deployed` HTTPS `login-throttle` capped at `20` attempts with typed `"lock test account"` confirmation while keeping `login-spray` local-only), [0036](0036-rate-limit-check.md) (enables opt-in `--deployed` `GET` `rate-limit` capped at `20` requests while keeping `POST` `rate-limit` local-only)

## Context

`DoD 1.10` (*"M2.10: optional sqlmap and Nikto, default request rate, deployed-mode decisions — Default rate set from a measurement; each 'local only until M2.10' item (ZAP attack scan, login throttling, rate-limit) has the owner's decision recorded in an ADR"*) resolves five decisions deferred since `ADR 0005`, `ADR 0010`, `ADR 0011`, `ADR 0023`, `ADR 0025`, `ADR 0030`, and `ADR 0036`:

1. What default request rate, burst, connection, and consecutive-error stop limits govern local and deployed URL scans (`runner.LocalLimits` and `runner.DeployedLimits`).
2. Whether destructive container scanners (`zap-active`, `nuclei-intrusive`, `nuclei-default-login`, `schemathesis`, `access-control-write`, `storage-write`, `reset-limit`, `signup-limit`, `code-limit`, `login-spray`) should gain an opt-in `--allow-destructive` flag on `--deployed` targets or stay permanently local-only.
3. Whether `login-throttle` and `rate-limit` should run on `--deployed` targets and under what bounds.
4. Whether to ship optional `sqlmap` as a SiegeKit plugin.
5. Whether to ship optional `Nikto` as a SiegeKit plugin.

### Empirical measurements and upstream license audit (2026-12-17)

1. **Measured request rates across local targets (`LocalLimits`):**
   - Across CI gate and benchmark runs on OWASP Juice Shop `v20.4.0`, Gitea `1.24.6`, Rocket.Chat `6.13.1`/`8.9.1`, Next.js `16.4.6` + Supabase Auth, Django `5.2.8`, Rails `8.1.4.1`, Laravel `12.73.0`, and SiegeKit's own `vulnApp`:
     - `nuclei` sends `~11,549` HTTP template requests in `~2 min` at `100 req/s` (`Burst: 20`, `MaxConns: 16`).
     - `ffuf` sends `4,758` requests (`SecLists common.txt`, `4,751` paths plus calibration) in `~48 s`.
     - `zap-active` sends `857` to `7,526` requests (up to `37,531` requests with `--zap-browser`, `ADR 0106`) without starving `vulnApp` or Gitea.
     - `schemathesis` sends `21` to `102` requests on fixture specs, and `MaxServerErrors: 100` stopped a `6,173`-retry failure loop (`ADR 0028`) while `ADR 0076` target-clock failure counting stops hung targets without false trips on Juice Shop's intentional `5xx` responses.
2. **Measured request rates across deployed targets (`DeployedLimits`):**
   - `ffuf`'s deployed wordlist (`internal/wordlists`, `210` paths) sends `~215` requests (`~22 s` at `10 req/s`).
   - `access-control` sends at most `400` `GET`/`HEAD` requests (`<= 40 s` at `10 req/s`).
   - `login-throttle` and `rate-limit` pace themselves at `1 req/s` (`<= 21` and `<= 20` requests on deployed targets).
   - On Porchlet's Vercel preview (`ADR 0071`), Vercel's Security Checkpoint triggered at `246` requests even at `<= 10 req/s`; raising `DeployedLimits.Rate` above `10 req/s` would trip CDN/WAF bot checkpoints faster, while `MaxServerErrors: 10` caps exposure of a degraded production or staging host to at most `~90 s` (at `egress.TargetWait = 9 s`).
3. **Upstream license audit of `sqlmap 1.10.12` (commit `0e3c13741aecc42dce4536d8a11d832c074d0fb5`, tagged `2026-12-03`):**
   - `sqlmap`'s `LICENSE` (lines 6–40) is `GPL-2.0-or-later` **with a custom copyright-holder interpretation preamble** explicitly stating:
     > *"we consider an application to constitute a 'derived work' for the purpose of this license if it does any of the following: ... Executes sqlmap and parses the results (as opposed to typical shell or execution-menu apps, which simply display raw sqlmap output and so are not derivative works)"*
   - The same preamble directs commercial or non-GPL integrators to purchase a separate license from `sales@sqlmap.org`.
   - `THIRD_PARTY.md` previously listed `sqlmap` simply as `GPL-2.0`, missing this preamble. Wrapping `sqlmap` and parsing its output into SiegeKit's Apache-2.0 findings pipeline directly triggers the copyright holders' stated derived-work assertion, conflicting with `ADR 0003` (*"must not bind SiegeKit's own Apache-2.0 code"*).
   - Meanwhile, SiegeKit already covers SQL injection through `zap-active` rule `40018` with `ADR 0091` interleaved control-compared re-checking, `ADR 0104` JS-extracted seed URLs, `ADR 0047` `--har` JSON/XML recorded requests, and static SAST rules (`opengrep`, `bandit`, `gosec`).
4. **Upstream license and empirical overlap audit of `Nikto 2.5.0` (`150cb9ef535eda24964253728374beddeed42607`) and `2.6.1` (`d201dac320fc5187eac75e723dd07a716196ec5a`):**
   - Both `COPYING` (`2.6.1`) and `program/databases/db_tests` (`2.5.0` and `2.6.1`) state:
     > *"Database files are NOT licensed under the GPL and may only be distributed as part of the official Nikto package or installer, for use exclusively with Nikto. This file may not be used with any software product without written permission from Chris Sullo"*
   - Distributing or wrapping Nikto as a component of another software product without written permission conflicts with `ADR 0003` and `ADR 0008`.
   - Empirically, in `Nikto 2.5.0` `program/databases/db_tests` (`6,988` lines, `6,951` active test rows; `7,289` lines in `2.6.1`), **`2,623` of `6,951` active rows (`37.7%`)** match primarily on HTTP `200` status without `ffuf -ac` response auto-calibration, producing heavy false-positive floods against single-page apps that serve `200 OK` HTML shells for unknown paths. Nikto's remaining header, cookie, banner, exposed-file, and CVE probes duplicate `zap` (`10010`/`10020`/`10021`/`10036`/`10038`/`10054`), `nuclei` (`11,549` HTTP template requests), and `ffuf` (`4,751` local / `210` deployed paths with `-ac`).

## Decision

1. **Finalize default URL request-rate limits (`internal/runner/url.go`):**
   - `LocalLimits` is finalized from measurements as `{Rate: 100, Burst: 20, MaxConns: 16, MaxServerErrors: 100}`.
   - `DeployedLimits` is finalized from measurements as `{Rate: 10, Burst: 5, MaxConns: 8, MaxServerErrors: 10}`.
   - Both structs are no longer provisional; all "provisional until M2.10" wording is removed from code and documentation.
2. **Keep destructive and state-changing plugins permanently local-only (no `--allow-destructive` on `--deployed`):**
   - `zap-active`, `nuclei-intrusive`, `nuclei-default-login`, `schemathesis`, `access-control-write`, `storage-write`, `reset-limit`, `signup-limit`, `code-limit`, and `login-spray` stay permanently restricted to local targets (`CauseTargetMode` on `--deployed`).
   - `runner.SkipReason` states this as permanent policy (`"runs only on local targets: attack and data-changing scans do not run on deployed targets (ADR 0108)"` and `"can change data on the target, so it runs only on local targets (ADR 0108)"`).
   - On `--deployed` targets, the container egress proxy continues to allow only `GET` and `HEAD` requests from non-destructive container plugins (`zap`, `nuclei`, `ffuf`).
3. **Enable opt-in, bounded `login-throttle` and `GET` `rate-limit` on `--deployed` targets (`internal/login`, `internal/urlcheck`, `cmd/siegekit`):**
   - **`login-throttle` on `--deployed`:**
     - Allowed only when explicitly configured (`--login-url`/`--login-page`, `--login-user`, `--login-body`, `SIEGEKIT_LOGIN_PASSWORD`) and not excluded by `--profile quick`.
     - **HTTPS only (fail-closed pre-DNS refusal):** `cmd/siegekit` refuses plain `http://` `--deployed` scans with `--login-url`/`--login-page` before DNS resolution (`exit 1`) so `SIEGEKIT_LOGIN_PASSWORD` never crosses the internet unencrypted; `internal/urlcheck` (`s.Target == nil || s.Target.Scheme != "https"`) and `login.Check` (`cfg.Target == nil || cfg.Target.Scheme != "https"` when `cfg.VerifyTLS`) both enforce HTTPS fail-closed as defense in depth.
     - **Capped at `20` attempts (`login.DefaultAttempts`):** `cmd/siegekit` refuses `--login-attempts > 20` on `--deployed` (`exit 2`), `internal/urlcheck` skips `> 20` as `CauseTargetMode`, and `login.Check` enforces `cfg.VerifyTLS && attempts > DefaultAttempts` directly.
     - **Dedicated typed terminal confirmation (`login.DeployedPhrase = "lock test account"`):** uses `urlcheck.WriteList` so a human must type `lock test account` in a terminal (`--yes` and `--authorized-host` do not satisfy it; without a terminal or confirmation it skips with `CauseNotConfirmed`).
     - Uses a dedicated `loginSession()` (`ReadOnly: false`, `VerifyTLS: true`, pinned addresses, `1 req/s` pacing, host-block watch) while keeping `throttleSession()` `ReadOnly: true` on deployed targets so `rate-limit` cannot send non-GET/HEAD requests on deployed targets.
     - The deployed scan plan notice explicitly states when `login-throttle`'s capped POST logins are planned.
     - `login-spray` remains permanently local-only (`CauseTargetMode` on `--deployed`).
   - **`rate-limit` on `--deployed`:**
     - Allowed only for `GET` requests (`--rate-limit-url` without `--rate-limit-body`) capped at `20` requests (`ratelimit.DefaultRequests`) at `1 req/s`, over `throttleSession()` (`ReadOnly: true`, `VerifyTLS: true`), and excluded by `--profile quick`.
     - `POST` (`--rate-limit-body`) and `--rate-limit-requests > 20` are refused on `--deployed` in `cmd/siegekit` (`exit 2`), skipped as `CauseTargetMode` in `internal/urlcheck`, and refused in `ratelimit.Check` (`ReadOnly` for `POST` and `cfg.VerifyTLS && n > DefaultRequests`) as defense in depth.
4. **Drop `sqlmap` permanently (owner decision 2026-12-17):**
   - SiegeKit will not wrap `sqlmap` because of `sqlmap`'s copyright-holder `LICENSE` preamble treating any non-GPL tool that executes `sqlmap` and parses its results as a GPL derived work (`ADR 0003`).
   - SQL injection testing relies on `zap-active` `40018` + `ADR 0091` control-compared re-checking + `ADR 0104` JS seed URLs + `ADR 0047` `--har` requests + static SAST (`opengrep`, `bandit`, `gosec`).
5. **Drop `Nikto` permanently (owner decision 2026-12-17):**
   - SiegeKit will not wrap `Nikto` because of its non-GPL `db_tests` distribution/software-product restriction (`ADR 0003`, `ADR 0008`) and its measured `37.7%` HTTP-200 SPA false-positive rate and overlap with `zap`, `nuclei`, and `ffuf`.
   - `THIRD_PARTY.md`, `report.NotTested`, `docs/coverage.md`, `docs/standards-mapping.md`, `docs/agents.md`, `docs/threat-model.md`, `docs/roadmap.md`, `docs/m2-plan.md`, `docs/definition-of-done-1.0.md`, and `docs/milestones/M2.md` are updated to match.

## Evidence

| Claim | Backed by |
| --- | --- |
| `LocalLimits` (`{100, 20, 16, 100}`) and `DeployedLimits` (`{10, 5, 8, 10}`) and permanent `ADR 0108` `SkipReason` wording | `TestSkipReason` (`internal/runner/url_test.go`), `LocalLimits`/`DeployedLimits` (`internal/runner/url.go`), and M2 gate measurements (`ADR 0026`, `0027`, `0028`, `0071`, `0076`, `0106`) |
| `login.Check` refuses plain HTTP / nil target and `attempts > 20` whenever `VerifyTLS` is true; `ratelimit.Check` refuses `n > 20` whenever `VerifyTLS` is true (`--deployed` defense in depth) | `TestCheckLimits` (`internal/login/login_test.go`, `internal/ratelimit/ratelimit_test.go`) |
| Deployed `login-throttle` requires `https://`, `<= 20` attempts, and typed `"lock test account"` (`WriteList`, `ReadOnly: false`, `VerifyTLS: true`); `login-spray` stays local-only; deployed `rate-limit` allows `GET <= 20` (`ReadOnly: true`, `VerifyTLS: true`) and skips `POST` and `> 20` | `TestNeeds`, `TestSkips`, `TestRateLimit`, `TestLogin` (`internal/urlcheck/prepare_test.go`, `internal/urlcheck/throttle_test.go`) |
| CLI refuses `--deployed` `--login-attempts 21`, `--rate-limit-body`, `--rate-limit-requests 21` (`exit 2`), and plain `http://` `--login-url` pre-DNS without leaking `SIEGEKIT_LOGIN_PASSWORD` (`exit 1`); accepts deployed `GET rate-limit` and confirmed deployed `login-throttle` (`"lock test account"`) while skipping declined `login-throttle` and `login-spray` | `TestScanURLDeployed` (`cmd/siegekit/urltarget_test.go`) and updated CLI goldens (`scan-help.golden`, `urlcheck/all-checks.golden`) |
| `report.NotTested` removes provisional `M2.10` text and notes deployed `login-throttle`'s confirmed POST exception | `TestNotTestedDOMXSS` (`internal/report/report_test.go`) |
| `sqlmap 1.10.12` `LICENSE` derived-work preamble and `Nikto 2.5.0`/`2.6.1` `COPYING` + `db_tests` (`2,623 / 6,951 = 37.7%` HTTP-200 rows) | Direct inspection of upstream `sqlmapproject/sqlmap` commit `0e3c13741aecc42dce4536d8a11d832c074d0fb5` (`LICENSE` lines 6–40) and `sullo/nikto` tags `2.5.0`/`2.6.1` (`COPYING`, `program/databases/db_tests`) |

## Consequences

- Deployed URL scans have clear, permanent boundaries: container scanners stay strictly `GET`/`HEAD` (`10 req/s`, `MaxServerErrors: 10`), destructive/data-changing checks never run against deployed targets, and users can still test deployed `GET` rate limiting and HTTPS login throttling (`<= 20` attempts) with explicit flags and typed `"lock test account"` confirmation.
- `SIEGEKIT_LOGIN_PASSWORD` can never traverse plain `http://` on a `--deployed` target because the CLI refuses it before DNS resolution.
- SiegeKit avoids `sqlmap`'s GPL derived-work license claim and `Nikto`'s non-GPL database restriction with no loss of Apache-2.0 license clarity, relying on `zap-active` (with `ADR 0091` re-checking and `ADR 0047`/`0104` inputs), `nuclei`, `ffuf`, and static SAST instead.
- Deep multi-dialect blind SQLi exploitation (time-based/second-order SQLi tuning that `sqlmap` specializes in) remains outside SiegeKit's scope, which matches SiegeKit's threat-model boundary ("no exploitation beyond proving a finding").

## Alternatives considered

- **Add `--allow-destructive` for `zap-active` / `schemathesis` on `--deployed` targets:** rejected because active payloads can corrupt real databases, trigger billing/webhooks, or lock accounts across a deployed site; testing destructive attacks against a local or isolated staging copy avoids real-user damage.
- **Ship `sqlmap` with a separate opt-in GPL acceptance gate or raw-output passthrough:** rejected because SiegeKit parses every tool's results into unified `report.json`/SARIF/HTML findings, which `sqlmap`'s `LICENSE` preamble explicitly classifies as a derived work requiring GPL compatibility or a commercial license.
- **Ship `Nikto` with a stripped custom database:** rejected because `Nikto`'s value is its `db_tests` database, which duplicates `nuclei` and `ffuf` while adding `37.7%` uncalibrated HTTP-200 SPA noise.
