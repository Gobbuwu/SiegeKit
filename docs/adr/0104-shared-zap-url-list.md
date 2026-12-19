# 0104. Shared GET URL list for ZAP plugins

- Status: Accepted
- Date: 2026-12-11
- Serves: DoD 1.7 (ADR 0067 Build PR 5 / Decision 7)

## Context

Without a browser recording (`--har`), ZAP's spider only sees HTML links and forms on the pages it fetches. On single-page applications such as OWASP Juice Shop, API routes live inside JavaScript bundles as string or template literals (for example `` `${this.host}/search?q=${criteria}` `` or `` `/rest/products/search?q=${q}` ``). Because `internal/coderoutes`'s JavaScript tokenizer previously dropped template literals containing `${...}`, those routes were invisible even to static script extraction, leaving `zap-active` with zero confirmed SQL injection findings on Juice Shop when no `--har` file was supplied ([ADR 0067](0067-checks-finish-or-say-so.md) Decision 7).

At the same time, SiegeKit already fetches the target's start page, up to 20 same-origin linked pages, and their scripts once per URL scan (`internal/served`, `internal/urlcheck`). Re-fetching them separately for ZAP would duplicate traffic, and importing raw URLs without filtering would send GET requests to action-word routes (such as `/rest/user/change-password` or `/rest/saveLoginIp`, [ADR 0048](0048-get-replay-skips-actions.md)) or static assets, or inject huge OpenAPI route lists that blow up ZAP's active scan runtime.

## Decision

1. **Preserve template-literal pieces in `internal/coderoutes` (`jsroutes.go`) in linear $O(N)$ time.**
   - Static template literals (no `${...}`) continue to emit `tString`.
   - Dynamic template literals emit `tTemplate` for their first non-empty literal piece and `tTemplateTail` for later pieces (so trailing segments like `/reviews` or `/settings` after `${id}` are not emitted as root routes), `{`, the tokenized `${...}` expression, and `}`, writing directly to the tokenizer's output slice with a nesting cap of `maxTemplateNest = 64` (skipping deeper nesting iteratively without recursion).
   - `coderoutes.ScriptPaths(src, origin)` extracts same-origin GET URLs from string literals and dynamic template literals in JavaScript bundles and inline `<script>` tags (`served.InlineScripts`), keeping literal query keys (such as `?q=`) without inventing integer values while skipping arguments to non-GET HTTP client calls (`post`/`put`/`patch`/`delete` or `{method: "POST"}`) in linear $O(N)$ time.
   - `coderoutes.CleanSeedPath(raw, origin)` validates same-origin paths (`target.SendablePath`, ASCII printable without whitespace/control/unescaped characters, valid `url.ParseRequestURI`, no `.`/`..` dot segments, not bare `/`), and filters out static extensions (`authz.IsStaticPath`) and action-word paths/queries (`authz.ActionReason`).
   - `coderoutes.DedupeSeedPaths(paths)` sorts deterministically and keeps at most one URL per `(path, sorted unique query-parameter key set)` so value-only query variants do not crowd out distinct routes.

2. **Extract the shared list once in `internal/urlcheck` with zero extra fetches when start-page checks run.**
   - `urlcheck.Scan.WantSeedURLs` is set by `cmd/siegekit` whenever `--har` is not given and at least one planned plugin satisfies `runner.UsesSeedURLs(m)` (a ZAP plugin whose `run.config.jobs` includes a `spider` job).
   - At the end of `urlcheck.Scan.Run` (before `s.col.cleanup()` removes the fetched files), `buildSeedURLs` reuses `s.col` if already collected by `served-secrets`, `public-maps`, `backend-live`, or `storage-write`, or calls `s.startPage(ctx)` once if no start-page check ran (for example `--only zap-active`).
   - It collects candidates from fetched `served.Page` URLs, HTML `<a href>`/`<area href>` page links (`served.Links`), inline `<script>` bodies (`served.InlineScripts`), and fetched `served.Script` files (`coderoutes.ScriptPaths`), excluding the target's start URL itself (`s.Target.String()`).
   - The list is capped at `urlcheck.MaxSeedURLs = 200`; any excess URLs are recorded as `report.Gap{Cause: report.GapOverLimit, Path: report.URLGapPath(p), Detail: "GET not sent to ZAP: over the 200-URL limit on extracted routes"}` (path only, never query parameters).
   - If the host blocked during collection (`s.col.block != nil`) or the start-page fetch errored (`s.col.err != nil`), `SeedURLs()` returns empty so ZAP runs or stops under its own host watch without masking the block.

3. **Mount the shared list read-only at `manifest.URLListMount` (`"/siegekit/files/urls"`) and import before `spider`.**
   - `manifest.URLListMount` is reserved in `internal/manifest`: no plugin artifact may mount it.
   - `runner.RunURL` writes `urls.txt` once per run into the run's private work directory (rejecting any URL containing `\r` or `\n`), mounts it read-only at `URLListMount` for each ZAP plugin that uses it, and inserts `{"type": "import", "parameters": {"type": "url", "fileName": "/siegekit/files/urls/urls.txt"}}` before the first `spider` job via `withImport(jobs, "url", ...)`.
   - Each seeded ZAP plugin records `input: "<N> GET URL(s) from the app's pages and scripts"` and carries any `SeedGaps` in `gaps` (which `BuildLedger` reconciles as `GET` routes).
   - When `--har` is supplied, `WantSeedURLs` is `false` so recorded HAR behavior (ADR 0047) and test-account confirmation remain unchanged; inside `runner`, `opt.Recorded` also takes precedence over `opt.SeedURLs` on `zap-active`.

4. **Do not dump OpenAPI specs into ZAP's shared URL list.**
   - OpenAPI operations are already tested by `schemathesis` and `access-control` route sweeps; importing hundreds of OpenAPI GET operations (for example Gitea's 229 GET operations) into ZAP active scanning multiplies scan duration without adding proportional value.

## Consequences

- Running `siegekit scan` without `--har` against single-page apps now gives both passive `zap` and active `zap-active` script-referenced GET routes (including query parameters such as Juice Shop's `/rest/products/search?q=`), finding and confirming SQL injection (`40018`) without requiring a browser recording.
- Both `zap` and `zap-active` inspect the same deterministic, action-filtered, static-filtered, capped URL list, while any overflow past 200 routes is reported explicitly in `gaps` and `ledger.json`.
- A new parallel `zap-juice-shop` gate job (`testdata/known-answers/juice-shop-no-har.json`) checks this path on every real-repo gate run across rootless Podman and rootful Docker on amd64 and arm64.
- Template literals with dynamically computed hostnames or paths assembled across multiple statements remain out of scope for static extraction and still benefit from `--har`.

## Alternatives considered

- **Spider only without a shared URL list (ADR 0067 Q7 B).** Misses SPA API routes entirely without `--har`, including Juice Shop's search SQL injection. Rejected.
- **Dump OpenAPI GET routes into ZAP's URL list.** Multiplies active-scan request volume on large specs (such as Gitea's 229 GET routes) that `schemathesis` already covers. Rejected.
- **Separate start-page fetch inside `runner.RunURL`.** Duplicates HTTP traffic when `served-secrets` or `public-maps` already fetched the start page and scripts, and violates the single start-page watch count. Rejected.

## Evidence

- Unit & wiring tests: `coderoutes` (`ScriptPaths`, `CleanSeedPath`, `DedupeSeedPaths`), `internal/urlcheck` (`buildSeedURLs` reuse and `MaxSeedURLs = 200` `GapOverLimit`), `internal/runner` (`withImport`, `UsesSeedURLs`, `SeedGaps`).
- PR `#144` (`0d67063`): CI run [`48879463144`](https://github.com/Gobbuwu/SiegeKit/actions/runs/48879463144) (success) and Real-repo gate run [`48879463311`](https://github.com/Gobbuwu/SiegeKit/actions/runs/48879463311) (success, including `zap-juice-shop` `testdata/known-answers/juice-shop-no-har.json` across rootless Podman and rootful Docker on `amd64` and `arm64`).
