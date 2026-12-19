# 0094. Per-route HTTP coverage ledger (`ledger.json`)

- Status: Accepted
- Date: 2026-12-10
- Amends: [0007](0007-findings-format.md) (per-route ledger written beside `report.json` on URL scans), [0009](0009-honest-results.md) (routes show `tested` or `untested` with typed causes, never "secure"), [0067](0067-checks-finish-or-say-so.md) (per-route visibility into what checks ran or skipped), [0087](0087-url-check-caps-are-gaps.md) (sanitized path templates only), [0089](0089-typed-verdicts.md), [0090](0090-refuted-candidates-kept.md)
- Serves: DoD 1.7 (every check names what it was given and what was left out), DoD 2: Hand triage, DoD 4: Documentation

## Context

`report.json` summarizes coverage per check (`plugins[]`) and lists findings (`findings[]`), `refuted[]`, `inconclusive[]`, and `gaps[]`. That tells a reviewer how each check fared overall, but does not give a single per-route view answering which HTTP routes were discovered (from `--har`, OpenAPI, `--source` server code, flags, start-page links, or wrapped tools), which checks tested each route, and why specific routes were left untested (`action-get`, `lockout-write`, `no-id`, `url-param`, `unreadable-param`, `not-recorded`, `over-limit`, or a run-level skip `cause`).

Cloudflare's `security-audit` skill builds a coverage ledger alongside its findings (`VALIDATION-AND-REPORTING.md`). Proposal step P4 adapts that concept into SiegeKit's own vocabulary.

## Decision

1. **Written by default on URL scans only (`cmd/siegekit/scan.go`, `cmd/siegekit/urltarget.go`).**
   - Every URL scan writes `ledger.json` (`schemaVersion: 1`, mode `0600`, `O_NOFOLLOW`) in `--report-dir` alongside `report.html`, `report.json`, and `report.sarif`.
   - Directory-only scans do not write `ledger.json`.
   - `report.json` (`schemaVersion: 1`) and `internal/store` saved runs remain unchanged; terminal output and `report.html` add a concise one-line route summary pointing to `ledger.json`.
2. **SiegeKit-native per-route schema (`internal/report/ledger.go`, `docs/agents.md`).**
   - `routes[]` is keyed by `(method, path)` and sorted by `(path, method)`.
   - `path` uses canonical OpenAPI / server-code templates (e.g., `/api/orders/{id}`) when known, otherwise `report.URLGapPath(p)` (no query, fragment, matrix parameters, host, or credentials). Concrete filled sweep IDs are matched in memory via `RouteEvent.MatchPath` and never serialized to `ledger.json`.
   - `sources[]` names every source that saw the route (`har`, `openapi`, `code`, `flag`, `start-page`, `tool`).
   - `checks[]` records each check's disposition on the route with status in `finding`, `inconclusive`, `refuted`, `tested`, `untested` (plus `verdict`, `blocker`, `cause`, `detail`, and `fingerprint`), and enriches `GET`/`HEAD` and write routes when selected `access-control` or `access-control-write` checks skipped or did not cover them (`not-recorded`, `no-input`, etc.).
3. **Route enumeration (`internal/openapi/routes.go`, `internal/authz`, `internal/urlcheck/ledger.go`).**
   - `openapi.Routes` extracts all HTTP methods (`GET`, `HEAD`, `POST`, `PUT`, `PATCH`, `DELETE`, `OPTIONS`) from JSON and YAML OpenAPI 3 / Swagger 2.0 specs with `BasePath` joined and bounded (`MaxRoutes = 10000`) and alias-depth guarded.
   - `authz.HAR` and `authz.Writes` record skipped routes (`action-get`, `lockout-write`, `no-id`, `url-param`, `unreadable-param`) with canonical templates or query-stripped paths.
   - `urlcheck.Scan.LedgerEvents()` collects OpenAPI, code, HAR read/write, flag/page throttle, and start-page routes, while `BuildLedger` reconciles all target-origin findings, refuted candidates, inconclusive candidates, and URL gaps from `report.Run`.
4. **Secret redaction and bounded output (`internal/report/report.go`, `hideall_test.go`, `ledger_validate.go`).**
   - `Run.Ledger` is attached with `json:"-"` before `Run.Hide(...)`, so `Run.Hide` redacts every exported string in `ledger.json` automatically (`TestHideEveryField`).
   - `MaxLedgerRoutes = 2000` caps `routes[]`; `totalRoutes` and `summary` always reflect all routes, `truncated` is set to `true`, and `finding` and `inconclusive` routes are preserved before truncating `refuted`/`tested`/`untested` routes.
   - `ValidateLedger` and `internal/report/checkledger` verify schema, ordering, path hygiene, summary counts, target-origin finding/candidate completeness, and secret absence in `.github/workflows/gate.yml` URL gate jobs.

## Evidence

| Claim | Backed by |
|---|---|
| Multi-method OpenAPI JSON/YAML extraction with `BasePath` and `MaxRoutes` cap | `TestRoutesJSONAndYAML`, `TestRoutesCapsLargeSpec` (`internal/openapi/routes_test.go`) |
| Route merging, status precedence, priority truncation at `MaxLedgerRoutes`, gap replacement of placeholders, methodless/swept route resolution, path sanitization, and invariant validation | `TestBuildLedgerMergesAndRanksRoutes`, `TestBuildLedgerTruncationPreservesFindingsAndInconclusive`, `TestLedgerSummaryLineAndJSON`, `TestValidateLedgerCatchesBrokenInvariants`, `TestBuildLedgerReplacesPlaceholderTestedWithGaps`, `TestBuildLedgerResolvesMethodlessAndSweptGapsWithoutDuplicates`, `TestBuildLedgerSanitizesMalformedAndControlPaths`, `TestBuildLedgerEnrichesAllOpenAPIAndCodeRoutesWithNotRecorded` (`internal/report/ledger_test.go`) |
| `Run.Hide` redacts all `Ledger` fields | `TestHideEveryField` (`internal/report/hideall_test.go`) |
| Skipped HAR/sweep/write routes record canonical templates and typed causes without queries | `TestHARRecordsSkippedRoutes`, `TestWritesRecordsSkippedLockoutRoutes` (`internal/authz/ledger_test.go`) |
| End-to-end `urlcheck` route enumeration, stop causes, and start-page path fallback | `TestScanLedgerEventsEnumeratesSourcesAndStatuses`, `TestCheckDispositionUsesStopReasonAndStartPageUsesTargetPath` (`internal/urlcheck/ledger_test.go`) |
| CLI directory scan omits `ledger.json`; URL scan writes mode `0600` `ledger.json` passing `ValidateLedger`; `SIEGEKIT_EXTRA_HEADERS` redacted | `TestScan`, `TestScanURL`, `TestScanURLHidesExtraHeaders` (`cmd/siegekit`), alongside `gate.yml` URL `checkledger` gate checks |
| `docs/agents.md` documents every `ledger.json` field, status, source, and untested cause | `TestAgentsGuideListsEveryLedgerField` (`docs/embed_test.go`) |
| Full Linux & macOS CI + URL gate jobs (`checkledger`) | PR `#134`: CI run `48517007141` (`5/5` green on `d267b60`) and Real-repo gate run `48517007126` (`132/132` green on `d267b60`) |

## Consequences

- Every URL scan gives humans and AI agents (`siegekit agents`) a machine-readable map of tested and untested HTTP routes without leaking queries, IDs, or extra-header secrets.
- Directory scans, `report.json` (`schemaVersion: 1`), and saved runs in `internal/store` stay backwards-compatible.
- Known limit: wrapped tools (`zap`, `zap-active`, `nuclei`, `ffuf`, `schemathesis`) do not expose full internal crawl/probe lists in `ledger.json`; they appear via routes where they raised findings, refutations, or gaps (`tool`), plus any routes shared with SiegeKit's own enumeration.

## Alternatives considered

- **Conforming strictly to Cloudflare's `validate-coverage-ledger.cjs` schema:** Rejected because its fields (`agent_id`, `wave`, `attempts`, `reassignment_reason`, `agents/<id>/artifacts/...`) model multi-wave LLM agent assignments and would require synthetic placeholder values for SiegeKit's deterministic checks.
- **Embedding `routes[]` inside `report.json`:** Rejected to keep `report.json` compact and backwards-compatible with existing `schemaVersion: 1` consumers.
- **Parsing raw ZAP/ffuf/Nuclei stdout logs into `ledger.json`:** Rejected to avoid coupling to unstable tool output formats and bloating the ledger with thousands of 404 probes.
