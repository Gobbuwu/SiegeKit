# 0111. Unrecorded spec writes and multi-step workflow checks in `access-control-write`

- Status: Accepted
- Date: 2026-12-18
- Serves: DoD 1.11, DoD 1.12
- Amends: [0049](0049-write-replay.md) (unrecorded state-changing operations from explicit `--openapi` specs with A's read-back, and multi-step workflow step-skipping replay under `access-control-write`), [0052](0052-route-sweep.md) (extends OpenAPI route coverage from `GET` reads to object-scoped `PUT`/`PATCH`/`POST`/`DELETE` writes when explicitly requested via `--openapi`)

## Context

`access-control-write` ([ADR 0049](0049-write-replay.md), [ADR 0050](0050-method-calls-sent-as-post.md), [ADR 0054](0054-write-replay-known-answers.md)) previously replayed only the state-changing requests present in account A's HAR recording, plus synthesized `PUT`/`PATCH`/`DELETE` tries on object paths A already read or created. Two coverage gaps remained before 1.0:

1. **DoD item 11 — Unrecorded writes from the API spec:** State-changing routes documented in an application's OpenAPI 3 or Swagger 2.0 specification that A's UI session never exercised (for example an admin-only or unlinked `POST /api/invoices/{id}/void` or `PUT /api/invoices/{id}` endpoint) were never tested as outsider **C**, **B**, or with **no login**. Enabling this automatically for discovered specs would inflate or mutate scans on targets such as Gitea (whose `/swagger.v1.json` declares 223 write operations; 874 requests per repository including reads, [ADR 0049](0049-write-replay.md)), so explicit `--openapi` intent is required alongside strict local-target and write confirmations.
2. **DoD item 12 — Multi-step workflow step skipping (CWE-841):** Multi-step workflows recorded by account A (such as `create -> pay/verify -> complete/submit`) previously replayed prerequisite steps before `final` rather than testing whether the application allows `final` to execute directly on a fresh copy after an earlier gate step (`pay`, `verify`, `otp`, `approve`, `shipping`, etc.) is omitted.

## Decision

1. **Explicit `--openapi` spec writes (`SpecWriteRoutes`, `AddSpecWrites`, `RemoveSpecWrites`, `MaxSpecWrites = 30`).**
   - Unrecorded spec writes run **only on local targets** (`mode == target.Local`) inside `access-control-write` (`--replay-writes`), **only when the caller explicitly passes `--openapi`** (`PendingOpenAPI` in `urlcheck.Scan`), preserving zero change to default `--har` scans and existing CI gates.
   - `SpecWriteRoutes` parses OpenAPI 3 and Swagger 2.0 specs (JSON or YAML via `yamlToJSON`), resolves `#/components/parameters/`, `#/components/requestBodies/`, `#/components/schemas/`, and Swagger 2.0 `#/definitions/` `$ref`s (bounded recursion depth `6`), and extracts `PUT`, `PATCH`, `DELETE`, and object-scoped `POST` operations carrying at least one path parameter (skipping malformed paths and collection `POST`s with no path parameter).
   - Operations whose path fails `lockoutReason`, whose parameters fail SSRF/host checks (`asksURL` / `asksAddressName`), or that duplicate an already-recorded HAR method + route template (or an already-generated spec candidate) are excluded.
   - Every added `Write` (`FromSpec: true`, `SpecRoute` set) **requires** a matching recorded object A already read (`bestReadBack`), either an existing recorded ID on that noun/collection (`withID` / ID-free collection match) or an object-scoped copy from A's matching `Create` (`Create` + `Cleanup` + `Prereqs`), so replay always targets a real owned object and reads back A's state after the attempt.
   - Candidate spec writes are capped at **`MaxSpecWrites = 30`** per run; skipped excess operations are recorded via `report.GapOverLimit` (`"not tried: over the 30-spec-write limit"`).
   - When `--openapi` names a remote URL on the target's origin and the user declines `change test data`, or spec retrieval fails before replay, `RemoveSpecWrites` rolls back all spec-derived writes, gaps, lockout tallies, and skip counts via `specRollback`. When remote `--openapi` retrieval returns `500`/non-spec output, `(*Scan).FailSpec` records the check failure instead of silently dropping unrecorded writes.

2. **Spec-write verification and confirmation in `WriteCheck`.**
   - `WriteCheck` seeds A's baseline read for `FromSpec` writes on `w.Parent`, replays in `C -> no-login -> B` order (using A's fresh `Create` copy when present, swapped CSRF via shared `swapCSRF`), and confirms acceptance using the same two-read differential oracle (`Before`, `Control`, `Again`, `After`, `Settle`).
   - `FromSpec` `POST` writes are judged alongside `PUT`/`PATCH`/`DELETE` when read-back confirmation on `w.Parent` proves a state mutation (`High` + `Confirmed` with read proof, `Medium` + `CheckByHand` when ambiguous or non-mutating). Spec writes are attributed in `ledger.json` with `report.SourceOpenAPI`.

3. **Multi-step workflow step-skipping detection (`flowsFor`, `CheckFlows`, `MaxFlows = 10`).**
   - `ParseWrites` harvests created object IDs (`w.ids`) and invokes `flowsFor`, inspecting recorded non-GraphQL, non-RPC `2xx` `POST`/`PUT`/`PATCH` sequences tied to a recorded `Create` (`rc.ids`) whose nouns match (`readNoun`).
   - Within each workflow sequence linked to an object copy and backed by a `readBack` `GET`, `classifySubAction` identifies intermediate **gate** steps (`pay`, `payment`, `charge`, `billing`, `verify`, `verification`, `validate`, `otp`, `code`, `mfa`, `2fa`, `approve`, `approval`, `authorize`, `authz`, `review`, `shipping`, `delivery`, `address`, `kyc`) and a terminal **end** step (`complete`, `finish`, `finalize`, `fulfil`, `fulfill`, `submit`, `place`, `commit`, `execute`, `confirm`, `capture`, `settle`, `activate`, `redeem`, `apply`), rejecting action paths failing `lockoutReason` or `DELETE` calls.
   - Distinct workflows `(finalMethod, finalTemplate, skippedTemplate)` are capped at **`MaxFlows = 10`**, with excess workflows reported as `report.GapOverLimit`.
   - `CheckFlows` enforces `mode == target.Local && !sess.Config().VerifyTLS` and `!sess.Config().ReadOnly`, creates a fresh object copy as **account A**, executes all non-skipped prerequisite steps, captures `Before` + `Control` + `Again` baseline reads on A's copy (using `onCopy` / `ReadNamesCopy`), **omits `fl.Skipped`**, submits `fl.Final` (applying noun-scoped ID replacement via `withID`/`pathWithID` and `swapCSRF`), and reads back A's state (`After` + `Settle`).
   - A workflow finding (`workflow-step-skipped`, **`CWE-841`**, category `authorization`) requires **all** of: A's `Create` produced a new copy ID, non-skipped `Prereqs` succeeded (`2xx`), `fl.Final` was not blocked (`!Blocked`, non-4xx/5xx/redirect failure), and A's state actually transitioned (`Changed(After)` settled by `Settle`). Noisy or inconclusive read-backs (including when `Recreated && !ReadNamesCopy`) downgrade cleanly to `Medium` + `CheckByHand` with `OutcomeUnseen`; clear differential state changes emit `High` + `Confirmed`; refuted skips record `report.RefutedByRead` candidates via `RecordFlowCandidates`.

4. **Shared UI, summary, and CLI integration.**
   - `urlcheck` renders `SpecWritePrompt` (only when `--openapi` is explicitly passed) and includes `w.Flows` in the `change test data` confirmation list (`WriteLabels`), runs `Deps.FlowCheck` within `access-control-write`, merges `FlowFindings`, `FlowResult.Gaps()`, `RecordFlowCandidates`, and `WriteSummaryWithExtras`, and records both `SourceOpenAPI` and `SourceHAR` events in `ledger.json`.
   - `MaxSpecWrites = 30` and `MaxFlows = 10` candidate matrices are covered in `internal/authz/candidates_test.go` (`TestEveryWriteCandidateEnds`).

## Evidence

- Unit tests (`internal/authz/spec_writes_test.go`, `flows_test.go`, `candidates_test.go`, `write_test.go`): `SpecWriteRoutes` OpenAPI 3 & Swagger 2.0 parsing/YAML/`$ref`/SSRF/exclusion coverage; `AddSpecWrites` & `RemoveSpecWrites` rollback; `WriteCheck` confirming unrecorded `PUT`/`PATCH`/`DELETE`/`POST` spec writes as outsider C/no-login/B; `TestParseFlowsExtractionGateAndFinal`, `TestCheckFlowsStepSkippingAndZeroFP`, and `TestFlowsHardeningGraphQLMatrix429NoisyAndGaps` proving zero false positives when gates are enforced, `429` tracking, and `GapNoAnswer`/`GapOverLimit` attribution; `TestEveryWriteCandidateEnds` covering all `FromSpec` and flow outcome paths.
- Fixture integration (`internal/runner/vulnapp_test.go`, `internal/runner/authz_outsider_test.go`):
  - `TestAuthzUnrecordedSpecWritesFindsPlantedIssue` plants `/api/invoices` + `/api/invoices/openapi.json` (`POST /api/invoices/{id}/void` unrecorded and vulnerable; `POST /api/invoices/{id}/star` unrecorded and enforced — non-mutating 200 for outsiders, refuted via `RefutedByRead`) and verifies detection as `High`/`Confirmed` without false positives on `star`.
  - `TestAuthzMultiStepFlowSkipFindsPlantedIssue` plants `/api/checkouts` (vulnerable: `complete` succeeds without `pay`) and `/api/strict-checkouts` (enforced: `complete` returns `409 Conflict` without `pay`) and verifies `workflow-step-skipped` (`CWE-841`) on `/api/checkouts` with zero findings on `/api/strict-checkouts`.
- Wiring & CLI tests (`internal/urlcheck/access_test.go`, `cmd/siegekit/write_test.go`): `TestWriteReplaySpecWritesAndFlows` and `TestScanURLOpenAPISpecWritesAndFlows` verify local execution, explicit `--openapi` gating, `SpecWritePrompt` wording, `FailSpec` on 500 spec errors, ledger attribution, and `--deployed` refusal.

## Consequences

- Passing `--openapi` alongside `--replay-writes` on a local target now tests unrecorded API writes on objects A owns without mutating or slowing down scans that omit `--openapi`.
- Multi-step flows in recorded HARs automatically test whether omitting intermediate gate steps allows workflow completion, with bounded impact (`MaxFlows = 10`).
- **Not covered:** Unrecorded collection-level `POST` routes with no path parameter or no owned object read-back in the HAR, deployed targets (permanently local-only per ADR 0108), non-HTTP/WebSocket flows (DoD 1.14), and workflows where A's object ID does not appear across steps or has no readable state endpoint.

## Alternatives considered

- **Running spec writes from auto-discovered `/swagger.v1.json` without explicit `--openapi`:** rejected because large specs (such as Gitea's 874 write operations) would alter existing gate scans and slow default `--replay-writes` runs unexpectedly; explicit `--openapi` makes extra API mutation opt-in and predictable.
- **Skipping read-back verification for unrecorded `POST` spec writes:** rejected because without A's baseline and post-write read-back on the parent object, `2xx` responses cannot distinguish genuine state mutation from no-op/ignored endpoints.
- **Skipping `Settle` confirmation on `CheckFlows`:** rejected because asynchronous or timestamped read responses could trigger false `High`/`Confirmed` `CWE-841` findings without verifying that A's mutated state persisted across a second read.
