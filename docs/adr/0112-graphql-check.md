# 0112. Native Go GraphQL check (`graphql`)

- Status: Accepted
- Date: 2026-12-18
- Serves: DoD 1.13
- Amends: [0035](0035-access-control-replay.md) (extends GraphQL read-only query differential replay alongside HTTP GET/HEAD replay), [0049](0049-write-replay.md) (keeps GraphQL queries out of `access-control-write` while routing them to `graphql`), [0050](0050-method-calls-sent-as-post.md) (reuses method-call envelope unwrapping and `control.go` ID control swaps for GraphQL)

## Context

SiegeKit's existing web checks (`access-control-write`) inspected GraphQL bodies only to skip queries and replay `mutation` writes ([ADR 0049](0049-write-replay.md)). Dedicated GraphQL API checks remained unimplemented (DoD item 13):

1. Open `__schema` introspection (even over `GET ?query=...` or on `405`-falling-back `POST` endpoints),
2. Unbounded query batching via multiple aliased root fields or JSON array batches (enabling rate-limit evasion and resource amplification), and
3. Read-only GraphQL `query` authorization testing (BOLA / missing authentication / unauthenticated secrets), where GraphQL servers commonly answer failures inside HTTP `200` JSON `"errors"` payloads alongside `"data": null` or noisy `"extensions"` metadata.

Automatically probing guessed `/graphql` paths on every URL scan would alter active plugin sets and request counts asserted in existing CI gates (`gate.yml` on OWASP Juice Shop). Explicit endpoint naming (`--graphql-url`) or GraphQL requests recorded in `--har` is therefore required.

## Decision

1. **Native Go `graphql` URL check registered at the end of `urlcheck`.**
   - `internal/graphql` implements SiegeKit's native `graphql` check (`Family: "dast"`, `Watch: WholeRun`, `Attack: false`, `MaxEndpoints = 10`, `MaxAnswer = 2 MiB`).
   - Appended at the end of `urlcheck.checkList` and `urlcheck.planOrder`, preserving existing plugin ordering while skipping cleanly with `report.CauseNoInput` (`0` requests) whenever neither `--graphql-url` nor a GraphQL request in `--har` is provided.
   - `cmd/siegekit` adds `--graphql-url URL` (accepted on URL scans only and validated via `target.OnOrigin` without query strings or fragments) and invokes `authz.ParseGraphQLHAR` when `--har` is supplied.

2. **Mode-aware introspection and bounded batching (`graphql.Check`).**
   - **Deployed targets (`--deployed`, `ReadOnly: true`, `VerifyTLS: true`):** sends strictly **1 `GET <path>?query=%7B__schema%7BqueryType%7Bname%7Dtypes%7Bname%7D%7D%7D`** request per unique endpoint (up to `MaxEndpoints = 10`); zero `POST` requests, zero batching probes, and zero HAR query replays.
   - **Local targets (`mode == target.Local`, `ReadOnly: false`, `!VerifyTLS`):**
     - **Introspection:** sends `POST` JSON `{"query":"{__schema{queryType{name}types{name}}}"}`, falling back to `GET ?query=...` if the server returns `405 Method Not Allowed`. Non-empty type names under `data.__schema.types` on HTTP `200` JSON emit `graphql-introspection` (`Low`, `Confirmed`, `CWE-200`). HTML SPA catch-alls and `"errors"`-only responses are ignored.
     - **Bounded batching (full profile only, skipped under `--profile quick`):** sends at most **2 `POST`** requests per endpoint: (a) a `20`-alias query `{a0:__typename ... a19:__typename}` (`AliasBatchCount = 20`) and (b) a `10`-element JSON array batch `[{"query":"{__typename}"}, ...]` (`ArrayBatchCount = 10`). HTTP `200` responses returning non-empty string `__typename` results for all `20` aliases and/or all `10` array elements without errors emit `graphql-batch-not-limited` (`Low`, `Confirmed`, `CWE-770`).
     - Inconclusive probe outcomes (`Timeout`, `ServerError`, `TooLarge`, etc.) record `report.Gap` entries (`ADR 0087`) for both introspection and batching probes.

3. **Recorded HAR GraphQL `query` differential replay (`internal/authz/graphql_reads.go`).**
   - `ParseGraphQLHAR` extracts GraphQL endpoints (capped at `MaxGraphQLEndpoints = 10` with `EndpointGaps`) and read-only `query` operations from `POST` JSON documents (single and batch) and `GET ?query=...` requests (capped at `MaxGraphQLQueries = 50` with `QueryGaps`, emitted only on local runs). `mutation` operations, `subscription` operations, duplicates, and queries matching `lockoutReason` are excluded from query replay while still contributing endpoint paths for introspection/batching.
   - Replays run on **local targets only** under explicit `"test accounts"` terminal confirmation (`Need{Kind: TestAccounts}`) via `authz.CheckGraphQLQueries`, reusing `CheckPOSTReads`'s `A -> C -> B -> no-login -> Control -> Again` differential oracle (`post_reads.go`):
     - `rpcGraphQL` unwraps `{"data": ...}` (dropping `"extensions"` timing/tracing metadata so differential comparison succeeds) and treats HTTP `200` responses failing `GraphQLRefused` (`"errors"` with no data value, `success`/`succeeded: false`, or non-empty `userErrors`) as explicit refusals, preventing false positives on owner-enforced `200` JSON responses.
     - `control.go` extends `mapBodyIDs`, `mapGraphQLInlineArgs`, `mapGraphQLURL`, `hasRequestID`, and `controlRequestSwap` inside `control.go` (preserving `TestControlOnly` and `TestCompareOnly`) to locate and deterministically swap IDs inside JSON `"variables"` (object or stringified JSON), inline scalar query arguments (ignoring `$variable` definitions, field aliases, and pagination args such as `limit`), and `GET ?query=&variables=` URLs.
     - Findings reuse `cross-account-read`, `b-only-read`, `no-login-read`, and `no-login-secret` attributed to `Sources[].Plugin = "graphql"` with per-operation `Variant` (`"operation <name>"`) and emit `ledger.json` events (`SourceFlag` and `SourceHAR`).

## Evidence

- `internal/authz/graphql_reads_test.go`: verifies `ParseGraphQLHAR` (`POST` & `GET` extraction, mutation/subscription/lockout filtering, caps/gaps), `TestGraphQLControlSwap` (`variables`, inline arguments preserving `$id` and `limit`, `GET` URLs, non-GraphQL REST untouched), and `TestCheckGraphQLQueries` (unwrapping `data`, ignoring `extensions`, zero false positives on HTTP `200` `errors`, `CWorks` distinction across HTTP `200` refusals, `"graphql"` source attribution, and `--deployed` refusal).
- `internal/graphql/graphql_test.go` + `FuzzGraphQLParsers`: verifies `ParseURL`, `CollectEndpoints`, `--deployed` `GET`-only introspection (`0` `POST`s), local `405` `GET` fallback introspection, `--profile quick` batching skip, bounded `20`-alias / `10`-array batching, HAR query replay, inconclusive batching gap reporting, and fuzzing across malformed inputs.
- `internal/urlcheck/graphql_test.go`, `urlcheck_test.go`, `internal/runner/graphql_test.go`, `cmd/siegekit/urltarget_test.go`: plant `/graphql` on `vulnApp` (`invoice` outsider BOLA leak vs `strictNote` HTTP `200` owner refusal, open `__schema` introspection, `20`-alias and `10`-array batching) and verify end-to-end local detection, zero false positives, `--deployed` `GET`-only behavior, `--graphql-url` validation, `"test accounts"` prompt scoping, `ledger.json`, and unchanged CI/golden/known-answer defaults.

## Consequences

- GraphQL APIs can now be tested on both local targets (introspection, bounded batching, and authenticated HAR `query` BOLA/auth replay) and deployed targets (`GET` introspection only) without affecting REST-only scans or CI gates when neither `--graphql-url` nor GraphQL HAR traffic is given.
- **Not covered:** Unrecorded GraphQL queries not present in `--har`, nested GraphQL query depth/cost DoS beyond bounded `20`-alias / `10`-array batching, `subscription` WebSocket transport (covered under DoD 1.14), and live external GraphQL fixture gate jobs.

## Alternatives considered

- **Wrapping an external container scanner (such as GraphQL Cop or Clairvoyance):** rejected because SiegeKit already parses GraphQL requests and refusals natively in `internal/authz`, avoiding container bloat and allowing tight reuse of the verified differential ID-control oracle without bypassing `egress` / `errkind` invariants.
- **Probing common GraphQL paths (`/graphql`, `/api/graphql`) automatically without flags or HAR entries:** rejected because probing extra paths on non-GraphQL targets would alter request budgets and Juice Shop known answers on every existing scan.
