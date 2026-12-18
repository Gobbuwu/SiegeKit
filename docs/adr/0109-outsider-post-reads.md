# 0109. Outsider reads sent as POST (DDP and JSON-RPC method calls)

- Status: Accepted
- Date: 2026-12-18
- Serves: DoD 1.18 (outsider reads sent as POST, local targets only, under the write check's confirmation)
- Amends: [0035](0035-access-control-replay.md), [0049](0049-write-replay.md), [0050](0050-method-calls-sent-as-post.md), [0051](0051-outsider-account-c.md)

## Context

`access-control` ([ADR 0035](0035-access-control-replay.md), [ADR 0051](0051-outsider-account-c.md)) replays only `GET` and `HEAD` requests. Applications built on DDP (such as Rocket.Chat's `POST /api/v1/method.call/<method>`) or JSON-RPC (such as Kanboard's `POST /jsonrpc.php`) send reads as `POST` requests whose method name is inside the request body. [ADR 0050](0050-method-calls-sent-as-post.md) identified read-named RPC method calls (`call.reads()`) so `access-control-write` would not misreport them as unauthorized writes, leaving access control of read-named POST method calls untested.

Because a method whose name starts with a read verb can still mutate state (for example Rocket.Chat's `getStatistics` with `refresh`, `cloud:getOAuthAuthorizationUrl`, and `livechat:getNextAgent` noted in ADR 0050), replaying read-named POST method calls cannot run unconditionally in `access-control` or on `--deployed` targets. DoD 1.18 therefore places them under `access-control-write`'s confirmation, on local targets only.

## Decision

1. **Scope and confirmation (`internal/authz/write.go`, `internal/urlcheck/access.go`).**
   - `ParseWrites` retains deduplicated read-named `POST` DDP and JSON-RPC method calls (`rpcOp(body)` where `call.reads() == true`, excluding lockout words and socket fallback transports) in `Writes.POSTReads`, capped at `MaxPOSTReads = 50` (overflow entries emit `GapOverLimit` URL gaps in `Writes.Gaps`).
   - Non-RPC `readPath` POSTs (`Writes.ReadPOSTs`, such as Meteor `/__meteor__/dynamic-import/fetch` and Gitea `/-/fetch-redirect`) and GraphQL queries (`Writes.GraphQLReads`) remain excluded here. When `len(Writes.POSTReads) == 0`, plans, confirmation prompts, `input`, `result` summaries, findings, candidates, ledger events, and request counts remain byte-identical to prior releases.
   - `access-control-write` runs when either `len(Writes.Writes) > 0` or `len(Writes.POSTReads) > 0`, local targets only (`CauseTargetMode` on `--deployed`), excluded from `--profile quick`, under the single `test accounts` + `change test data` confirmation (`WriteList` lists each call with `(read-named method call)`). `CheckPOSTReads` enforces `mode == target.Local && !VerifyTLS && !ReadOnly` before sending any request.

2. **Replay order, envelope unwrapping, and refusals (`internal/authz/post_reads.go`).**
   - Each `POSTRead` is replayed in read order: `A -> C -> B -> no login` on the same `egress.Session` as `WriteCheck`.
   - Raw wire answers are kept for `findings.Answer` block-page matching ([ADR 0071](0071-host-blocked-or-down.md)) and status/byte reporting.
   - Before comparison (`HoldsData`, `sameShape`, `compare`, `contentNoise`, `namesA`, and `SecretFields`), 2xx RPC answers are unwrapped via `unwrapRPCAnswer`:
     - Non-refused DDP (`{"message":"{\"msg\":\"result\",...,\"result\":<R>}","success":true}`) and JSON-RPC (`{"jsonrpc":"2.0","result":<R>,"id":...}` or batch) answers are re-encoded as `{"data": <R>}` using `json.Number`, so top-level `statusKeys` (`"message"`, `"result"`, `"success"`) do not hide payload data and DDP's stringified JSON is unpacked into per-field slots.
     - 2xx answers matching `envelopeRefused(body, kind)` (`success: false`, DDP inner `error`, or JSON-RPC non-null `error` / all-error batch) are treated as explicit RPC refusals (`eChanged` for senders, and `rpcTurnedAway` for unauthenticated calls alongside HTTP `401`/`403`/`3xx`). For a DDP control answer that returns an error inside HTTP `200`, the inner DDP JSON string is surfaced so `control.go` extracts error slots rather than a single escaped string.
     - `seenLoggedInRPC` proves account C's session works either by HTTP status difference (`seenLoggedIn`, e.g., HTTP `200` or `400` vs `401` on Rocket.Chat `method.call`) or by HTTP `200` non-error for C vs HTTP `200` `envelopeRefused` for no login (e.g., JSON-RPC servers that refuse unauthenticated calls inside HTTP `200`). An expired C session returning HTTP `401` or HTTP `200` + RPC error on every call never satisfies `seenLoggedInRPC` and never lowers B's findings.
     - When a recording contains both writes and POST reads, `CWorks` is shared across both phases (`WriteResult.CWorkedElsewhere`) so C proven working in either phase informs `b-only-*` lowering in both.

3. **RPC body ID control swap inside `control.go` (`internal/authz/control.go`).**
   - To preserve the single-protocol AST invariant (`TestControlOnly`, `TestCompareOnly`), RPC body ID inspection (`mapBodyIDs`, `hasRequestID`), control swapping (`controlRequestSwap`), and control-plus-second-read observation (`observeRequest`) live in `internal/authz/control.go`.
   - Object IDs are read and swapped only in `params` (never envelope call IDs): for object `params`, at `idKey(k)` fields (excluding `reTimeKey` time fields) whose value satisfies `isID`; for positional array `params`, at `params[0]` when `isID` holds (e.g., Rocket.Chat room IDs in `loadHistory` and `getRoomRoles`) plus any nested object `idKey` fields, leaving positional limits/counts in `params[1:]` (such as `50` in `loadHistory`) untouched.
   - Slug-based calls with no ID in URL or `params` (such as `getRoomByTypeAndName(["p", "priv-ab"])`) have `noID == true`, following the existing no-ID rule (`CheckByHand` with `NoControl`, named in `olderRuleNote`).

4. **Findings, per-method variants, candidates, and ledger.**
   - `POSTReadFindings` emits `cross-account-read` (`High` + `Confirmed` `CWE-639` when URL or `params` holds an ID; `High` + `CheckByHand` `NoControl` when `namesA`; `Medium` + `CheckByHand` `NoControl` `CWE-862` otherwise), `b-only-read` (`Low`, `CheckByHand`, `MaybeByDesign`), `no-login-read` (`Medium`, `CWE-306`, `MaybeByDesign`), and `no-login-secret` (`High`, `CWE-200`, `PatternOnly`), all sourced from `access-control-write`.
   - When the path does not already end in `/<method>` (such as shared `/jsonrpc.php` or `/api/rpc`), `rpcVariant` sets `Finding.Variant = "method " + method` and passes the same variant to `findings.FingerprintAt` in `RecordPOSTReadCandidates`, preventing distinct RPC read methods on one endpoint from collapsing during `findings.Dedupe`.
   - `urlcheck.Scan.LedgerEvents` records `POSTReads` routes under `access-control-write` in `ledger.json`.

## Evidence

### 1. Live Rocket.Chat Measurement (`6.13.1` and `8.9.1` on GitHub Actions, cgroup v2)

Measured end-to-end with the built `siegekit` binary (`siegekit scan --no-save --only access-control-write --replay-writes --har alice.har --har-user alice`) against fresh containers of MongoDB `8.0.38` (`docker.io/library/mongo@sha256:9441accde1ef1963cd2c03f8b375d0e68fd0eec1ee087fb5735a4a688023e4f4`) and Rocket.Chat `6.13.1` (`docker.io/rocketchat/rocket.chat@sha256:f245efa7c787b686463fdf1d33c71ce61209d538c05b82640d8ccd6e30d1db86`, `amd64`) and `8.9.1` (`docker.io/rocketchat/rocket.chat@sha256:180984d4a2b0e9348484f662cf9c34f549aacbe744e0ad907ccb871e85475f0d`, `amd64` + `arm64`), in temporary CI run [50211973240](https://github.com/Gobbuwu/SiegeKit/actions/runs/50211973240) (workflow removed before merge). Private group `priv-ab` had members `alice` (A) and `bob` (B) with a private message seeded; `carol` (C) was outside the room.

Observed real Rocket.Chat wire responses for `alice`, `bob`, `carol`, and no login:
- `loadHistory` (`6.13.1` & `8.9.1`): `alice` and `bob` received HTTP `200` with the private message in `result.messages`; `carol` received HTTP `200` with `{"msg":"result","id":"3","result":false}` (`success: true`); no login received HTTP `401`.
- `getRoomByTypeAndName` (`["p", "priv-ab"]`): `alice` and `bob` received HTTP `200` with the room object; `carol` received HTTP `200` (`6.13.1`) or HTTP `400` (`8.9.1`) with DDP `error: "error-no-permission"`; no login received HTTP `401`.
- `getRoomRoles`: on `6.13.1`, `alice` and `bob` received HTTP `200` with `alice`'s `"owner"` role entry, `carol` received HTTP `200` with DDP `error: "error-invalid-user"`, and no login received HTTP `401`; on `8.9.1`, Rocket.Chat removed the `getRoomRoles` DDP method (`HTTP 400: Method 'getRoomRoles' not found [404]` for all logged-in accounts), so SiegeKit counted it as `1 did not answer account A with data and were not sent further` with zero false findings.

| Rocket.Chat | Runner / Arch | Engine (cgroup v2) | Job ID | Working B & C (`exit 0`) | Expired C (`exit 3`) | Requests |
| --- | --- | --- | --- | --- | --- | --- |
| `6.13.1` | `ubuntu-latest` (`amd64`) | Podman `5.7.0` rootless | `154858459306` | `0` `cross-account-read`, `3` `b-only-read` (low: `loadHistory`, `getRoomByTypeAndName`, `getRoomRoles`) | `0` `b-only-read`, `3` `cross-account-read` + expired-C note | `16` / `16` |
| `6.13.1` | `ubuntu-latest` (`amd64`) | Docker `29.4.2` rootful | `154858459552` | `0` `cross-account-read`, `3` `b-only-read` (low) | `0` `b-only-read`, `3` `cross-account-read` + expired-C note | `16` / `16` |
| `8.9.1` | `ubuntu-latest` (`amd64`) | Podman `5.7.0` rootless | `154858459134` | `0` `cross-account-read`, `2` `b-only-read` (low: `loadHistory`, `getRoomByTypeAndName`; `getRoomRoles` removed in `8.9.1`) | `0` `b-only-read`, `2` `cross-account-read` + expired-C note | `11` / `11` |
| `8.9.1` | `ubuntu-latest` (`amd64`) | Docker `29.4.2` rootful | `154858459347` | `0` `cross-account-read`, `2` `b-only-read` (low) | `0` `b-only-read`, `2` `cross-account-read` + expired-C note | `11` / `11` |
| `8.9.1` | `ubuntu-24.04-arm` (`arm64`) | Podman `4.9.3` rootless | `154858458887` | `0` `cross-account-read`, `2` `b-only-read` (low) | `0` `b-only-read`, `2` `cross-account-read` + expired-C note | `11` / `11` |
| `8.9.1` | `ubuntu-24.04-arm` (`arm64`) | Docker `28.0.4` rootful | `154858459421` | `0` `cross-account-read`, `2` `b-only-read` (low) | `0` `b-only-read`, `2` `cross-account-read` + expired-C note | `11` / `11` |

Every result was identical across rootless Podman and rootful Docker on `amd64` and `arm64`.

### 2. Unit, Planted-Issue, and CLI Tests

- `internal/authz/post_reads_test.go`: `TestParseWritesPOSTReads`, `TestControlRequestSwapRPC`, `TestCheckPOSTReadsRocketChatPrivateRoom` (covering `200 result:false`, `400 error-no-permission`, `200 DDP error`, and leaked `getDeletedRoomMessages`), `TestCheckPOSTReadsJSONRPCVariantsAndExpiredC` (200 JSON-RPC refusals, `Variant` dedupe separation on `/jsonrpc.php`, expired-C non-lowering), `TestCheckPOSTReadsNoLoginAndSecretsAndDeployedGuard`, `TestEveryPOSTReadCandidateEnds` (combinatorial candidate accounting and fingerprint parity), and `TestWriteSummaryWithPOSTReads`.
- `internal/runner/vulnapp_test.go` & `internal/runner/authz_outsider_test.go`: planted outsider POST-read leaks (`POST /api/teams/rpc` JSON-RPC `getTeamAuditNotes` and `POST /api/v1/method.call/loadRoomNotes` DDP) and member-only reads (`getTeamRoster`, `loadHistory`), verified by `TestAuthzOutsiderPOSTReadsFindsPlantedIssues` (both leaks `High` + `Confirmed` `CWE-639`, both member-only reads `Low` `b-only-read`, all 4 preserved through `findings.Dedupe`, and `target.Deployed` refused before sending).
- `internal/urlcheck/access_test.go` (`TestWriteReplayPOSTReads`) & `cmd/siegekit/write_test.go` (`TestScanURLPOSTReadsOnly`): POST-read-only HARs, mixed write + POST-read HARs, `WriteList` prompt, `ledger.json` events, `--deployed` and `--profile quick` refusals.

## Consequences

- Outsider access control on read-named DDP and JSON-RPC POST method calls is now tested locally under `--replay-writes` with the same `C -> B -> no login`, control-swap, `b-only-read`, expired-C, and candidate-accounting guarantees as `GET` reads.
- **Not covered:** non-RPC `readPath` POSTs (`ReadPOSTs`), GraphQL queries (separate DoD 1.13 item), WebSocket DDP frames (separate DoD 1.14 item), positional IDs beyond `params[0]`, and `--deployed` targets (permanently excluded because read-named RPC methods can still mutate state).

## Alternatives considered

- **Running POST reads inside `access-control` without write confirmation:** rejected because ADR 0050 measured read-named Rocket.Chat methods that can still write (`getStatistics` with `refresh`, `cloud:getOAuthAuthorizationUrl`, `livechat:getNextAgent`), and DoD 1.18 requires local-only execution under the write check's confirmation.
- **A separate plugin ID (`access-control-post-read`):** rejected because it would prompt the user for a second `WriteList` confirmation and split RPC calls from the same HAR across two plugin rows.
- **Comparing raw DDP/JSON-RPC wire bodies without unwrapping:** rejected because `statusKeys` includes `"message"`, `"result"`, and `"success"`, which makes `HoldsData` return `false` on every DDP response and collapses DDP's escaped JSON string into one slot.
