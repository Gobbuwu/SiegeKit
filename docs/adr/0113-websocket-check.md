# 0113. Native Go WebSocket check (`websocket`)

- Status: Accepted
- Date: 2026-12-18
- Serves: DoD 1.14
- Amends: [0035](0035-access-control-replay.md) (extends WebSocket read-only message differential replay alongside HTTP GET/HEAD replay), [0049](0049-write-replay.md) (keeps WebSocket messages out of `access-control-write` while routing recorded WebSocket read calls to `websocket`), [0050](0050-method-calls-sent-as-post.md) (reuses method-call envelope unwrapping and `control.go` ID control swaps for DDP, SockJS DDP, Socket.IO, JSON-RPC, and action/type JSON frames), [0088](0088-porchlet-pr-c.md) (extends the 4-probe `Origin` anti-flake rule to WebSocket handshakes)

## Context

SiegeKit's HTTP replay checks skipped WebSocket fallback transports (SockJS / Engine.IO polling, [ADR 0050](0050-method-calls-sent-as-post.md)) and did not inspect `ws://` / `wss://` upgrade handshakes or `_webSocketMessages` recordings (DoD item 14):

1. **Cross-Site WebSocket Hijacking (CSWSH, `CWE-1385`):** When a WebSocket handshake relies on ambient session cookies (`Cookie`) without enforcing the browser `Origin` header, a third-party site visited by a signed-in user can open a WebSocket connection to the target and read or trigger messages.
2. **Broken access control in recorded WebSocket calls (DDP, SockJS DDP, Socket.IO v4, JSON-RPC, and action JSON):** Applications such as Meteor/Rocket.Chat, Socket.IO apps, and custom JSON-message APIs dispatch object reads over a persistent WebSocket (`{"msg":"method",...}`, `42["event",...]`, `{"jsonrpc":"2.0",...}`, `{"action":...}`). An endpoint that checks HTTP cookies only at upgrade or omits per-object authorization inside the socket handler leaks another user's records to outsider account `C` or member account `B`.

Automatically probing common WebSocket paths (`/ws`, `/socket.io`, `/websocket`) on every URL scan would alter request counts and active plugin lists asserted in existing CI gates (`gate.yml` on OWASP Juice Shop). Explicit endpoint naming (`--ws-url`) or WebSocket traffic recorded in `--har` is therefore required.

## Decision

1. **Pinned RFC 6455 transport inside `internal/egress` (`websocket.go`, `session.go`).**
   - `egress.Upgrade` and `(*egress.Session).Upgrade` perform RFC 6455 HTTP/1.1 `GET` upgrades directly over SiegeKit's pinned target addresses (`cfg.Addrs`, `cfg.LocalAddr`, `ADR 0005` / `0096`), applying `VerifyTLS`/`RootCAs`, `Label` `User-Agent`, `SIEGEKIT_EXTRA_HEADERS` (`addExtra`), `cfg.Watch` host-block detection on non-`101` HTTP responses, handshake `101` `Sec-WebSocket-Accept` verification, capped frame reads (`MaxWSFrameCap`), and single-decision `errkind.OutcomeOf` tallying (`TestOneOutcomeRule`) without adding third-party WebSocket dependencies to `go.mod`.
   - `WSConn.WriteText` enforces `cfg.ReadOnly` (refusing frame writes with `errkind.ErrNotSent` before touching the wire, and `WSConn.Close` closes a `ReadOnly` socket directly after the `101` response with zero client frames written).

2. **4-probe cookie-bound CSWSH handshake check (`internal/websocket`, `websocket-cross-origin`).**
   - Registered as `websocket` at index `14` (end of `urlcheck.checkList` and `planOrder`), gated on `--ws-url` (validating `ws://`, `wss://`, `http://`, `https://`, or `/path` on the target's origin via `target.OnOrigin` with query strings allowed for `?EIO=4&transport=websocket` and fragments/userinfo rejected) or WebSocket HAR entries (up to `MaxEndpoints = 10`; skips with `report.CauseNoInput` and `0` requests otherwise).
   - On both `--deployed` (`ReadOnly: true`) and local targets, when target-origin session `Cookie` headers are available in `--har` or `SIEGEKIT_SESSION_B` / `SIEGEKIT_SESSION_C`, `websocket.Check` executes four `GET` upgrade handshakes closing immediately with zero frames sent:
     1. Same-Origin (`t.Origin()`), without `Cookie`,
     2. Foreign `Origin` (`https://siegekit-origin-test.invalid`, RFC 2606), with `Cookie`,
     3. Same-Origin (`t.Origin()`), with `Cookie`,
     4. Foreign `Origin` (`https://siegekit-origin-test.invalid`), with `Cookie` (extending [ADR 0088](0088-porchlet-pr-c.md)'s anti-flake guard).
   - Emits `websocket-cross-origin` (`High`, `Confirmed`, `CWE-1385`) only when Probe 1 was refused (`Status >= 400`, excluding `408`/`429`) and Probes 2, 3, and 4 all completed `101 Switching Protocols`. Public or token-in-frame sockets that upgrade anonymously (Probe 1 returns `101` with no `Cookie`) are counted in `Summary` instead of triggering false-positive CSWSH findings. Inconclusive outcomes record `report.Gap` entries (`ADR 0087`) and halt remaining endpoints on `errkind.Timeout`.

3. **Local-only HAR `_webSocketMessages` differential read replay (`internal/authz/websocket_reads.go`).**
   - `ParseWebSocketHAR` captures target-origin `Cookie` headers across same-origin HAR entries, discovers WebSocket endpoints (`MaxWebSocketEndpoints = 10` with `EndpointGaps`), and extracts up to `MaxWebSocketReads = 50` deduplicated read-named outbound text frames (`_webSocketMessages`, excluding writes, subscriptions/ping/control frames, and `lockoutReason` names; overflowing to local-only `ReadGaps`) while recording per-connection greeting frames (`DDP connect`, Socket.IO `40/ns,`) as `Setup`.
   - `CheckWebSocketReads` runs on **local targets only** under `"test accounts"` confirmation (`Need{Kind: TestAccounts}`), factoring `checkRPCReads` in `post_reads.go` so WebSocket and HTTP POST RPC calls share the `A -> C -> B -> no-login -> Control -> Again` oracle, `seenLoggedInRPC` (expired-C protection), clean server Close (`io.EOF` -> `403` refusal), and `WebSocketReadFindings` (`cross-account-read`, `b-only-read`, `no-login-read`, `no-login-secret`) with `Sources[].Plugin = "websocket"`.
   - `write_rpc.go` and `control.go` add packet unwrapping, refusal detection, and ID control swaps (`mapBodyIDs`) for raw/SockJS DDP `params`, Socket.IO v4 `42[/ns,][ack]["event",...]` arguments (ignoring `?EIO=4` transport parameters via `isSocketIOQuery`), JSON-RPC, and action/type JSON frames without changing HTTP control protocols.

## Evidence

- `internal/egress/websocket_test.go`: verifies `Session.Upgrade` (`HTTP` & `HTTPS`/`WSS`, masked client/fragmented server frames, ping/pong, `ErrTooLarge`, bad `Sec-WebSocket-Accept` `NoAnswer`, non-`101` `Answered`, path validation `NotSent`, `ReadOnly` handshake allowance vs `WriteText` `ErrNotSent` refusal, and `Origin`/extra header forwarding).
- `internal/authz/websocket_reads_test.go`: verifies `ParseWebSocketHAR` (HTTP/WS cookie capture & deduplication, DDP/SockJS/Socket.IO/action JSON classification, setup framing, control/write/lockout/duplicate filtering, `10`-endpoint & `50`-message caps), `control.go` ID swaps & `unwrapRPCAnswer`/`envelopeRefused`, and `CheckWebSocketReads` (DDP + Socket.IO outsider leaks, B-only leak, clean WS close refusal, owner-enforced zero-FP control, and `--deployed` refusal).
- `internal/websocket/websocket_test.go` + `FuzzWebSocketParsers`: verifies `ParseURL`, `CollectEndpoints`, 4-probe CSWSH detection in `target.Deployed` `ReadOnly: true` (`0` frames written after `101`), zero false positives on strict `Origin`, anonymous upgrade, and flaky `502`, plus fuzzing across malformed URLs and HAR payloads.
- `internal/urlcheck/websocket_test.go`, `urlcheck_test.go`, `internal/runner/websocket_test.go`, `cmd/siegekit/urltarget_test.go`: plant `/realtime/ws` (missing `Origin` check + DDP `loadRoomNotes(901)` + Socket.IO `getInvoice(101)` leaks vs `getStrictVault`/`getStrictNote` refusals) and `/realtime/ws-strict` on `vulnApp`, and verify end-to-end local detection, `--deployed` CSWSH-only behavior, `ledger.json` routes, `"test accounts"` prompt scoping, `--ws-url` validation, and unchanged CI/golden/known-answer defaults.

## Consequences

- WebSocket endpoints can now be audited for cookie-bound CSWSH (`--deployed` and local) and read-only HAR message authorization leaks (local only) without altering REST-only scans or CI gates when neither `--ws-url` nor WebSocket HAR traffic is supplied.
- **Not covered:** Guessed WebSocket paths not given via `--ws-url` or `--har`, unrecorded WebSocket client messages outside `--har`, binary protobuf WebSocket frames, state-changing WebSocket writes/mutations, and token-in-frame handshake authentication for CSWSH.

## Alternatives considered

- **Adding a third-party Go WebSocket library (`gorilla/websocket` or `nhooyr.io/websocket`) to `go.mod`:** rejected because a compact RFC 6455 client in `internal/egress` keeps `go.mod` unchanged, avoids new external dependency supply-chain surface, and directly integrates pinned-IP dialing, `cfg.Watch`, `ReadOnly` write guards, and `errkind.OutcomeOf`.
- **Requiring CSWSH checks without cookie proof (flagging every `101` accepting foreign `Origin`):** rejected because public WebSocket feeds and token-in-frame sockets (such as Meteor/Rocket.Chat DDP where the handshake authenticates later in a `login` frame rather than an HTTP `Cookie`) would produce false-positive `High` findings on every upgrade.
