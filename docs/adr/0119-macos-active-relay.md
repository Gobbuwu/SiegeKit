# 0119. macOS active URL scan and update-allowlist VM relay

- Status: Accepted
- Date: 2026-12-26
- Amends: [0018](0018-egress-proxy.md) (item 7), [0019](0019-egress-relay.md) (item 6), [0107](0107-supply-chain-update-egress-and-signatures.md) (macOS `AllowedHosts` isolation)

## Context

`ADR 0018`, `ADR 0019`, and `ADR 0107` restricted active URL scans (`network: target-only`) and host-allowlisted update containers (`AllowedHosts`) to Linux because container engines on macOS (Colima, Docker Desktop, Podman Machine) run containers inside a Linux VM where host `AF_UNIX` sockets cannot be connected across the VM filesystem boundary. As a result, `siegekit scan URL` refused macOS (`CausePlatform`), and `siegekit update` on macOS fell back to default bridge `egress`.

## Decision

1. **Per-run 256-bit token-authenticated TLS 1.3 transport (`internal/relay/token.go`):**
   - `ListenEgress` generates an ephemeral self-signed ECDSA P-256 certificate (`relay.crt`, mode `0444`) alongside `relay.token` and `relay.port` (mode `0444`).
   - `NewTokenListener(ln, tokenHex, handshakeTimeout)` wraps the TLS 1.3 listener (`127.0.0.1:0`), validates a 64-character lowercase hex token (`crypto/rand`, 256 bits) followed by `\n` (65 bytes total) via `crypto/subtle.ConstantTimeCompare` within `handshakeTimeout` (`5s`), and bounds concurrent handshakes by `MaxConns` (`1024`) so slow or unauthenticated local peers cannot stall `Accept()`.
   - `ServeUnixToTCP(ctx, unixLn, addrs, tokenHex, caPEM)` accepts connections on a container-side Unix socket, dials the first reachable VM host gateway (`host.docker.internal:<port>`, `host.lima.internal:<port>`, `host.containers.internal:<port>`, caching the working gateway across connections), establishes TLS 1.3 pinned strictly to `caPEM`, writes `tokenHex + "\n"`, and forwards bidirectionally with `CloseWrite()` half-close propagation.
2. **Waiter `--relay-bridge` mode (`internal/waiter`, `internal/waiterbin`):**
   - `siegekit-waiter --relay-bridge=SOCKET,PORT,TOKEN-FILE[,CERT-FILE]` runs inside the relay container, validates the 64-hex token file (and optional pinned cert file without following symlinks), removes any stale socket, listens on `SOCKET` with mode `0666`, prints `listening on SOCKET`, handles `SIGTERM`/`SIGINT`, and runs `relay.ServeUnixToTCP`.
   - Reproducible static Linux waiter binaries (`internal/waiterbin/bin/waiter-linux-{amd64,arm64}`) are rebuilt with `go1.27.5` (`TestEmbeddedMatchesSource`).
3. **macOS relay and tool container isolation (`internal/sandbox/darwin_relay.go`, `sandbox.go`, `internal/runner/active.go`):**
   - `ListenEgress(dir)` writes `relay.token`, `relay.port`, and `relay.crt` (`0444`) into `0711` `r/` nested inside a `0700` outer run directory (relocated under `$HOME` via `MkdirTemp`, `ADR 0095`).
   - `Engine.StartRelay` on `darwin` writes the embedded `waiterbin.Binary(runtime.GOARCH)` executable into `dir`, creates a per-run named volume `<name>-vol`, and starts `siegekit-relay-<hex>` (`RelayImage`) mounting `dir` read-only at `/siegekit/token` and `<name>-vol` at `/var/tmp`, running `/siegekit/token/siegekit-waiter --relay-bridge=/var/tmp/egress.sock,<port>,/siegekit/token/relay.token,/siegekit/token/relay.crt`.
   - Tool containers for both `target-only` active scans and `AllowedHosts` data updates on `darwin` run with **`--network none`**, mount `<relay>-vol` read-only at `/siegekit/relay`, and run `siegekit-waiter` with `--relay=127.0.0.1:8080,/siegekit/relay/egress.sock`.
   - `StopRelay` removes both the relay container (`forceRemove`) and `<name>-vol` (`removeRelayVolume`, ignoring `no such volume`).
4. **Platform checks and CI (`.github/workflows/macos-colima.yml`):**
   - `Spec.validate`, `urlcheck.Scan`, `cmd/siegekit/urltarget.go`, and CLI usage allow `linux` and `darwin` and refuse other platforms with `CausePlatform` (`"active tests run only on Linux and macOS (ADR 0119)"`).
   - `.github/workflows/macos-colima.yml` runs on `macos-15-intel` with Colima, executing `TestDescribe`, `TestContainerUpdateAllowlist`, and a live local HTTP fixture `siegekit scan --only ffuf,served-secrets,public-maps` check.

## Threat Model Guarantees

- **Tool container isolation (`T19`, `T21`):** The tool container keeps `--network none` (loopback only, no VM or LAN routes) on macOS, identical to Linux.
- **Host loopback protection:** Only `127.0.0.1:<ephemeral>` is bound on the macOS host; unauthenticated local processes on the Mac cannot use the egress proxy or allowlist proxy without presenting the per-run 256-bit token within `5s` (verified in constant time), and `relay.token` travels over TLS 1.3 pinned to the per-run certificate `relay.crt` across the VM bridge.
- **Least-privilege relay container:** The relay container runs SiegeKit's own static `siegekit-waiter` binary (no tool code, no target files, read-only rootfs, all capabilities dropped, `no-new-privileges`, memory and PID limits).

## Consequences

- Active URL scans (`siegekit scan URL`) and host-allowlisted `siegekit update` runs work on macOS with Colima, Docker Desktop, and Podman Machine while keeping the Linux `--network none` + `AF_UNIX` path unchanged.
- Each active or `AllowedHosts` run on macOS creates and removes one named volume (`<name>-vol`) in addition to the relay container.

## Alternatives considered

- **Opening an unauthenticated TCP port on `127.0.0.1`:** Would expose the target proxy or update allowlist proxy to any local process on the Mac without authorization. Rejected in favor of the per-run 256-bit token handshake.
- **Joining the tool container to `--network container:<relay>` on macOS:** Would share the relay container's VM network namespace (which needs VM gateway reachability) with untrusted tool code. Using `--network none` + named volume `egress.sock` keeps tool containers completely network-isolated.
