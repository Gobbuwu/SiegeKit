# 0107. Supply-chain image signature verification and update container egress allowlists

- Status: Accepted
- Date: 2026-12-17
- Serves: DoD 1.17, DoD 5: Supply chain
- Amends: [0008](0008-supply-chain.md) (CI verification of upstream OCI image signatures and attestations), [0014](0014-offline-tool-data.md) (restricts update containers on Linux to declared `data.allowedHosts`), [0066](0066-go-module-download.md) (chains `--proxy` through SiegeKit's host allowlist proxy on Linux data updates)
- Amended by: [0116](0116-mobile-mobsf-targets.md) (documents MobSF `v4.7.1` upstream Cosign unsigned inventory status), [0119](0119-macos-active-relay.md) (restricts macOS update containers to declared `data.allowedHosts` behind `--network none` via the VM bridge)

## Context

`DoD 1.17` ("Approved follow-ups: image signature checks (after checking which publishers sign); update containers restricted to publisher hosts") closes two open supply-chain gaps tracked in `ADR 0008`, `ADR 0014`, `THIRD_PARTY.md`, and `docs/threat-model.md` (`T10`, `T19`):

1. **Update container outbound reach (`T19`).** Previously, `siegekit update` ran `trivy`, `osv-scanner`, and `grype` on the container engine's default bridge network (`Network: "egress"`). Although no user repository or credentials were mounted, a compromised tool image running in update mode could contact arbitrary internet hosts, local LAN services, or cloud metadata addresses (`169.254.169.254`).
2. **Upstream OCI image signatures (`T10`).** Every built-in image was pinned by `@sha256` digest, but CI did not verify upstream Cosign signatures or attestations where publishers sign their releases, nor did `THIRD_PARTY.md` record which publishers sign and which do not.

### Empirical measurements (2026-12-17)

1. **Exact HTTPS hosts used by built-in `data` plugins (verified from pinned upstream source code and live unranged + ranged `GET` redirect traces):**
   - `trivy` (`v0.76.2`, `pkg/db/db.go`): pulls `mirror.gcr.io/aquasec/trivy-db:2` (redirects `302` within `mirror.gcr.io`) and falls back to `ghcr.io/aquasecurity/trivy-db:2` (`GET /v2/.../blobs/...` returns `307` to `pkg-containers.githubusercontent.com`). Allowed hosts: `["ghcr.io", "mirror.gcr.io", "pkg-containers.githubusercontent.com"]`.
   - `osv-scanner` (`v2.7.1`, `osv-scalibr` `enricher/vulnmatch/osvlocal/osvlocal.go`): downloads offline ecosystem zip files directly (`200`) from `https://osv-vulnerabilities.storage.googleapis.com`. Allowed hosts: `["osv-vulnerabilities.storage.googleapis.com"]`.
   - `grype` (`v0.122.1`, `grype/db/v6/distribution/client.go`): fetches `latest.json` and the `.tar.zst` database archive directly (`200`) from `https://grype.anchore.io/databases/v6/...`. Allowed hosts: `["grype.anchore.io"]`.
2. **Upstream signature audit across all 12 unique pinned OCI images (index + `linux/amd64` and `linux/arm64` child manifests):**
   - **Signed & externally verifiable (4 images):**
     - `docker.io/aquasec/trivy@sha256:8f6bb947...`: Sigstore OCI bundle (`application/vnd.dev.sigstore.bundle.v0.3+json`), GitHub Actions OIDC (`https://token.actions.githubusercontent.com`), identity `https://github.com/aquasecurity/trivy/.github/workflows/reusable-release.yaml@refs/tags/v0.76.2`.
     - `ghcr.io/pycqa/bandit/bandit@sha256:b405a808...`: legacy Cosign `.sig` tag, GitHub Actions OIDC (`https://token.actions.githubusercontent.com`), identity `https://github.com/PyCQA/bandit/.github/workflows/build-publish-image.yml@refs/heads/main`.
     - `ghcr.io/securego/gosec@sha256:7bcf1edb...`: Sigstore OCI bundle + Rekor transparency log signed by `securego/gosec` `v2.30.0` `cosign.pub` (SPKI SHA-256 `xwn3IPXzCD0V8sCJh+Q/MWHTtXLBJRYWNJ9RoPrhklg=`).
     - `docker.io/bridgecrew/checkov@sha256:122602cf...`: legacy Cosign `.att` CycloneDX DSSE attestation, GitHub Actions OIDC (`https://token.actions.githubusercontent.com`), identity `https://github.com/bridgecrewio/gha-reusable-workflows/.github/workflows/publish-image.yaml@refs/heads/main`.
   - **Unsigned or lacking a published external verification root (8 images):** `gitleaks`, `osv-scanner`, `syft`, `grype`, `alpine`, `zap-stable` (per-arch child manifests carry a CrashOverride Chalk bundle whose public key is not published outside the bundle), `nuclei`, and `schemathesis` (unsigned BuildKit attestation manifests only).

## Decision

1. **Manifest `data.allowedHosts` (`internal/manifest`, `schemas/plugin-manifest.schema.json`, `internal/sandbox.CheckAllowedHost`):**
   - Every manifest declaring a `data` section must list 1 to 16 distinct, exact lowercase DNS host names in `data.allowedHosts` (no wildcards, ports, schemes, IP literals, single-label names, or `.local`/`.localhost` domains).
   - Built-in manifests `plugins/trivy/plugin.json`, `plugins/osv-scanner/plugin.json`, and `plugins/grype/plugin.json` declare only the empirically verified publisher hosts above.
2. **Update container isolation on Linux (`internal/waiter`, `internal/waiterbin`, `internal/sandbox/allowlist.go`, `internal/sandbox/sandbox.go`, `internal/runner/data.go`):**
   - `runner.Update` passes `m.Data.AllowedHosts` into `sandbox.Spec.AllowedHosts` (validated again by `sandbox.Spec.validate`, permitted only when `Network == "egress" && DataWritable`).
   - On Linux, `sandbox.Engine.EngineArgs` starts the update container with `--network none`, points `HTTP_PROXY`/`HTTPS_PROXY` (and lowercase forms) to `http://127.0.0.1:8080`, clears `NO_PROXY`, and mounts `Egress.CAFile` (if set) read-only at `/siegekit/ca.pem` without exposing any corporate `--proxy` URL in container environment variables.
   - `siegekit-waiter` accepts `--relay=127.0.0.1:8080,/run/siegekit/proxy.sock`, opening the loopback TCP listener before spawning the tool child and forwarding connections via `internal/relay` to the read-only mounted Unix socket `/run/siegekit/proxy.sock`. Embedded static Linux waiters (`internal/waiterbin`) are rebuilt reproducibly with `go1.27.5`.
   - On the host, `allowlistProxy` listens on the Unix socket and accepts only `CONNECT <host>:443` for hosts in `Spec.AllowedHosts` where `r.URL.Host` and `Host` match. Plain HTTP methods, non-443 ports, unlisted hosts, and early pipelined data are refused (`403` / closed).
   - After `200 Connection established`, `allowlistProxy` peeks the TLS `ClientHello` using Go's stdlib `crypto/tls.Server` (`GetConfigForClient`) over a 64 KiB-capped `io.TeeReader` (without terminating TLS or sending alert bytes), clears the handshake read deadline immediately afterwards so multi-minute database streams never time out, and closes the connection without dialing upstream if TLS is absent, SNI is empty, or SNI does not match the `CONNECT` host.
   - For direct connections (`Egress.Proxy == ""`), `allowlistProxy` resolves the host on the host, requires every returned IP to satisfy `target.Classify(a) == target.Public` (preventing loopback, RFC1918, and `169.254.169.254` DNS-rebinding/split-horizon SSRF), orders IPv4 before IPv6, and tries each address in turn.
   - When `Egress.Proxy != ""`, `allowlistProxy` still enforces `CONNECT <allowedHost>:443` and TLS `ClientHello` SNI matching first, refuses `target.Blocked` proxy IPs, dials the corporate HTTP/HTTPS proxy (trusting `Egress.CAFile` when `https://`), chains `CONNECT <host>:443`, and splices the TLS stream.
   - Any refused destination or SNI mismatch is appended to `Result.Stderr` (before any waiter `StopReason`) so update failures immediately name what was blocked.
   - On macOS (`goos != "linux"`), update containers keep default bridge `egress` until Step 4.1 adds and measures the macOS VM relay transport (because host `AF_UNIX` sockets cannot be connected across the Linux VM virtiofs boundary, ADR 0019).
3. **CI upstream signature verification (`.github/verify-signatures.sh`, `.github/keys/gosec-cosign.pub`, `.github/workflows/ci.yml`, `THIRD_PARTY.md`, `docs/workflows_test.go`):**
   - Pin multi-arch `ghcr.io/sigstore/cosign/cosign@sha256:7d08ec40d6f6fd9ced81a498c367ee6d4dd90d73218f58a791f78661bdbef769` (`v3.1.6`, published `2026-11-25`, >= 7 days old per ADR 0008).
   - Run `.github/verify-signatures.sh` in `.github/workflows/ci.yml` (`if: matrix.engine == 'podman'`, covering both `amd64` and `arm64`) inside a hardened read-only non-root container (`--pull=never --read-only --read-only-tmpfs=false --user 65532:65532 --cap-drop=ALL --security-opt=no-new-privileges`), verifying `cosign version --json` offline and verifying all 4 signed images (`trivy`, `bandit`, `gosec`, `checkov`) with exact OIDC issuer/identity or `securego/gosec` `v2.30.0` `cosign.pub`.
   - Enforce 1-to-1 coverage of all 12 pinned OCI image digests across `plugins/*/plugin.json`, `sandbox.RelayImage`, `.github/verify-signatures.sh`, and `THIRD_PARTY.md` (with a new `Signature / provenance` column) via `TestWorkflowSupplyChain` in `docs/workflows_test.go`.

## Evidence

| Claim | Backed by |
| --- | --- |
| `data.allowedHosts` validation rejects missing, empty, duplicate, uppercase, wildcard, IP, port, scheme, and `.local`/`.localhost` entries across Go validator and JSON Schema | `internal/manifest/manifest_test.go`, `schemas/testdata/valid/with-data.json`, `schemas/testdata/invalid/data-no-allowed-hosts.json`, `plugins/plugins_test.go` |
| `siegekit-waiter --relay` forwards loopback TCP to Unix socket and rejects non-loopback/malformed flags; embedded static binaries match source byte-for-byte | `TestWaiterRelayLoopbackToUnixSocket` (`internal/waiter/waiter_test.go`), `TestWithWaiter` (`internal/sandbox/waiter_test.go`), `TestEmbeddedMatchesSource` (`internal/waiterbin`) |
| Host allowlist proxy allows matching HTTPS `CONNECT` + SNI, blocks unlisted hosts, non-443 ports, plain HTTP, SNI mismatches, empty SNI, non-TLS smuggling, and non-public/mixed DNS responses, handles dual-stack fallback, and chains HTTP/HTTPS corporate `--proxy` while refusing `target.Blocked` proxy IPs | `internal/sandbox/allowlist_test.go` (`TestAllowlistProxyAllowsMatchingHTTPS`, `TestAllowlistProxyRefusesUnlistedNon443AndPlainHTTP`, `TestAllowlistProxyRefusesSNIMismatchMissingSNIAndNonTLS`, `TestAllowlistProxyBlocksNonPublicIPsAndFallsBackDualStack`, `TestAllowlistProxyChainsUpstreamCorporateProxy`) |
| Linux update containers run with `--network none`, reach allowed HTTPS hosts with `SSL_CERT_FILE`, cannot reach raw `1.1.1.1`, and fail on blocked hosts, plain HTTP, and SNI spoofing on both rootless Podman and rootful Docker across `amd64` and `arm64` | `TestAllowedHostsSpec` and `TestContainerUpdateAllowlist` (`internal/sandbox/sandbox_test.go`), plus live `trivy`/`osv-scanner`/`grype` updates in CI `self-scan.sh` and `TestBuiltinPluginsFindPlantedIssues` (PR #147, CI run [50122799583](https://github.com/Gobbuwu/SiegeKit/actions/runs/50122799583) `5/5`, Real-repo gate [50122798357](https://github.com/Gobbuwu/SiegeKit/actions/runs/50122798357) `140/140`) |
| CI verifies signatures/attestations of `trivy`, `bandit`, `gosec`, and `checkov` with pinned `cosign v3.1.6` and fails on any missing or stale pinned OCI image across manifests, script, and `THIRD_PARTY.md` | `.github/verify-signatures.sh`, `TestWorkflowSupplyChain` (`docs/workflows_test.go`), and live CI `Verify pinned image signatures` step on `amd64` and `arm64` (PR #147, CI run [50122799583](https://github.com/Gobbuwu/SiegeKit/actions/runs/50122799583)) |

## Consequences

- On Linux, `siegekit update` containers have zero direct internet or LAN routes (`--network none`) and can only open TLS port-443 connections with matching SNI to the plugin's declared publisher hosts on public IPs (or via user-configured `--proxy`).
- Adding or updating any built-in OCI image digest now requires updating `.github/verify-signatures.sh` and `THIRD_PARTY.md`, and CI cryptographically verifies every signed image digest against its upstream publisher identity/key on every PR and push to `main`.
- If a publisher changes its vulnerability-database CDN host, `siegekit update` refuses the new host and prints the exact refused hostname in stderr so the manifest can be intentionally reviewed and updated.

## Alternatives considered

- **Separate `alpine` sidecar relay container (`StartRelay`) for `siegekit update`:** would require pulling `alpine` even for `--only trivy`, break dynamic `go build ./cmd/siegekit` binaries (which fail `CheckStatic`), and require changing `runner.Executor` across all callers and fakes. Reusing `internal/relay` inside the already-embedded static `siegekit-waiter` gives identical `--network none` kernel namespace isolation with zero extra container lifecycle.
- **Importing `sigstore-go` into SiegeKit's binary for runtime verification:** adds ~250 transitive dependencies to `go.mod` when runtime pulls are already locked by immutable `@sha256` digests verified in CI. Rejected per ADR 0008's minimal-dependency rule.
- **Verifying `zaproxy/zap-stable` against the public key embedded inside its CrashOverride Chalk bundle:** proves only self-consistency against an untrusted key inside the bundle itself, not ZAProxy publisher identity. Rejected; recorded honestly as lacking an external verification root until ZAProxy publishes the key independently.
