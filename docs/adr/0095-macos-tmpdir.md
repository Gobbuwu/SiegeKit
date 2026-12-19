# 0095. Container temporary directories on macOS live under `$HOME`

- Status: Accepted
- Date: 2026-12-10
- Amends: [0006](0006-sandbox.md) (private host run directories for containers), [0060](0060-arm-linux-ci.md) (macOS container runs), [0066](0066-go-module-download.md) (per-scan temp directories on macOS)
- Serves: DoD 1.7 (complete runs), macOS container support

## Context

On macOS (`darwin`), `TMPDIR` defaults to `/var/folders/...`, which container VMs (Colima, Lima, and Podman Machine) do not share with Linux guests by default (only `$HOME` is mounted via `virtiofs`). Every SiegeKit container check — directory scans, `goversion`/`gomod` downloads, data updates, active URL egress sockets (`egress-`), and `served-secrets` start-page fetches — creates temporary directories via `os.MkdirTemp("", ...)` inside `TMPDIR`, causing container mounts from macOS hosts to fail unless the user manually sets `TMPDIR` inside `$HOME` (observed earlier in `2b2abdf`, `1b6770c`, and logged in M2).

## Decision

1. **Centralize container temp directory creation in `sandbox.MkdirTemp(parent, pattern string)` (`internal/sandbox/tmpdir.go`).**
   - When `parent != ""` or `runtime.GOOS != "darwin"`, `sandbox.MkdirTemp` delegates directly to `os.MkdirTemp(parent, pattern)` — Linux and explicit callers are completely unchanged.
   - On `darwin` with `parent == ""`:
     - If `os.TempDir()` (`TMPDIR`) is already inside `$HOME` (canonicalized via `EvalSymlinks` with boundary-safe `filepath.Rel`), `sandbox.MkdirTemp` uses the cleaned `os.TempDir()` directly so explicit user/test `TMPDIR` overrides under `$HOME` continue to work.
     - Otherwise, it selects `$XDG_DATA_HOME/siegekit/tmp` when `XDG_DATA_HOME` is an absolute path inside `$HOME`, or `$HOME/.local/share/siegekit/tmp`, creates/verifies the directory without following symlinks (`os.Lstat`, mode `0700`), and creates the `pattern*` directory inside it.
     - If `$HOME` cannot be resolved, it falls back to `os.MkdirTemp("", pattern)`.
2. **Wire all container-mounted temp roots to `sandbox.MkdirTemp`:**
   - `internal/runner/runner.go` (`siegekit-run-`)
   - `internal/runner/url.go` (`siegekit-run-`)
   - `internal/runner/data.go` (`siegekit-update-`)
   - `internal/runner/active.go` (`egress-`)
   - `internal/gomod/gomod.go` (`siegekit-gomod-`)
   - `internal/urlcheck/startpage.go` (`siegekit-served-`)

## Evidence

| Claim | Backed by |
|---|---|
| `MkdirTemp` relocation, `XDG_DATA_HOME` inside vs outside `$HOME`, escaping-symlink & ancestor-symlink resolution (`resolveClean`), component-wise `ensureSafeHierarchy` symlink refusal, sibling prefix safety, trailing-slash `TMPDIR`, fallback, and Linux pass-through | `TestMkdirTemp` (`internal/sandbox/tmpdir_test.go`), `TestRunErrorsConsumed` (`cmd/siegekit/consumed_test.go`) |
| Live macOS Colima scan with default `/var/folders/...` `TMPDIR` | PR `#135` temporary `macos-15-intel` Colima run `48534796086` (Docker 29.5.2 rootful, cgroup v2): `main` failed (`exit 4`, `gosec status=failed`, `go mod download failed`), branch succeeded (`exit 3`, `gosec status=ran findings=2`, `0` leftovers in `~/.local/share/siegekit/tmp`) |
| Full Linux & macOS CI + Real-repo gate | PR `#135` (`f9762aa`): CI run [`48538627528`](https://github.com/Gobbuwu/SiegeKit/actions/runs/48538627528) (success), DCO run [`48538627516`](https://github.com/Gobbuwu/SiegeKit/actions/runs/48538627516) (success), Real-repo gate run [`48538627571`](https://github.com/Gobbuwu/SiegeKit/actions/runs/48538627571) (success) |

## Consequences

- Running container checks on macOS (Colima/Lima/Podman Machine) works out of the box with default macOS `TMPDIR`, keeping Unix socket paths (`egress-`) well under 100 bytes and keeping test isolation via `XDG_DATA_HOME` intact.
- Non-container temporary directories in Go tests (`t.TempDir()`) stay unaffected.

## Alternatives considered

- **Adding an extra `.cache` or `.siegekit` dotdir in `$HOME`:** Rejected to stay consistent with SiegeKit's existing `dataDir` layout (`$XDG_DATA_HOME/siegekit` / `~/.local/share/siegekit`).
- **Overriding `TMPDIR` globally at CLI startup (`os.Setenv`):** Rejected because setting process-wide `TMPDIR` affects non-container Go helpers (`t.TempDir()`, temp files in tests) and bypasses `internal/runner`/`gomod` library callers.
