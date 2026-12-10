# 0096. Detecting shared login rate limits from a second local address

- Status: Accepted
- Date: 2026-12-10
- Amends: [0030](0030-login-throttling.md) (`login-throttle` baseline), [0055](0055-page-limits-and-spraying.md) (`login-spray`), [0062](0062-login-forms.md) (first-attempt spray limit check), [0089](0089-typed-verdicts.md) (typed verdicts)
- Serves: DoD 1.7 (complete checks), Porchlet finding 5 (`from-porchlet` queue item 3)

## Context

When `login-throttle` trips a rate limit on a single account and `login-spray` immediately sees that same limit on its first invented user (`siegekit-nobody-1`), two fundamentally different app configurations produce the exact same HTTP answers from a single client address:

1. **Per-client-IP limit (good):** the limiter tracks failed logins per caller IP, so one attacker on one IP cannot lock other users out.
2. **Shared or global limit (vulnerability — Porchlet finding 5, CWE-770):** the limiter tracks all logins globally or keys them on a single server address (for example, a Next.js Server Action calling Supabase Auth from `127.0.0.1` without forwarding the real client IP, or a reverse proxy forwarding its own peer IP), so one attacker exhausting the burst locks every user out of logging in.

## Decision

1. **`egress.Config.LocalAddr` and `Session.FromLocalAddr` (`internal/egress`):**
   - `egress.Config` gains `LocalAddr netip.Addr`, applied by `defaultDialer` via `net.Dialer.LocalAddr` when `Dial` is nil.
   - `newTransport`'s `DialContext` filters `cfg.Addrs` to matching IP address family and fails before dialing when none match.
   - `errkind.Of` (`internal/errkind/errkind.go`) recognizes OS `bind` syscall errors (`*os.SyscallError{Syscall: "bind"}`) as `errkind.ErrNotSent` so local address bind failures never count as target failures or abort checks.
   - `(*Session).FromLocalAddr(addr)` returns a derived `Session` sharing `state` (pacing and request tally) with `LocalAddr = addr`.

2. **Second loopback source probe in `login.Spray` (`internal/login/login.go`):**
   - When `login-throttle` saw a limit (`after.Limited`), `login-spray` immediately hit a limit on attempt 1 (`r.Limited && r.Attempts <= 1`), and `sess.Config().Addrs` contains an IPv4 loopback target, `probeSharedLimit` paces once and sends one wrong-password login for `SprayUser(l, 2)` via `sess.FromLocalAddr(127.0.0.2)` (or `127.0.0.3` if `127.0.0.2` is the target).
   - If the target answers with the normal wrong-password response (`SharedLimit = false`), `r.Signal` notes that the second address was not limited (limit is per client address) and 0 findings are emitted.
   - If the target still returns a limited response (`SharedLimit = true`), `SprayFindings` emits `shared-login-limit` regardless of whether `--login-attempts` was below `DefaultAttempts`:
     - **Severity:** `medium`, **CWE:** `CWE-770`
     - **Verdict:** `check-by-hand` with blocker `outcome-unseen` (`ADR 0089`), because a container bridge NAT or local reverse proxy can collapse both `127.0.0.1` and `127.0.0.2` to a single peer IP before the limiter sees them.
     - **Step:** tells the reviewer how to verify whether the limiter sees a single server/global key versus a local NAT/reverse proxy.
   - Non-cancellation transport errors and local bind failures (`errkind.ErrNotSent`, e.g. macOS `lo0` having only `127.0.0.1` by default) degrade gracefully without failing `login-spray` or reporting a false finding.

3. **Live gate fixture (`.github/gate/logins/`):**
   - The `limited` scan (Next.js Server Action -> `gateway.js` -> Supabase Auth, where Next.js connects from `127.0.0.1` and `gateway.js` overwrites `X-Forwarded-For` with Next.js's IP) now reproduces Porchlet finding 5 live: `33` Supabase Auth logins, `6` requests on `login-spray`, and exact finding `shared-login-limit /login` (`check-by-hand`).

## Evidence

| Claim | Backed by |
|---|---|
| `FromLocalAddr` binds `127.0.0.2` on real TCP loopback, shares `Pace` and `Tally`, and classifies `bind` / family-mismatch failures as `errkind.NotSent` | `TestSessionFromLocalAddr` (`internal/egress/session_test.go`), `TestOutcomeOf` (`internal/errkind/outcome_test.go`) |
| `shared-login-limit` detection, per-IP negative case, per-account skip, bind failure graceful degradation, non-loopback skip, page-429 limit, `127.0.0.2` target fallback (`127.0.0.3`), and real TCP loopback server checks | `internal/login/shared_test.go`, `internal/login/form_test.go` |
| Verdict compliance and known-answer schema validation | `TestEveryFindingHasAVerdict` (`internal/findings`), `internal/knownanswers` |

## Consequences

- `login-spray` distinguishes per-client-IP limits (0 findings) from shared/global login limits (`shared-login-limit`) without requiring root privileges or extra network interfaces on Linux.
- On macOS (`darwin`), `127.0.0.2` is not bound on `lo0` by default; `probeSharedLimit` degrades gracefully to the pre-existing `Limited` report rather than failing the scan.

## Alternatives considered

- **Report `shared-login-limit` purely because `login-spray` was immediately limited after `login-throttle`:** Rejected because a legitimate per-client-IP limit produces the identical single-IP behavior and would trigger a false positive on every IP-rate-limited app.
- **Confirmed verdict instead of `check-by-hand`:** Rejected because a reverse proxy or container NAT between SiegeKit and the app can rewrite both `127.0.0.1` and `127.0.0.2` to the proxy's peer IP, making the two addresses indistinguishable from the app's side without checking the app/gateway configuration.
