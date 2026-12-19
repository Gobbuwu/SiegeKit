# 0082. A target session for SiegeKit's own checks

- Status: Accepted (coordinator under the owner's full-control rule, 2026-12-02; plan Q21-Q29 settled by the maintainer 2026-11-30)
- Date: 2026-12-02
- Serves: DoD 1.7 (one place for each check's request outcomes, which 03b counts as failures) and DoD 5: Trust-boundary review (SiegeKit's own checks reach ReadOnly and the extra headers through one egress path)
- Amends: nothing. Amended by [0084](0084-session-counts.md) (step 03b) and plan step 03c (2026-12-05, below).
- Related: ADR [0018](0018-egress-proxy.md) (egress), [0070](0070-extra-headers.md) (extra headers), [0071](0071-host-block-detector.md) (host watch), [0076](0076-failures-counted-and-bounded.md) (request outcome), [0078](0078-url-checks-module.md) (URL checks); plan [03](../agents/plan-01-02-03.md) step 03a; threat model T31

## Context

On main at 5aea517, five packages (login, ratelimit, backend, mailcatcher, served) each kept their own `send` (or `get`) variable set to `egress.SendHeader` or `egress.Send`, and six (those and publicmaps) their own `sleep` and `now`, for tests to replace. The pacing loop ("wait the rest of the interval since the last request") was written four times (login, ratelimit, publicmaps, served), and backend slept a fixed interval between requests in two places. backend, its key check and publicmaps each decided a request's outcome with `errkind.OutcomeOf`, publicmaps with its own handling of a watch block. login's and ratelimit's tests replaced `send`, so they never went through egress: ReadOnly, the extra headers, the body cap and the host watch were not in their path.

## Decision

1. **`egress.Session`** (plan Q21, Q27): the transport one check holds against one host, next to `SendHeader`. It is built from an `egress.Config` (target or backend, storage or mail-catcher host; extra headers, ReadOnly and watch as the URL check module sets them, ADR 0078) and `egress.Hooks`.
   - `Send` sends through `SendHeader`, so ReadOnly, the extra headers, the body cap and the watch apply, and returns the answer, its **request outcome** (`errkind.OutcomeOf`, decided in one place) and the error. A request ended because the check's own context ended is `ToolGaveUp`; a stop by the host watch is decided on the answer that came, as publicmaps did.
   - `Pace(every)` is the one pacing rule: the first call does not wait, a later one waits the rest of `every` since the previous call. Checks call it per attempt (a login attempt can be a page GET, the POST and a redirect GET), as before.
   - `Now` and `Sleep` are the injected clock (Q24): cookie expiry, `Retry-After` windows and the mail catcher's settle loop read it.
2. **What stays with the check** (Q21, Q26): the limit rules (ADR 0030, 0036), the login-wall rule (ADR 0073), each check's answer-size cap and its handling of a too-large answer (ratelimit accepts one, now read as `o == errkind.TooLarge`), and which requests the check counts. The counting rules differ today (login counts every request sent; ratelimit counts completed tries, page reads apart; served counts requests that got an answer head; backend, its key check and publicmaps count `Outcome.Answer`), and one rule changes `report.json`, so unifying them is step 03b.
3. **`egress.Hooks`** is the one test seam: `Now`, `Sleep` and `Send` (an `egress.Sender`, nil for `SendHeader`). The packages' own `send`, `get`, `sleep` and `now` variables are gone. login's and ratelimit's tests now go through the real egress to an httptest server (Q25): their fake answers are served over HTTP on a dialer the config pins, so a too-large answer is really over the cap. Two facts the server cannot carry are kept exact on the client side: each answer's `Took` is the fake's declared time (sent in a test header that the test's transport removes), so login's slowness floor is tested exactly; and the cap each check passes is checked (seeded 2x cap in `login.go`: `TestFormLogin` fails; seeded 850 ms slowness floor: `TestCheckLimited` fails; 2026-12-02). The other packages' tests keep fake transports through `Hooks.Send`, so the session still decides their outcomes.
4. **Signatures**: `login.Check`/`Spray`, `ratelimit.Check`, `served.Collect`, `publicmaps.ProbeSpecs`, `backend.Check`/`KeyAccepted`/`WriteStorage` take a `*egress.Session`; `internal/urlcheck` builds each (`newSession`), one per check run and host config (backend-live's key check and table reads share one; storage-write's read-only key check and its uploads use two, since their configs differ). The spec probe's transport is `Deps.SpecSend`, and the CLI's spec fetch (`findSpec`) uses the same `specSend`. `egress.Get` and `egress.Send` had no caller left and are removed.

## Intended difference

backend-live and storage-write slept a fixed `Interval` (200 ms) between requests; they now `Pace(Interval)`: at most one request per 200 ms from the previous request's start, the rule their comments already stated. On a slow remote backend the gap shrinks by up to one round trip; the rate stays at most 5 requests per second. Not visible in `report.json` (approved by the coordinator, 2026-12-02).

## Options

The plan settled the shape (Q21-Q29). Decided while building (coordinator, 2026-12-02): counting stays with each check until 03b (above); backend's fixed sleep becomes `Pace`; #102's queued access-control failure count joins 03b, before 03c (authz on the session). Built here, not in the plan: the transport hook in `Hooks` (a test seam in one place, used by the module-level fakes), because a test-only helper package would be dead code to `deadcode`.

Not measured through SiegeKit: the options above. The change is Go code around the requests; what is sent is unchanged but for the pacing difference.

## Evidence that behaviour is unchanged

- The 56 golden URL scans and the scan help (`cmd/siegekit/testdata/golden`, ADR 0078) pass unchanged, not re-recorded.
- Each package's existing tests pass, changed only in how they reach the target (login's and ratelimit's through the real egress, the others through `Hooks`), with their expectations unchanged. `TestOneOutcomeRule` passes with its allow list unchanged.
- The pacing difference is tested: `TestCheckPace` and `TestWriteStoragePace` (fixed clock, 50 ms requests) expect 150 ms waits and none before the first request; a seeded `Pace(ctx, 0)` fails both, and so would main's fixed 200 ms sleep.
- New `internal/egress/session_test.go`: outcomes through a real server (answered, too large, 429, 5xx, cut, interrupted), ReadOnly and extra headers through the session, a watch block decided as the answer that came, and `Pace`'s waits on a fixed clock and on the real clock with a cancel.
- CI run 47572767532 (head 8d922b4, GitHub runners, cgroup v2): the four Linux `Test` jobs and macOS passed. Gate run 47572767582: 126 of 134 jobs passed, every URL-check job among them (form logins, reset/sign-up/code pages, the preview-login, host-block and by-URL Juice Shop scans, mail count, storage write on firebase and supabase, write replay, access checks; podman and docker, amd64 and arm64). The 8 `Scan pallets/flask` and `Scan pallets/click` jobs failed only on `trivy: missed GHSA-6q48-6c7w-9gw2 uv.lock:1`: trivy's data now reports that certifi advisory as CVE-2026-144304, an alias osv.dev added 2026-12-03; this change touches no code-scan path, and the fix (known answers that match an advisory by its aliases) is PR #118. The coordinator accepted those 8 jobs by name for this PR (2026-12-05).
- Reviews (2026-12-05): `/code-review` (findSpec nil guard fixed; the two points above recorded), `/simplify` (applied), `/security-review` (no findings), and the critical review sweep (nothing new). Claude Security's change scan did not run: the coordinator accepted that gap by name (2026-12-05), since `/security-review` covered the same diff and the change adds nothing an attacker can reach, so no attack surface analysis either.

Environment: Claude cloud session, linux/amd64, go1.26.0 (CI: Go 1.27.4), no container engine, 2026-12-02.

## Not reached today

The session decides a request that the host watch stopped by the answer that came (as publicmaps did on main); backend-live and its key check kept the block's error, so such a request with an answer was `NoAnswer` there. Their configs carry no watch (`internal/urlcheck/backend.go`), so no path reaches the difference today; a watch on a backend or storage session (03b, 03c) must decide this on purpose. `TestSessionBlocked` pins the session's rule. (Fresh review, 2026-12-02.)

Two more points for 03b, which counts failures from these outcomes (`/code-review`, 2026-12-05):
- A request `SendHeader` refuses before sending (the watch had already blocked, a method a ReadOnly config does not allow, a bad path) has no answer, so the session decides it `NoAnswer`, as backend-live and public-maps did on main. Every caller today returns on the block, or checks ReadOnly first, before reading it; a count in 03b must decide such a request `NotSent` (`ToolGaveUp`) instead, and handle that outcome where callers now treat `ToolGaveUp` as an interrupt.
- The key check is not paced against the request after it (backend-live's first table read, storage-write's first upload), as on main: `Pace` paces from the previous `Pace`, and `KeyAccepted` sends one request without one. So "at most one request per 200 ms" holds for the table reads and the uploads, not for the key check and the request after it.

## Amendment: access-control on the session (plan 03c, 2026-12-05)

- Serves: DoD 1.7 (one place for each request's outcome, so 03b counts access-control's failures with every other own check's) and DoD 5: Trust-boundary review (the access checks reach ReadOnly, the extra headers and the host watch through the same egress path as the other own checks).
- Order: 03c before 03b (coordinator, 2026-12-05 23:12Z), so 03b counts every own check in one place and access-control needs no counting code of its own first. 03c had waited on #102's access-control count, which is now part of 03b.
- `authz.Check` and `authz.WriteCheck` take a `*egress.Session`; their `send`, `sleep` and `now` variables are gone, and their pacing ("wait the rest of the interval since the previous request") is the session's `Pace`, the same rule (rate 0 is no wait in both). `internal/urlcheck` builds a read-only session for access-control and a write session for access-control-write from the configs it built before; `Deps.AuthzCheck` and `Deps.WriteCheck` take the session. authz reads each answer and SendHeader's error as before (the outcome is not read), so the host watch's block still ends the replay with what it read so far; the session's rule for a blocked request (decided by the answer that came, "Not reached today" above) first matters when 03b counts these outcomes.
- authz's tests reach the target through `Hooks` (plan 03c C2, coordinator): their fakes and fixed clock are unchanged, and the write replay's waits are now checked to be the whole interval. Seeded `Pace(ctx, 0)` in both entry points fails `TestCheck` and `TestWriteCheck`; a seeded wait before the first request fails both (2026-12-05).
- Equivalence (plan 03c C1): gate run 47581918338 (head 1efe8bf, GitHub runners; podman and docker, amd64 and arm64; Go 1.27.4) built SiegeKit from main and from the branch and ran both against the same app, HAR and accounts; a temporary job printed each `report.json`'s `access-control` and `access-control-write` rows, then was reverted. Juice Shop (write replay): the rows match on all four legs. Next.js Server Actions fixture (both checks): the rows match on all four legs once the per-run workspace UUIDs and Server Action ids, which differ per app build and per created object, are removed. Gitea (write replay): every field matches but `requests` (main 50/48/48/50, branch 49/50/49/50 on docker, podman, podman arm64, docker arm64). The same spread shows between legs with no authz change (8d922b4: 48, 49, 48, 50; 35abcd7: 48 on all four), so it predates this change; its cause is unverified and goes to 03b, which counts these requests (accepted by the coordinator by name for this PR, 2026-12-06).

## Consequences

- A new request in one of these checks goes through its session; ReadOnly, the extra headers, the cap, the watch and the outcome rule come with it.
- 03b counts every own check's failed requests, access-control's included, from the session's outcomes.

## Unverified

- None. The goldens make no real request; the package tests and the gate run above cover the requests.
