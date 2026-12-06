# 0084. Each URL check counts its requests and failures on its target session

- Status: Accepted (coordinator, full control of 2026-12-01; build plan 03b approved 2026-12-05 23:12Z with Q2-Q6 as recommended)
- Date: 2026-12-06
- Amends: [0082](0082-target-session.md) (the target session now counts), [0076](0076-failures-counted-and-bounded.md) (a request refused before it was sent is its own outcome)
- Related: threat model T31 (wording unchanged)
- Serves: DoD 1.7

## Context

Before this change each of SiegeKit's own URL checks counted its row's `requests` its own way: login counted every send, rate-limit its finished tries plus page reads, served the answers that got a head, and access-control, storage-write and the others their own counters. Only backend-live, its key check and public-maps counted 5xx and unanswered requests (`AddFailure` per request). A check that forgot a counter, or counted on one exit path and not another, under-reported what it sent; a request refused before it was sent (a bad path, a read-only refusal, a watch that had already blocked) counted as a failure of the target in some places and not in others.

## Decision

- `egress.Session` tallies the outcome of every `Send` (`errkind.Tally`). `Session.Tally()` returns it.
- New outcome `errkind.NotSent` (sentinel `errkind.ErrNotSent`, aliased `egress.ErrNotSent`): `SendHeader` wraps every refusal made before sending, keeping its text. A not-sent request is neither answered nor a failure of the target (`Answer`, `TargetFailed` and `Failures.Add` leave it out), like `ToolGaveUp`.
- One rule for every row: `requests` is the requests the target answered (`Outcome.Answer`), and `failures` the 5xx and unanswered ones by kind (`report.Finish.AddTally`, which replaces `AddFailure`).
- `urlcheck` registers every session a check makes (`newSession`) and adds their tallies to the check's row after `run` returns, whichever way it ended (ran, failed, stopped by a host block). An interrupt returns no rows. Inputs several checks share (the start-page collect, the spec probe) use `sharedSession`, and the check that reports them adds their tally once (served-files and backend-live the start page's, public-maps the probe's).
- The row-only counters are removed (login, served, authz, storage-write, public-maps, rate-limit's `Reads`). `backend.Result.Requests` and `ratelimit.Result.Requests` stay: they carry the check's own meaning (tables tried, tries answered).
- The key check (`backend.KeyAccepted`) paces first and runs on `Session.ReadOnly()`, a read-only view that shares the session's pacing and tally, so storage-write's key check and uploads are paced and counted together (Q5).
- `TestOneOutcomeRule` (ADR 0076): `KeyAccepted` no longer counts, so it leaves the rule's reach and its exemption for `a.Status != http.StatusOK` is removed; `egress:Send`, where every own check's request is decided and tallied, takes its place in the list the reach must hold. A decision seeded in `Session.Send` fails the test.
- Timing: the key check now waits its turn like the check's other requests, so the first table read or upload after it waits the rest of `Interval` (200 ms) instead of going out at once (Q5).
- The mail catcher's sessions are not tallied in any row: the catcher is not the target, and its reads count the emails the app sent; they are not requests to the app. The build plan's task 3 listed it; this decision records why it is left out.

## Measured differences

Gate run 47596183217 (head 1304650, GitHub runners ubuntu-latest and ubuntu-24.04-arm, cgroup v2, Go 1.27.4; apps on rootless Podman and rootful Docker, amd64 and arm64): temporary legs built main (f33eb99) and this branch and ran each URL-check job on both, printing every `report.json` row's `id`, `status`, `requests` and `failures`; the legs were reverted before merge. 348 rows compared:

- `requests` of every own check: the same on main and the branch on all legs, Gitea's write replay apart (below). On these apps no login, rate-limit, served or storage request failed, so the counting rule changed none of their numbers.
- `failures`, now counted for every own check: Juice Shop write replay 35 server errors (all four legs), access-control 1 server error (by-URL, preview-login and host-block scans, all legs), reset-limit 1 server error (all legs). Main sent the same number of requests in these rows and counted no failures in them. Status and results are unchanged; every known answer passed.
- Tool rows (nuclei, nuclei-intrusive, zap-active) differ by a few requests between any two runs, on main as on the branch: their counts come from the host-side proxy, which this change does not touch.

## The Gitea write-replay spread (48-50)

Root cause, from the app's own request log printed in the same run (`router: completed` lines, temporary step): every extra request is one `GET /alice/priv/issues/2` right after a replay's read after (`After`), that is the Settle read (`authz.WriteCheck`, ADR 0074). Legs with 48 requests sent none, 49 one, 50 two; the rest of the request sequence is identical on all eight legs. The Settle read is sent when the read after differs from the read before outside the slots seen to differ between the two reads before, and it is how a value that changes only now and then is kept from counting as a change: here the result was the same on every leg (0 high, 0 medium, 3 low; known answers passed). So the count varies because the target's page does, by design; it is not a counting error. Which value on Gitea's issue page differed is unverified (accepted by the coordinator by name, 2026-12-06); the measured candidate is the footer's render time, the value the Settle read was added for (issue #95).

## Alternatives considered

- Keep per-check counters and add the missing ones: the same failure class (a forgotten counter, an exit path that skips it) stays possible in every new check.
- Count in the proxy as for tools: SiegeKit's own requests do not go through the proxy (ADR 0082).

## Verification

- Local (Claude cloud session, linux/amd64, Go 1.27.4): gofmt, vet, staticcheck 0.8.2, deadcode 0.52.0 and `go test -race -count=1 ./...` pass; the 56 CLI goldens pass unchanged.
- Seeded bugs, each failing a test: a tally added twice (`TestAccessControl`, `TestBackendLive`, `TestStorageWrite`, `TestRateLimit` and others), `NotSent` read as a failure (`TestOutcomeOf`, `TestFailuresAddEveryOutcome`), `NotSent` read as answered (`TestOutcomeOf`, `TestRunCountsSessions`), a later session's tally dropped (`TestRunCountsSessions`), and a read-only view that does not share pacing (`TestWriteStoragePace`).
- `TestRunCountsSessions` runs a check with two sessions through every failure kind and ends it as ran, failed and interrupted; `TestCheckPace` and `TestWriteStoragePace` show a wait between the key check and the first table read or upload.
- Unverified: which Gitea page value triggers the Settle read (above); accepted by the coordinator by name for PR #121, 2026-12-06.
