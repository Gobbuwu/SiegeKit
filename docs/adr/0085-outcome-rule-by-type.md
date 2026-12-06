# 0085. The outcome rule by type: request statuses are `errkind.Status`

- Status: Accepted (coordinator, full control of 2026-12-01; design chosen 2026-12-06 04:20Z, "Option 1", two PRs in sequence; PR 1 check-in approved 2026-12-06 04:22Z with downloads, registry and verify converted too)
- Date: 2026-12-06
- Amends: [0076](0076-failures-counted-and-bounded.md) item 9 (what the outcome rule can tell a status by)
- Related: build plan `build-plan-typed.md` (project files, `siegekit/outcome-flow/`); draft PR #122 (the data-flow guard this replaces); threat model unchanged (no new input, output or permission)
- Serves: DoD 2: Root causes first

## Context

`TestOneOutcomeRule` (ADR 0076 items 9 and 11) must find every place outside `errkind.OutcomeOf` that decides what a request came to from its status. A status was an `int`, so the test could only know one by its name or by following its value. Draft PR #122 followed values with a forward data flow over the SSA; `/code-review` found 3 flows it missed in round 1 (`WriteHeader`'s code, outside state, built-ins) and 6 more in round 2 (a status written into a map, slice or channel parameter inside a helper, through `arr[:]`, handed to a standard-library callback, and the error-text cases). An approximate flow analysis always has another flow; Go's type checker has none: a value of its own type keeps that type wherever it goes.

## Decision

This ADR is built in two PRs. PR 1 (this one) is behaviour-neutral and only gives request statuses their own type; PR 2 rebuilds the rule on it.

PR 1:
1. `type Status int` in `internal/errkind`. It has no methods, so `%d`, `%v` and JSON print it as the int, and comparisons with `http.Status*` (untyped constants) and number literals need no conversion.
2. Every read of `http.Response.StatusCode` under `cmd` and `internal` is converted at the read: `errkind.Status(resp.StatusCode)`. That is the proxy (`tried.RoundTrip`, which keeps it in `tried.status` for `tried.facts`, and `ModifyResponse`), `SendHeader`, the watch's start-page fetch, ownership proof (`verify`), downloads (`internal/files`) and the registry client (`internal/registry`). Downloads and the registry are not requests to the target, but converting them leaves PR 2's boundary rule ("a `StatusCode` read used other than converted at once fails") with no allow list; the three files only compare the value with constants, so nothing else changes. Test files' reads are converted the same way (`egress_test.go`), and there is no `ResponseWriter.WriteHeader` call outside tests.
3. Fields and parameters that carry a status of a request SiegeKit or a tool through its proxy sent are `errkind.Status`: `errkind.Request.Status`, `egress.Answer.Status`, `egress.Shape.Status`, `egress.Block.Matches`, `authz.Answer.Status`, authz's Server Action `outcome.status` and `actionOutcome`, `findings.Answer.Status`, `publicmaps.Failed.Status`, `publicmaps.SpecPathAnswer`, `backend.Failed.Status` and the key check's status, `webform.Shape.Status`, `ratelimit.Signal` and `ratelimit.Result.Baseline`, `login.Result.Baseline` and its `answerKind`, and the spec fetch in `cmd/siegekit/urltarget.go`.
4. Numbers that are not such an answer stay `int`: a recorded HAR entry's status (`authz` `RecordedStatus`, `harWriteEntry`, `objectRead`, `answerIDs`), ffuf's report (`ffuf.result.Status`), the Supabase Storage error body's `statusCode`, and exit codes. Where one is compared with or joins a live status, the conversion is written there:
   - `authz` write replay: `actionOutcome(errkind.Status(r.RecordedStatus), …)`, so the recorded Server Action outcome compares with the replay's.
   - `ffuf.ToFindings`: `findings.Answer{Status: errkind.Status(res.Status)}`. ffuf's request went through the proxy, and the runner matches these answers against the watch's block page (`Block.Matches`).
   - `served.Findings` writes `findings.Answer{Status: http.StatusOK}` for a served file: the status of SiegeKit's own fetch of that file, which keeps a file only when it answered 200 (`served.go`, `a.Status != http.StatusOK` skips it), so it is a live status.
5. Tests changed only the types of their fakes' status fields and helpers (and `w.WriteHeader(int(a.Status))` in two fake servers); no expected value changed.

PR 2 (separate PR, rework of #122): the rule finds a decision by a `Status` operand (comparison, arithmetic, conversion out, lookup, assertion, outside bool call) and adds the boundary rule above over the whole of `cmd` and `internal`. This ADR is amended there.

## Consequences

- A request status can no longer become a plain `int` without a written conversion, which PR 2's rule will flag in its reach.
- Code that builds statuses from a recorded or reported number must convert on purpose, which marks every place a recorded number meets a live one.
- No behaviour change: the gate rows in "Measured" are identical for every SiegeKit check, Gitea's by-design spread apart. `TestOneOutcomeRule` finds the same decisions on main (609d38b) and this branch, the text of the converted reads apart (local run, linux/amd64, Go 1.27.4, 2026-12-06; lists in the project files, `siegekit/typed-status/`).

## Measured

Gate run 47608612519 (head 154c0ab, GitHub runners ubuntu-latest and ubuntu-24.04-arm, cgroup v2, Go 1.27.4; apps on rootless Podman and rootful Docker, amd64 and arm64): temporary legs built main (609d38b) and this branch and ran each of the 9 URL-check jobs on both, printing every `report.json` row's `id`, `status`, `requests` and `failures`; the legs were reverted before merge. 44 job pairs, 348 rows:

- 324 rows identical. Every row's `status` is the same on main and the branch (252 ran, 56 skipped, 40 failed on each).
- Every SiegeKit check's row is identical except Gitea's write replay, 48 on the branch and 49 on main on two legs: its 0-2 Settle reads, by design (ADR 0084), and 48-49 on both builds across the legs.
- 22 rows of third-party tools (Nuclei, Nuclei intrusive, ZAP active) differ, in both directions. Each difference is in answers the proxy counted as 5xx or timeouts: Juice Shop's server errors vary from run to run. The same code shows the same spread: main's legs in this run and both legs of run 47596183217 (which changed no tool path) give Nuclei 11407-11432 requests, Nuclei intrusive two modes (991-994 with 56 server errors, 1011-1012 with 78 and 3 timeouts) and ZAP active 7475-7528. Every branch value is inside those ranges but one: Nuclei on the host-block job, Podman amd64, 11437 (552 server errors), 5 above the highest same-code value. The proxy forwards the same bytes on both builds (only the status's type changed), so that row is read as Juice Shop's variance (unverified; no A/A run of the same build was made). The coordinator accepted it by name on 2026-12-06 05:21Z: "Nuclei 11437 row = Juice Shop variance (unverified)".

Lists: project files `siegekit/typed-status/` (`gate-rows-run-47608612519.txt`, `tool-rows-run-47596183217.txt`).

## Alternatives considered

- Keep the data flow (PR #122): two review rounds found 9 missed flows; the class is open-ended.
- Leave downloads, registry and verify as `int`: PR 2's boundary rule would need an allow list of three files, each a place a new status read could be missed.
