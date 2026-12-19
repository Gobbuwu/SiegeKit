# 0077. One place records how a check finished, for every kind of run

- Status: Accepted (coordinator under the owner's full-control rule, 2026-12-02; plan Q1-Q10 settled by the maintainer 2026-11-30)
- Date: 2026-12-02
- Amends: [0075](0075-redact-when-reading.md) ("SiegeKit's own checks are not changed" is removed; item 4, "a run's reason is made from facts", now covers SiegeKit's in-repo and URL checks too)
- Related: ADR [0067](0067-checks-finish-or-say-so.md) (gaps, completeness), [0070](0070-extra-headers.md) (hidden values), [0071](0071-host-block-detector.md) (host block), [0076](0076-failures-counted-and-bounded.md) (`Failures`, `errkind.Outcome`); plan [01](../agents/plan-01-02-03.md); issue #107; threat model T9, T31

## Context

Three kinds of run wrote `report.PluginResult` themselves (plan 01, "Problem"): tool runs added facts to `report.Outcome` and called `Explain()` (ADR 0075); SiegeKit's in-repo checks and its own URL checks wrote `Status`, `Reason` and `Stop` directly. `PluginResult` had 22 exported fields, so any package could change any of them. This caused:

- #107: access-control and access-control-write wrote a replay error into `Reason`; when `End` then reported a host block, `runner.HostBlocked` rebuilt `Reason` from the tool facts alone and the error was lost. Reproduced by `TestURLCheckExits` on main at c6e2ac8 (both cases fail, record `arch-01/step1-failing-on-main-c6e2ac8.log` in the project files; later moved to `internal/urlcheck.TestErrorThenBlock` in PR #115, [ADR 0078](0078-url-checks-module.md)).
- `checks.ReadSource` names the files and folders of `--source` it could not read, and nothing reported them.
- `report.Outcome` (a check's facts) and `errkind.Outcome` (one request's outcome, ADR 0076) had the same name.

## Decision

1. **One finish record** (`report.Finish`, plan Q1, Q2, Q9). Every kind of run (tool runs in `runPlugin` and `runActive`, in-repo checks in `runner.Run`, and every URL check in `runURL`, `runBackend`, `runStorage`, `runServed`) adds facts through its methods: unavailable, skipped or failed with a cause, ran, a stop, lost or dropped findings, kept findings, a problem, a missing input's note, a note, the result line, input, requests and refusals, gaps, failed requests, usage and ignore counts. `report.Unavailable` (was `runner.Unavailable`), `backend.Result.Note` and `publicmaps.Probe.Note` record into it. No caller writes or reads another fact's text.
2. **One render.** `Finish.Done` makes the report line once. Status: the last stop's (failed, or timed out for `time-limit`, which only the sandbox's time limit sets, `sandbox.go`); else the ending's (skipped or failed); else ran, or failed when a problem left the kept findings incomplete. A finish with no ending fact is rendered as a failed "SiegeKit bug" line, never as an empty status. `Reason` is ADR 0075's rule, unchanged. Completeness is set here (was `Run.MarkCompleteness`).
3. **The compiler enforces it** (plan Q3 a). `PluginResult` keeps `ID`, `Family`, `Tool` and `Version`; every other field is unexported with a getter of the same name. `MarshalJSON`/`UnmarshalJSON` use a private struct with the old fields, tags and order, so `report.json` (schema version 1) is unchanged and saved runs read back. A test that scans the source for writes was rejected: the same kind of guard let 12 spellings past on #102.
4. **A block adds a stop** (#107 as a class). `runner.HostBlocked` adds the block to the facts and returns the kept findings; it no longer renders the reason, so an earlier error is said after the block ("...; before that: <error>"), as for tool runs.
5. **Hidden values reach unexported text** (ADR 0070, threat model T9, T31). `Run.Hide` walks exported fields by reflection, so it cannot set unexported ones. A type whose text is in unexported fields hides it itself (the `hider` interface: a report line's rendered fields and its facts). `TestHideEveryField` fills every string of a run, in every field exported or not, with a secret and fails if any survives `Hide` or the JSON, SARIF or HTML report; with the `hider` step removed it fails (28 fields and the JSON and HTML reports hold the secret), and with only the facts step removed it fails too. A report line and the facts behind it share no memory, so each value is hidden once (`TestHideOnce`; before, shared gap, refused-request and settings lists were hidden twice, nesting the label in itself; found by the fresh review).
6. **What `--source` could not read** (plan Q5) is a gap of each check that read it: backend-live and storage-write when `--source` is given, and the checks that looked for their OpenAPI spec there (the spec-based tool plugins and access-control), marked "in --source". The spec was looked for there when neither `--openapi` nor a spec path was given. These gaps are known before any request, so they go through `Finish.AddGaps`: its callers are in the outcome rule's reach (`TestOneOutcomeRule`) as a gap sink's direct callers, and what they call is not followed, as for every sink's callers (ADR 0076 item 11). Adding them with `AddGap` inside the URL checks made those checks sinks and pulled into the reach the own checks ADR 0076 item 4 lists as not counting yet, so the rule failed on them (local run, 2026-12-02).
7. **Names** (plan Q8): `report.Outcome` is now `report.Finish`; `GLOSSARY.md` defines *request outcome* and *check finish*.

## Options

The plan settled the option (Q3 a) before the build; under the owner's rule (measure only when the choice is genuinely uncertain) options (b) a source-scanning test and (c) convention and review were not built or measured again. Not measured through SiegeKit: (b) and (c).

## Evidence that behaviour is unchanged

An uncommitted harness (the same three-line patch on both trees) saved every `report.Run` that the `cmd/siegekit` and `internal/runner` test suites produce: `runner.Run`, `runner.RunURL` and `report.WriteJSON`. Commit 1 of the PR (main c6e2ac8 plus the new test) produced 446 runs and the final tree (871c76e plus these docs) 450: the 4 more come from the two new source-gap test cases (written next to each other, with the gaps). After removing times, temporary paths, random ports and random test-file names, and applying main's `MarkCompleteness` to main's runner-level runs (main set completeness only before writing a report; the branch sets it at render):

- 444 of main's 446 runs are byte-identical on the final tree.
- The 2 others are #107's cases, which now say both facts: `stopped by SiegeKit: the host stopped serving the app during this check: ...; before that: the replay broke: connection reset by peer`.

Environment: Claude cloud session, linux/amd64, go1.27.4, no container engine (fake executors, as in CI's unit tests). The change is Go code that runs after the requests, so it does not depend on the engine or chip; CI runs all four Linux combinations, and the gate (`gate.yml`) runs on the real apps.

## Consequences

- Every change to how a check finishes goes through `internal/report`; a write to a status field from another package does not compile.
- A report's reason changes only where a fact was lost before (#107), and gaps appear only where `--source` had unread files (with `--require-complete`, such a run exits 4).
- Tests outside `report` build results through `Finish` or read saved JSON.

## Unverified

- That a real run returns a replay error that is not a block and then has `End` report a block (#107 on a real app). The test reproduces the whole path through the CLI with a real watch and a fake replay; a real app was not made to do it. Accepted as unverified by name by the coordinator (owner's full-control rule), 2026-12-02 09:46Z, before merging PR #113.
