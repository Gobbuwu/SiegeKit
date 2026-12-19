# 0078. SiegeKit's URL checks move out of the CLI

- Status: Accepted (coordinator under the owner's full-control rule, 2026-12-02; plan Q11-Q20 settled by the maintainer 2026-11-30)
- Date: 2026-12-02
- Amends: nothing
- Related: ADR [0005](0005-target-authorization.md) (who confirms a target), [0071](0071-host-block-detector.md) (host-watch variants), [0077](0077-one-check-finish.md) (check finish); plan [02](../agents/plan-01-02-03.md); threat model T2

## Context

`runURL` in `cmd/siegekit/urltarget.go` (main at 48103e8, lines 688-1794) wired SiegeKit's 12 URL checks by hand. Each check repeated the same steps: decide whether it can run, print a plan line, take part in a confirmation prompt, handle the run's watch on the host, run, turn its result into findings, and handle an interrupt. The list of checks was written out about 6 times; `report.NotTested` and the `--profile` help named some checks by hand; backend-live and storage-write lived in two more CLI files.

## Decision

1. **A module, `internal/urlcheck`** (plan Q12). Each check is a declaration (`Check`): ID, name, family, whether `--profile quick` leaves it out, its host-watch variant, its "not tested" sentence, the tool it runs, and functions for when it cannot run, its plan line, the confirmations it needs, another host it reaches, and its run. *URL check* is in `GLOSSARY.md`.
2. **Two fixed orders** (Q15). The run order (also the report's) and the plan order (also the order of the warnings before "Type yes") were different on main, and both are visible output, so both are kept, each pinned by `TestOrders`. The orderings the checks depend on are tested there too: spraying after login-throttle, storage-write after backend-live, the write replay after the read replay.
3. **Host-watch variants** (Q14). Each check declares `BeforeOnly` (the throttle checks), `StartPage` (served-secrets, backend-live, storage-write, public-maps) or `WholeRun` (the replays). The module owns `Begin`, `Block`, `End` and `HostBlocked` through one helper per variant, records which variant a check used, and fails the check as a SiegeKit bug if it is not the declared one. ADR 0071 is unchanged. The 9 `egress.Config` literals became one constructor.
4. **Confirmations** (Q13). A check declares what it needs: `ChangesData` (its warning), `RemoteHost` (the host to type), `TestAccounts` (what it does with the sessions) or `WriteList` (the writes and the phrase). The CLI groups them into the same four prompts as before, keeps zap-active's part of the test-accounts prompt, and is the only code that reads what the person types. storage-write asks before its first upload, during its run, through a callback the CLI gives it (`Deps.ConfirmStorage`). The "a person, not an AI assistant on its own" rule is unchanged.
5. **Shared inputs, built once** (Q16): the start-page fetch, the spec probe (which `findSpec` in the CLI also uses), and the app's fetched files. The fetch's requests are charged as before: to the first check in run order that uses it and is not unavailable.
6. **"Not tested" and help from declarations** (Q18). `report.NotTested(urlChecks)` places each URL check's sentence after the first entry, in run order; `writeReports` sets it on `Run.NotTested` (not part of `report.json`). The `--profile` help lists the quick-skipped checks from the declarations, wrapped as before.
7. **One interrupt message**: the 12 copies of "interrupted; no report written" are now `urlcheck.ErrInterrupted`.

## Options

The plan settled the shape before the build (Q11-Q20). Changes the coordinator approved while building (2026-12-02):

- Q17 (tests): the existing `cmd/siegekit` tests stay unchanged in this PR, as evidence that behaviour is identical; moving the per-check tests into the module is a follow-up. Only `sweep_test.go` moved, because the functions it calls moved (one line changed, its package). Follow-up done (PR #115): each check's behaviour is tested in `internal/urlcheck` through `Scan`, with a fake for every function that reaches a network, a tool or the person (a fake a test did not set fails it); `cmd/siegekit` keeps the flag errors, prompts, audit entries, exit codes, report writing and the goldens as wiring pins. Evidence: an assertion-by-assertion map from each old test to its new home, the module's own tests covering 86.7% of its statements (floor 84%, cmd's tests covered 84.1-84.6%), and 6 seeded bugs (start page charged twice, a skipped block check, a dropped interrupt, a refused check run, the mail catcher skipped, the served files left behind) each failing a module test.
- Q19 (commits): commits by stage (goldens, the move, help, not-tested, docs), not one per check, because a per-check split needs temporary glue in `runURL`.
- Q18 (not-tested list): one bullet per URL-check sentence after the first paragraph, in run order, instead of a per-note slot to splice the sentences back into main's order.

Not measured through SiegeKit: the options above. The change is Go code that does not change what is sent; see the evidence below.

## Evidence that behaviour is unchanged

- **Goldens recorded on main first.** Commit 1 (`a07de2d`, on main 48103e8) adds `TestURLChecksGolden`: 54 whole URL scans through `run`, covering each check unavailable for each cause, ran, failed, host-blocked before and during, every prompt group answered, answered wrong and with no terminal, and every check at once; and `TestScanHelpGolden`. Each golden holds the exit code, stdout, stderr, `report.json` and the audit log, with times, temporary paths, the host page's port, the environment line and storage-write's random file names removed; stable over 5 runs. After the move (`ef99325`) all 55 are byte-identical; a 56th (below) was recorded on main's code later and also matches.
- **The two intended differences**, each in its own commit: the `--profile` help adds `storage-write, access-control-write`, which `--profile quick` already left out (`8c5c67c`, one golden line); the HTML report's not-tested list regroups (`598f199`): 10 bullets become 14, and the 28 sentences are the same multiset, word for word.
- **Existing tests unchanged.** Against 48103e8, the only test changes are the new golden test, `sweep_test.go`'s package line, and `TestRunErrorsConsumed` reading `internal/urlcheck` too (a wider gate: `runServed` calls `runner.Run` there now). Every `cmd/siegekit` test matches unchanged, `TestURLCheckExits` (interrupts and #107; later moved to `internal/urlcheck.TestErrorThenBlock` in PR #115) included.
- **A third, smaller difference** in an error message: `--only` naming two checks that `--profile quick` leaves out now names the first in run order. Main checked a separate hand list (`access-control-write` before `storage-write`); only a command naming both, and no earlier one, sees the other ID.
- **Found in review and fixed** (2026-12-02), each with a guard recorded on 48103e8's code first: (a) the start page's fetched files stayed in the temporary directory (the deferred cleanup read the collection before it existed); every golden scan now fails when a temporary file is left, and passes on main. (b) The mail catcher was opened only when code-limit was selected, so `--only reset-limit,signup-limit --mail-catcher ...` sent its requests without counting emails, or with a catcher that did not answer (gate job "Mail count on Gitea", run 46866108294, and the fresh reviewer); golden `pages-catcher-down-mail-only`, recorded on main, now matches.
- **Gate**: run [46869655667](https://github.com/Gobbuwu/SiegeKit/actions/runs/46869655667) on 0c1e159, 2026-12-02: all 128 jobs passed (both engines, both chips), against the same known-answer files and gate workflow as PR #113's last gate run (46854377202, also all passed); this PR changes neither. CI run 46869655558: all five `Test` jobs passed, macOS included (its goldens first failed on a test-only path pattern, fixed in 0c1e159).

Environment: Claude cloud session, linux/amd64, go1.26.0 (CI: Go 1.27.4), no container engine (fake executors, as in CI's unit tests), 2026-12-02. The change moves code that runs around the requests; what is sent is unchanged, so it does not depend on the engine or chip. CI runs all four Linux combinations.

## Consequences

- A new URL check is one declaration in `internal/urlcheck`; its plan line, prompts, report order, host watch, help and not-tested sentence follow from it.
- The CLI keeps target confirmation, the plugins' plan, the prompts, the audit log, `findSpec` and `runner.RunURL`.
- Step 03a builds each check's target session in this module.

## Unverified

- None of the 54 goldens makes a real request; each check's own package tests and the gate cover the requests.
