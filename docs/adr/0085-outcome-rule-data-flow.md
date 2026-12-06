# 0085. The outcome rule finds decisions by data flow, not by how they are written

- Status: Accepted (coordinator, full control of 2026-12-01; build plan approved 2026-12-06 03:43Z with Q1-Q5 as recommended)
- Date: 2026-12-06
- Amends: [0076](0076-failures-counted-and-bounded.md) items 9 and 11 (what `TestOneOutcomeRule` reads as a decision; its reach is unchanged)
- Serves: DoD 2: Root causes first; DoD 2: Every "Unverified" and "Known gaps" line re-read

## Context

`TestOneOutcomeRule` keeps every request's outcome decided in one place, `errkind.OutcomeOf` (ADR 0076 item 9), across every function that feeds the failure counts (its reach, item 11). Up to 609d38b it found a decision by how it is written: a status compared with a number from 100 to 599 or an `http.Status` name, a value named `status` compared with any number, `status/100`, a case on those, `errors.Is` or `errors.As` whose target object comes from a listed package, `errkind.Of`, a `Timeout` method. Fresh review round 8 of PR #102 injected 12 other spellings into real code and each passed: a status in a variable (K1), a map keyed by status (K2, K2b), arithmetic (K3), `http.StatusText` (K9), `strconv.Itoa` (K10), `err == X` (K4), a manual unwrap with a type assertion (K5), `errors.Is` with a local or package-variable target (K6, K6b), `errors.As` without `&` (K7) or into an unnamed interface (K8), and a type assertion to `*net.OpError` in `targetBody.Read` (E3) that no other test caught then. Round 7 had found error text matched with `strings.Contains` (J10). Each review round found one more spelling: the rule read the form, not the value.

## Decision

The rule reads what a value is, in the SSA and typed call graph (VTA) the test already builds (`internal/errkind/flow_test.go`):

1. **A status** is any number that comes from `net/http.Response.StatusCode`, or that `net/http` hands to a SiegeKit `ResponseWriter`'s `WriteHeader`. It is followed to a fixed point through every value made from it, struct fields (every value of that field), parameters and results (over the call graph's edges, so interface and function-value calls too), closures, pointers, slices, arrays, maps, channels (`select` included) and `any`. A call into code the flow does not read (the standard library, vendored code, errkind) or a built-in (`max`, `min`, `append`, `copy`; not `len` or `cap`) returns a status when a status went in, and keeps it in what it was handed that can hold one: a number store or outside state (an `atomic.Int64`, a `sync.Map`, `atomic.StoreInt64`'s target), which then returns one too.
2. **An error** is a value of an error type. Error values are not followed further: every inspection of one is the decision.
3. **Text**: a status's text (`strconv.Itoa`, `http.StatusText`, `Response.Status`) and an error's text (`err.Error()`, `fmt.Sprint(err)`) are followed only inside the function that makes them (Q4 below).
4. **A decision**, inside the reach, is: a comparison or arithmetic on a status; a lookup or index keyed by a status or an error; a type assertion on a status or an error (type switches included); `==` or `!=` between errors, `nil` aside; a call into code the flow does not read that takes a status, an error or their text and returns a bool (`errors.Is`, `errors.As`, `os.IsTimeout`, `strings.Contains`, `slices.Contains`); and a second `OutcomeOf` in one function. `OutcomeOf`'s result is the decision, so it carries no status mark: comparing an `Outcome` is not flagged.
5. `errors.Is` whose target the SSA resolves to one of six errors that say how a run or a file read ended (`os.ErrNotExist`, `fs.ErrNotExist`, `os.ErrExist`, `fs.ErrExist`, `context.Canceled`, `flag.ErrHelp`), and `os.IsNotExist` and `os.IsExist`, are not decisions. The old rule's `notOutcome` list also held `os.ErrPermission`, which nothing under `cmd` or `internal` checks today, and `io.EOF`, which the proxy's body reads and the watch compare to decide how a body ended: both are left to the allow list, where `io.EOF` now has entries with their reasons. The target is resolved by value, so a local or package variable holding `syscall.ECONNREFUSED` is flagged (K6, K6b). Any other target is flagged.
6. The allow list keeps its form (`dir/file.go:func: text`, each occurrence counted) and now holds 38 entries, each with its reason; 9 entries of the old list went (container and waiter exit codes, the manifest's exit range, ffuf's own report, the person's recorded HAR file): they are numbers that never came from a request SiegeKit sent, so the flow does not mark them. New entries are the host-block watch's shape comparisons, the proxy's body-read facts (`io.EOF`, `ErrBodyReadAfterClose`) and the run's own errors (file cap, a check that does not apply, container limits).
7. A probe package (`internal/errkind/testdata/probe`) replaces the string probe: every form above, the old forms (`status != 0`, `status/100`, `errkind.Of`, `os.IsTimeout`, a second `OutcomeOf`), a status through a helper, a struct field, a closure, a channel, a `select`, a pointer, `any`, `max`, `copy`, an `atomic.Int64` (a local and a pointer field), `atomic.StoreInt64`, a `sync.Map` and a `WriteHeader`, an error's text indexed and a status's text in an `any`, and the non-decisions (`err != nil`, a status in `fmt.Sprintf`, `len(...) > 100`, the length of a slice of statuses, an `Outcome` compared, the run errors). A `sync.Map`'s `Load` is flagged too: its bool comes from state that holds a status. The test fails unless the lines it finds are exactly the lines marked `decides`. Its `Slips` function plants what the rule does not follow (below), unmarked.
8. The reach, its assertions and the one-`record` check are unchanged. The AST rule (`outcomeDecisions`) and the typed rule (`typedDecisions`) are removed.

## Evidence

Linux 6.18.44 x86_64, Go 1.27.4, local, 2026-12-06, on 609d38b plus this change:

- Each round-8 form injected alone into real code (K1, K2, K2b, K3, K3b, K4, K6, K6b, K7, K8, K9, K10, J10 and a helper `isBusy(status)` comparing with a variable, in `publicmaps.ProbeSpecs`; E3 and K5 in `targetBody.Read`): the test fails on each, naming the injected line (16 of 16). Script and output: project files `siegekit/outcome-flow/`. Round 8 showed each passing the rule as it was (`pr-102/review-r8.md`).
- After `/code-review` (round 1 found statuses entering from `WriteHeader`, outside state and built-ins, now followed) and `/simplify` (one rule for what values made from a status carry, one walker for text, `select`, atomic functions and pointer fields to outside state), the same 16 injections fail the test again, and so does a `code >= 500` in a `WriteHeader` added to the proxy's `switchWriter`; the allow list is unchanged.
- Time and peak memory of `TestOneOutcomeRule` alone, 3 runs each, same machine (4 CPUs, 15 GiB): 3.1 to 3.4 s and 0.94 to 0.98 GiB; with `-race` 13.6 to 14.5 s and 2.75 to 2.81 GiB. Main (609d38b): 3.1 to 3.5 s and 0.98 to 1.01 GiB; with `-race` 12.7 to 13.1 s and 2.58 to 2.76 GiB. CI's four runners ran the suite on the PR (#122); their memory was not measured.

## Options measured (prototype on 609d38b)

- Q1, replace the spelling rules or keep them beside the flow: replace. Their only flags the flow does not make are the 9 non-request numbers above, all allowed before as "not a request".
- Q2, one allow entry per run-error check (52 entries) or the six-error list resolved by value (38): the list.
- Q3, the reach or the whole program: the reach. Read over the whole program, the rule flags 168 decisions (authz 38, rate-limit 22, backend 21, egress 15, login 13, ...), most of them what an answer shows after `Send` decided its outcome.
- Q4, follow text across functions or not: not. Following strings through fields and results marked 158 fields, most of the report's text, and gave 407 flags in the reach.

## What it does not catch

- **Text kept and matched elsewhere** (Q4): a status's or an error's text stored in a field, or returned, and matched in another function. Planted in the probe's `Slips` (`strconv.Itoa(resp.StatusCode)` and `err.Error()` stored in a struct and matched in `matched`), which the test asserts is not found, so a future change that closes it shows up there.
- **A status that does not come from `net/http.Response`**: a tool's report, a recorded HAR, a raw socket. SiegeKit's own requests and the proxy's all go through `net/http` (egress), so every request status in the reach does today (the 15 lines that read `Response.StatusCode` outside tests and testdata, grep on 2026-12-06).
- **Flow the SSA does not show**: reflection, `unsafe`, cgo, and a status written through a pointer into memory the flow did not mark (it follows stores into fields, slices, maps, channels and pointer parameters). A status that outside code keeps and hands back through a callback other than `WriteHeader` is not followed (none in SiegeKit today: `net/http` passes statuses to its users only through `Response` and `WriteHeader`).
- **The reach** is as before (ADR 0076 item 11): a sink's direct callers are in it but not their other callees.

## Consequences

- A new way to write a decision on a status or an error fails the test without a new rule. A decision that is not about how a request ended needs an allow entry with its reason, as before; a run-error check with one of the six errors needs none.
- The probe is code, so the Go toolchain type-checks it when this test loads it; it lives under `testdata`, so `./...` builds, vet, staticcheck and deadcode skip it. The self-scan reads the whole tree, the probe included.
