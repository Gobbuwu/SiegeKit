# 0075. A tool's findings get every step on every exit path

- Status: Accepted (coordinator, delegated decisions 2026-11-29; owner /review-critical required before merge: secret handling)
- Date: 2026-11-29
- Amends: [0007](0007-findings-format.md) (where credential redaction happens), [0067](0067-checks-finish-or-say-so.md) (what a run cut short keeps), [0071](0071-host-block-detector.md) (a host-blocked check's findings are masked like any other)
- Related: ADR [0020](0020-repository-suppressions.md), [0040](0040-tools-that-skip-work.md), [0066](0066-go-module-download.md), [0068](0068-tools-run-from-repo-root.md); threat model T9

## Context

A tool's findings need several steps after its report is read: credential redaction (ADR 0007), the git-ignored note (ADR 0068), the suppressed count and the repository's ignore settings (ADR 0020), the unreadable-files reason (PR #21), and in the reason a missing input's note (ADR 0066) and old data. Each exit path repeated the steps it remembered:

| Step | Normal end | Cut short (`stopped`, ADR 0067) | Host-blocked (ADR 0071) |
|---|---|---|---|
| Credential redaction | yes | yes | **no** |
| Git-ignored note, suppressed count, ignore settings and markers | yes | **no** | (URL checks: not used) |
| Unreadable-files reason, missing-input note, old-data warning | yes | **no** | (URL checks: not used) |
| served-secrets keeps Gitleaks' findings and its stop | yes | **no**: dropped, while the reason said they were kept | (dropped by ADR 0071's filter only when read from the block page) |

The host-blocked branch (`internal/runner/url.go`, PR #92) kept a URL tool's findings with no redaction. A review found it on 2026-11-29, with a probe: a finding with CWE-798 and a quoted value kept the value in `report.json`, `report.html`, `report.sarif` and the saved run.

Measured impact today: none of the pinned URL tools can produce such a finding. `RedactCredentials` acts only on the `secrets` family and CWE-256, 259, 321 and 798. ZAP's findings are family `dast`. A search of every rule class in the pinned ZAP image's add-ons (`zap-stable@sha256:9624669d…`: bytecode literals, help, properties and JSON files) finds none of these CWE ids. Nuclei's parser never copies extracted values (its message is the template name, the address and the matcher names). ffuf and Schemathesis set no CWE. So the gap was latent: a new rule, tool version or URL plugin would have reached it.

Root cause: the steps were post-processing that each exit path had to repeat, so a path could leave one out, and two did.

## Decision

1. `readReport`, the only function that turns any tool's output into findings (every parser), masks the credentials of every finding it returns. The per-path redaction copies are removed.
2. A local run's other steps run on one fact: the tool's report was read and its findings kept. Status plays no part. `runPlugin` has one tail that both the normal end and `stopped` reach, and it applies the git-ignored note, the suppressed count, the repository's ignore settings and markers, the unreadable-files reason (moved from `Run`), a missing input's note and old data. A run cut short now gets them as a run that ends does.
3. No step drops findings. A step that fails (counting the ignore comments) marks the run incomplete (Ran becomes Failed, other statuses stay) and adds its reason. Only a report that cannot be read means no findings are kept.
4. A run's reason is made from facts, never edited as text. Each step adds its own to `PluginResult.Outcome` (not saved): why the run ended or was cut short (stops in the order they came), why its report could not be read, how many findings a block dropped, what left it incomplete, a missing input's note, old data and a failed cleanup. `Explain` renders `Reason` from those facts and the kept count when the run returns; no step reads or rewrites another's text. So stops compose: a host block after the tool's own stop leads the reason, and the earlier stop follows it ("the tool was also cut short: ...") with every step's reason kept.
5. A check that wraps another run takes the inner result whole. `served-secrets` copies Gitleaks' `PluginResult` and sets only its own ID, family, input, result, requests and finding count; before, it copied some fields (it dropped a run cut short's findings and stop while saying they were kept, and the ignore markers, settings and usage of every run).
6. The tool's own "not done" list (ADR 0040) is still read on a normal end only: a run cut short is already incomplete.

SiegeKit's own checks are not changed: they build their findings themselves and mask at creation (`weak-passwords` uses `MaskSecret`); `served-secrets` reads Gitleaks through `readReport`.

## Options measured

Through SiegeKit's runner and its `scan` command, with a fake container and real recorded tool reports (local: Claude cloud session, linux/amd64, go1.26.0 and go1.27.4, 2026-11-29). The change is Go code that runs after the tool, so it does not depend on the engine or the chip; CI runs the tests on rootless Podman and Docker, amd64 and arm64.

| Option | Redaction, exit paths masked (of 9) | Other effect |
|---|---|---|
| main (0b1d3d4) | 6: the 3 host-blocked paths keep the value | the scan test finds it in report.html, report.json, report.sarif and the saved run |
| A. Redact in `readReport` (taken) | 9 | none: every other runner test and every recorded-output golden file unchanged |
| B. Add the step to the host-blocked branch | 9 today | the next exit path can leave it out again (the class stays) |
| C. Redact once in `finish`, before the reports are written | 9 | also masks SiegeKit's own findings: `dotenv-gitignore`'s `"git add ."` becomes `"git *****"` (measured); needs a list of findings to skip |

The 9 paths (`TestCredentialsRedactedOnEveryExit`): ZAP host-blocked as seen by the proxy, as seen after the run, and after a time limit; ZAP stopped by the proxy; ZAP time limit; ZAP normal end; Bandit time limit; Bandit memory kill; Bandit normal end. With A's one call removed, all 9 fail and the Bandit golden test fails. `TestScanURLHostBlockedMasksCredentials` runs a whole scan: on main the value is in all 4 files, with this change in none.

The other steps (`TestStoppedRunDoesEveryStep`, Gitleaks and Trivy, normal end, time limit and memory kill): on main both stop paths fail (no note, suppressed 0, no ignore settings or markers, no unreadable reason, no input note or old-data warning); with this change all 3 paths pass.

`TestIgnoreCountFailureKeepsFindings` (Gitleaks, normal end and time limit, the count failing): findings kept, run incomplete, error in the reason; on the first version of this change the time-limit run kept 0 findings.

Items 2-5 replace a first version of this change that added the missing steps path by path. Two fresh reviews of that version each found new cases of the same class: a step guarded by status rather than by "findings kept", a side step whose error dropped findings, and a wrapper or later stop that copied or replaced only part of the outcome. Measured (same environment) against that version (P: patch the 3 new cases in place, +6/-1 lines; R: items 2-5, +75/-68 lines, taken):

| Case | First version | P | R |
|---|---|---|---|
| `TestFailedEndNamesUnreadableFiles` (a Failed normal end names unreadable files; 3 cases) | 0 of 3 | 2 of 3 (not when no finding is kept) | 3 of 3 |
| `TestScanURLServedSecretsTakesTheWholeOutcome` (moved to `internal/urlcheck.TestServedSecretsTakesTheWholeOutcome` in PR #115, [ADR 0078](0078-url-checks-module.md); `served-secrets` keeps ignore markers; keeps its time-limit stop under a host block) | fail | pass (the reason says "kept" twice) | pass |
| every earlier test above | pass | pass | pass |

Under R a new exit path has one place to call; under P, one per step. R's other effects, each tested: a run incomplete because of unreadable files also names the missing-input note; "the tool was also cut short" comes right after the block reason; a stop whose report cannot be read gets no unreadable, note or old-data text (as on main).

A fresh review of R found two more cases of the same class: served-secrets' count was taken after duplicates were merged while its reason's count was taken before (two values of one rule on one line of a minified file: "the 2 finding(s) ... are kept" with 1 finding), and a host block after a run cut short rebuilt the reason from the stop alone, losing the steps' reasons. Both come from one cause: the reason mixed causes with counts as text, and later layers redid one or the other. Measured (same environment); the first three columns also merged duplicates in `readReport`:

| Test | R | Patch: recount in `runServed`, steps' text copied for a later stop | Remove the kept sentence by exact match in `HostBlocked` | Facts, rendered once (item 4, taken) |
|---|---|---|---|---|
| local Gitleaks with a duplicate: count equals the findings listed | fail | fail (the patch has no merge) | pass | not a claim (below) |
| `TestScanURLServedSecretsCountsWhatItReports` (a whole scan; moved to `internal/urlcheck.TestServedSecretsCountsWhatItReports` in PR #115, [ADR 0078](0078-url-checks-module.md)) | fail | pass | pass | pass |
| `TestHostBlockedKeepsEveryEarlierReason` (block after a time limit with a step error and a note; finding kept or dropped) | fail | pass | pass | pass |
| every earlier exit-path test | pass | pass | pass | pass |
| places that edit or replace a reason another step wrote (the tail, the cleanup, `HostBlocked`, the URL block branch, `runServed`) | 4 | 5 | 4 | 0 |

A fresh review of the facts version found three more things, now fixed:
- Merging duplicates in `readReport` changed what a check's count means. The real-repository gate's known answers hold the tool's own count, duplicates included (`internal/knownanswers`), so 10 known counts on 7 repositories could no longer match. The merge is not part of this change. A reason's count is now rendered from the check's final count, so the two cannot disagree (`TestReasonCountIsTheCheckCount`: 2 in both, with 1 listed after the merge). That a check's count can exceed the findings it lists is an M2 check item recorded before this change.
- served-secrets named a block twice when the host blocked before it started: its collection error is the block, and `HostBlocked` added the block again. A block is now added once, by `HostBlocked` (`TestScanURLServedSecretsBlockSaidOnce`, moved to `internal/urlcheck.TestServedSecretsBlockSaidOnce` in PR #115, [ADR 0078](0078-url-checks-module.md), a whole scan: twice on the facts version, once now).
- The stop now leads the reason, and each fact is its own sentence (`TestExplain` pins the text for each kind of fact). Before, the steps' problems came first and ran into the next sentence.

`TestScanURLServedSecretsCutShort` (moved to `internal/urlcheck.TestServedSecretsCutShort` in PR #115, [ADR 0078](0078-url-checks-module.md); a whole scan, Gitleaks on the served files, normal end and time limit): on main the time-limit run reports 0 findings and no stop, with "the 1 finding(s) reported before the stop are kept" in its reason; with this change it keeps the finding, placed at its URL and masked, with the `time-limit` stop.

Not measured: a real scanner's credential finding on a host-blocked run, because no pinned URL tool reports one (above).

## Consequences

- No exit path, present or future, keeps a tool's finding unmasked or without its other steps, as long as it reads findings through `readReport` and, for local runs, reaches `runPlugin`'s one tail. A check that wraps another run takes its outcome whole.
- SiegeKit's own URL checks still write their reason as text, so a host block after one of them failed replaces that reason, as on main (fixed as a class by [ADR 0077](0077-one-check-finish.md): every kind of run records facts in one finish record). The two that could reach it were access-control and access-control-write (issue #107, `TestURLCheckExits`, moved to `internal/urlcheck.TestErrorThenBlock` in PR #115, [ADR 0078](0078-url-checks-module.md)).
- Redaction now runs before the git-ignored note is added to a message (before, after it). The note holds no quoted text, so the output is unchanged. served-secrets adds its "Found in ... served at <URL>" after redaction, as before.
- A run cut short reports `suppressed`, `repoSettings` and `ignoreMarkers` like a run that ends. When counting the ignore comments fails (a folder SiegeKit cannot list), the findings are kept on every path and the run is incomplete with the error in its reason; before, a normal end failed with no findings (found by the fresh review of this change).
- Gap: runs saved on `main` between 2026-11-26 and this change could hold an unmasked value from a host-blocked check, if a tool had reported one (none can, above). A later scan lists the previous run's findings in its comparison as they were saved. SiegeKit does not mask saved runs again, because that would garble its own findings, as option C does.

## Alternatives considered

Options B and C above, P, and the two text-editing fixes in the last table. They fix instances, not the class. C redacts SiegeKit's own findings, which quote non-secret text in the `secrets` family.
