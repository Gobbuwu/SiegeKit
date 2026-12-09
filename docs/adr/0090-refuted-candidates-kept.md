# 0090. Refuted and inconclusive candidates are kept and counted

- Status: Accepted (coordinator, full control of 2026-12-01; proposal `security-audit-skill/proposal.md` item P3 and build plan `security-audit-skill/build-plan-p3.md` approved 2026-12-08 07:41Z with the recommended answers Q1 to Q6; the deviations below approved 2026-12-09 01:59Z)
- Date: 2026-12-09
- Amends: [0067](0067-checks-finish-or-say-so.md) (a check that ran names what it tested further and did not report, as it names its gaps), [0071](0071-host-block-detector.md) (F2's dropped findings are listed as refuted), [0074](0074-server-actions-and-rsc-prefetch.md) item 14 (the reads that proved nothing are listed with a blocker instead of in the summary's prose), [0089](0089-typed-verdicts.md) decision 4 (those reads are now typed)
- Serves: DoD 1.7 (every check compares what it was given with what it checked and flags any gap on every run), DoD 2: Hand triage

## Context

Cloudflare's security-audit skill keeps every candidate it rejects, with the reason, so a reviewer can see what was ruled out and dispute it (`VALIDATION-AND-REPORTING.md`, `rejected`). On main at 26d384c, SiegeKit's own checks ruled out candidates without a record:
- `access-control` named the reads that proved nothing only in its summary's prose, and dropped with no record the reads it decided were not account A's data.
- `access-control-write` dropped the writes it refused after testing them further.
- F2 (ADR 0071) counted the findings it dropped as read from a block page, in the reason text only.

## Decision

1. **A candidate** is a sign of a finding that a check tested further (Q1). Plain refusals are the normal negative and are not candidates. Every candidate ends exactly once: reported, refuted or inconclusive.
2. **`refuted` and `inconclusive` on each check's line in `report.json`**, each a list of `{cause, path, detail}` with `refutedCount` and `inconclusiveCount` beside them (Q3). They are listed as gaps are (ADR 0087):
   - at most `MaxGaps` (200) of each;
   - the same entry once, each one counted;
   - `path` is `URLGapPath`, with no query, fragment, path parameter, host or user, and a swept request is named by its spec template, never by the values SiegeKit filled from account A's recording (`Request.Route`). The security review of this PR found the filled path in the candidate lists; the same fix names a swept request's too-large gap by its template too, which ADR 0087 decided but did not do for that gap;
   - `detail` is the method, the sender and, when inconclusive, the reason; for a write, also the operation the person's recording names (GraphQL operation, method call or Server Action ID), as the write's findings do. None of it comes from an answer.
   - Reads of one path that differ only in their query (`/orders?id=1`, `?id=2`) are one entry, counted twice. The old hand-check list kept number and UUID query values (`shownRoute`); ADR 0087's rule (Q3) drops every query value instead, and the person finds the IDs in their own recording.
   The HTML report and the terminal show one line per check: the counts, and the first five inconclusive entries, because those are the reads to check by hand.
3. **Refute causes** are fixed words (Q2, `report.RefuteCauses`). Inconclusive causes are the finding blockers of ADR 0089.
4. **The access-control summary** no longer names the reads that proved nothing. They move to `inconclusive`, and the check's line gives the counts (the build plan kept the counts in the summary too; `/simplify` found them said twice on the same line, so the summary drops them).
5. **Known answers** gain optional `refuted` and `inconclusive` counts per check (Q4). When set, a count is compared exactly, so a gate app whose check starts dropping a candidate it listed, or deciding one it could not, fails. `AnswerFrom` writes the counts that are not zero, and keeps any count the old answer set. An engine's override keeps the base counts unless it sets its own.
6. **No change** to severities, exit codes, findings, fingerprints or the run comparison (Q5, Q6). A refuted candidate carries no fingerprint; P1, which can refute a tool's finding, decides whether it needs one.

### Where each check decides (task 1, traced at 26d384c)

| Check | Candidate (first sign) | Ends | Code |
|---|---|---|---|
| access-control | A's answer holds data, and an answer with A's status and A's bytes or form (`aLike`, the trigger of A's second read): account C's or B's while the request with no login was refused, or no login's when A's answer names A's login name | reported when `vs` is `eSame` (the findings' own rule); refuted `other-data` when `vs` is `eChanged`; inconclusive when `vs` is `eNone`, with the reason `noneWhy` names. `eNone` is never a refutation: on a route with no ID where every value the app chose differed between A's reads, nothing is left to compare, and a value only A's noise held may still be A's. Of a replay's senders, a report counts first, then an inconclusive one, then a refutation, each in the order C, B, no login, as `unsure` read them before | `Replay.candidate` (one typed `endKind` each consumer switches over), `Replay.noneWhy` (`internal/authz/authz.go`) |
| access-control-write | A sent replay whose answer passed the first sign of a write taken | reported when accepted or undetermined (`Severity`; a B replay folded into C's finding counts as reported); refuted `method-ignored` when the PUT, PATCH or DELETE got the page a GET of its URL gets (`methodIgnored`); refuted `refused-by-read` when a Server Action took, its outcome did not refuse it, and A's read showed no change (the only path where `judge` refuses such a replay). There are no inconclusive write candidates, because an undetermined replay is a check-by-hand finding (ADR 0089) | `WriteReplay.refutedBy` (`internal/authz/write.go`) |
| Every URL check (F2) | A finding read from an answer | refuted `block-page` when any of its answers is like the host's block page | `runner.HostBlocked` |

Each inconclusive read keeps its old reason as the detail, with a blocker:

| Reason | Blocker |
|---|---|
| no control read on a deployed target | `no-control` |
| control not clear | `no-control` |
| control shows A's answer | `no-control` |
| the check stopped before the control and A's read after it | `outcome-unseen` |
| no second read of A's | `outcome-unseen` |
| a value none of A's reads showed | `outcome-unseen` |
| no value the app chose stayed the same between A's reads (a route with no ID only) | `outcome-unseen` |

Rate-limit, login and the pages have no candidates of this kind. A run with fewer answers or a changed answer gives no finding there, and is already a gap or a result line. Static rules decide on the file alone.

### Deviations from the build plan (approved 2026-12-09 01:59Z)

- This ADR is 0090: P2 took 0089.
- **`control-matches` was dropped.** The case it described, a control for an ID that does not exist showing A's answer, is a read that proved nothing. ADR 0074's fresh review M1 kept it undecided, because a cache-buster in the query makes the control select nothing while the page may still be A's own. Calling it refuted would turn a hand-check prompt into a refutation, so it stays inconclusive with `no-control`.
- **No `noise-only` refutation** (fresh review of this PR). An answer that matched A's only in values that change between A's own reads proved nothing, so it is inconclusive with `outcome-unseen`, for the same reason `control-matches` was dropped: a counter that ticked may still be A's data.
- **`other-data` and `method-ignored` were added.** They are the two refutations the trace found that the plan's list did not name.
- **Public pages are not candidates.** A cross-account candidate needs the request with no login refused, as the finding and the old hand-check list did. An answer every client gets, which does not name account A, is not a sign of either rule.
- **The block-page sentence stays in the reason**, and the refuted entries are added beside it. The gate asserts the sentence, and it still explains a failed check. One method, `Finish.DropBlockPage`, counts the drop and refutes it.

## Evidence

| Claim | Backed by |
|---|---|
| Every read candidate ends exactly once, a reported one exactly when a data finding is made, and the counts add up, over 16,128 combinations of answers, controls and second reads; every end is reached, and nothing left to compare only on routes with no ID | `TestEveryCandidateEnds` |
| A write replay is never both reported and refuted; both causes are reached and recorded | `TestEveryWriteCandidateEnds` |
| The cap, the count, the path rule (no query, fragment or path parameter), the JSON round trip, the HTML and the count line; no status, completeness or finding change | `TestCandidates` |
| The same read with other queries is listed once and counted each; the old summary cases are now inconclusive entries with their blockers | `TestCandidatePathsHaveNoQuery` (also: a swept candidate is listed by its template), `TestSweptRequestKeepsTemplate`, `TestNoUsableControlNamed`, `TestDeployedNoControl`, `TestReadThreeStates`, `TestCheck` |
| F2's dropped finding is a refuted `block-page` at its path | `TestHostBlockedAccessControl`; gate job C asserts it on Juice Shop |
| Hide reaches the new fields | `TestHideEveryField` (it walks every field) |
| The agents guide describes every field of a report line, and every refute cause | `TestAgentsGuideListsEveryLineField`. It also closes a hole: `TestAgentsGuideListsEveryField` saw no report-line field after ADR 0077 made them unexported |
| Known-answer counts are met exactly when set, kept by an engine override, and written by `AnswerFrom` | `TestCompareCandidates` |
| The gate apps' counts | Gate run 48211579263 (an earlier commit of this PR; ubuntu-latest and ubuntu-24.04-arm, podman rootless and docker rootful): access-control on juice-shop-url and access-control-write on juice-shop-writes and gitea-writes listed no candidate on any of the 4 platforms, so their known answers pin `refuted` and `inconclusive` at 0. The host-blocking job listed 1 refuted `block-page` entry for access-control on all 4 (asserted with jq), and 10 for ffuf on the podman jobs only, as the block lands at a different point of ffuf's run (not pinned). The Next.js access job's inconclusive entries pass `gate.sh`. Gate run 48216189582 on commit 9177bed (all 128 jobs passed, both engines and both chips) met the pinned counts and the jq assertions |

## Consequences

- A person, or an AI assistant through `siegekit agents`, can see what each check ruled out and why, and dispute it.
- Hand triage (DoD 2) gets the inconclusive list as its queue.
- A gate app whose check starts dropping a candidate silently fails CI.
- A refutation is only as good as the rule that decided it, and the rules are unchanged. An answer showing A's data next to a value that names the reader, outside A's own noise, is `other-data`, as it was no finding before. The list makes such a case visible to dispute.
- Known gap: a cross-account candidate needs the request with no login refused. An app that answers a logged-out request with a 200 login page at the same URL gives no candidate, even if account B got A's data. This was true before this ADR; it is named here and queued for the M2 check.

## Alternatives considered

- **A per-cause count in the line.** Not chosen: two counts and the capped list say enough, and the list carries each cause.
- **Run-time refusal when the sum does not hold.** Not chosen, as in ADR 0089: unit sums and known answers catch it before a release, without losing a person's report.
