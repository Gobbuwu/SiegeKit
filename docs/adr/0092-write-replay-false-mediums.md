# 0092. A write's evidence decides it, an object A deleted is not tested, and every refuted candidate keeps its fingerprint

- Status: Accepted (coordinator, full control of 2026-12-01; build plan `issue-119/build-plan.md` approved 2026-12-09 17:57Z with the recommended answers Q1 to Q5)
- Date: 2026-12-09
- Amends: [0074](0074-server-actions-and-rsc-prefetch.md) (card 8: a DELETE's unclear method check no longer stops the decision; a Server Action's page can be read from a navigation request), [0090](0090-refuted-candidates-kept.md) (every refuted and inconclusive candidate of SiegeKit's own checks carries the rule and fingerprint its finding would have had), [0071](0071-host-block-detector.md) (a block-page drop keeps the finding's fingerprint), [0087](0087-url-check-caps-are-gaps.md) (new gap cause `object-gone`)
- Serves: DoD 2: Known false positives closed (Porchlet's two #119 mediums), DoD 1.7 (a refuted or untested finding is listed and counted, never read as fixed)

## Context

A SiegeKit scan of Porchlet on main 5b8243f reported two `cross-account-write` mediums that Porchlet reported as false (issue #119). A temporary harness (`zz-verify-119.yml`, Porchlet 43d50c5 on a local Supabase stack, its own recorder, ubuntu-latest amd64, Docker rootful, run 48367127072) reproduced both on 2 of 2 fresh recordings and dumped every replay:

1. **`DELETE /w/<ws>` as C, a method SiegeKit tried, not one A recorded.** C's DELETE and C's GETs of the URL got the same 9,854-byte not-found page. The method check compares C's own pages, which hold none of A's data, so it can never prove "the same page": `methodUnclear`, and `judge` stopped there. A's own reads of the same URL before and after were unchanged with A's data (the workspace ID is on A's page and not on the control's).
2. **A file-delete Server Action as C.** (a) The recording reached the page by a client-side link: its only GET of the page was a Next.js navigation request (`Rsc: 1`, an `_rsc` query, no `Next-Router-Prefetch`), and `pageRead` skipped every RSC request, so A never read the page. (b) The file was gone: A's recording deleted it, and the upload that made it is a multipart Server Action whose body Playwright's HAR drops (0 bytes), so no copy could be made. C got the action's refusal value against A's recorded redirect, which card 8 leaves undetermined. With (a) fixed alone, A's unchanged read would refute the replay, which is unsound: deleting a missing file changes nothing either way.
3. Both undetermined C replays also stopped B's replays of the two writes ("may have changed A's recorded object"), so B was not tested on them.
4. `Finish.Refute` kept no rule or fingerprint, so a finding SiegeKit's own check refuted, or a finding dropped as read from a block page (the queued `DropBlockPage` item), showed as "fixed" in the run comparison.

## Decision

1. **A DELETE that A's read shows did nothing is refused** (Q1). When the method check is unclear, a DELETE is refused, cause `refused-by-read`, if A read the DELETE's own path and the read is unchanged with A's data (outside noise). PUT and PATCH stay undetermined: a replay of A's own values leaves A's read unchanged whether or not it was accepted.
2. **A navigation request is a read of the page** (Q2). When the recording has no page load of a Server Action's page, A reads it from the first Next.js navigation request of it (`Rsc: 1`, no `Next-Router-Prefetch` or `Next-Router-Segment-Prefetch`), as a page: the router headers, `Accept` and the `_rsc` query are dropped.
3. **A write on an object A's page no longer shows is not tested** (Q3). A Server Action write whose body names an ID (JSON, multipart or urlencoded fields named as IDs) that an answer of the target at the action's page path held before the write (any method: a Server Action's answer renders the page), and that A's two reads before the replay don't show, is not sent. An ID that is only in an action's return value makes the write a named gap, never a refutation or a finding. It is named in the write summary as not tested and listed as a gap with cause `object-gone` and a fingerprint, so the run comparison counts it as not checked again, never as fixed. An unchanged read never refutes a write on an object it does not show, as the copy rule (`ReadNamesCopy`) already said for copies.
4. **Every refuted or inconclusive candidate keeps its finding's identity** (Q4). Write and read candidates carry the rule and fingerprint their finding would have had (`findingCWE`, `fingerprint`), and a block-page drop carries the dropped finding's. The run comparison matches them by rule and fingerprint (by check and fingerprint when there is no rule): an inconclusive one or a fingerprinted gap sends the finding to `notRechecked`, and so it stays when another candidate of it was refuted (C refused, B not tested: not checked again in full); otherwise a refuted one sends it to `refuted`. Past the list's cap of 200, an entry is still listed when no listed entry stands for the same finding, so every finding a check refuted or left untested is in its list.
5. **Wording** (Q5). An undetermined write stays a medium to check by hand (ADR 0074 card 8, ADR 0089): the gate's flawed actions rely on it. Its title and text say "may be able to", not "can likely".

## Evidence

Porchlet runs: Porchlet 43d50c5 on a local Supabase stack, its own recorder, through SiegeKit (`scan --only access-control,access-control-write --replay-writes`), GitHub ubuntu-latest amd64, Docker rootful, a fresh recording each. Unit tests: Go 1.27.4, linux/amd64.

| Claim | Backed by |
|---|---|
| Both #119 mediums reproduce on main | Run 48367127072 (main 5b8243f plus a dump): 2 of 2 recordings, 2 undetermined C replays each, 20 refuted |
| They are gone with this change, and no write finding replaces them | Run 48374606189 (d1883b5, the final rules, plus the dump): 2 of 2 recordings, the same counts as run 48370763239 (689bdb6):  `access-control-write` 0 findings, 0 undetermined, 18 refuted, 229 requests; `access-control` keeps the one expected low read (account B only) |
| The rule for gone objects fires only on objects A's recording deleted | Same run: 3 writes, each as no login, C and B (9 replays), named in the summary and listed as `object-gone` gaps with fingerprints: the file delete, an invitation revoke and a member removal, each one A's recording carried out (its recorded redirect is `?notice=file-deleted`, `invite-revoked`, `member-removed`). On main the revoke and removal were refuted by A's unchanged read, which is unsound for the same reason; they are now untested, and say so |
| A1: Porchlet's page shows a file's ID while the file exists | Same run: the rule found the file's ID in the recording's answers of the page before the delete |
| The 4 server errors are not this change's | The same 4 (the upload replays, whose multipart bodies the HAR dropped) on main and on this branch |
| Q1: a DELETE refused by A's unchanged read; a DELETE that took is still high; a PUT stays undetermined | `TestWriteCheckOutsiderDelete` (fails with the rule removed) |
| Q2: the page is read from a navigation request, never from a prefetch | `TestWriteCheckNavigationRead` (fails with the rule removed) |
| Q3: a gone object is a gap with a fingerprint and in the summary; one still shown is sent; an ID another origin's answer held is not "shown" | `TestWriteCheckObjectGone` (fails with the rule removed), `TestShownOnlyFromPageReads` (fails without the origin filter) |
| Q3 counts a Server Action's answer as the page's | The first `/code-review` asked to count only page loads and navigations. Measured on Porchlet (run 48373642232, 2 recordings): the file's ID was in no GET's answer, only in the upload action's answer at the page's path (it renders the page after its redirect), so the file delete went back to being refused by A's unchanged read, the unsound case. Reverted, with the origin filter kept |
| Q5: a finding's title and text follow its verdict; B's accepted replay folded into C's undetermined one makes the title "can" | `TestWriteCheckOutsiderDelete` (fails with either wording rule removed) |
| Q4: refuted candidates carry their finding's fingerprint; the comparison lists refuted, inconclusive, gaps, a mix of them and entries past the cap correctly | `TestEveryCandidateEnds` and `TestEveryWriteCandidateEnds` (fingerprints equal the findings'), `TestComparisonOwnCandidates` (each of its three rules fails when removed), `TestHostBlockedAccessControl` (the block-page drop's rule and fingerprint) |
| The gate app shows both fixes: C's DELETE of `/ws` and `/z` refused by A's read, `/f` writes as `object-gone` gaps with fingerprints, B's pin-keep low | Gate run 48375269246 (4b73a62): "Access checks on Next.js Server Actions" passed with the new known answers on all 4 platforms (podman and docker, amd64 and arm64) |

## Consequences

- Porchlet's two mediums are gone. Three of its writes (9 replays) are named as not tested instead: B could not be sent on them either, as their objects are gone.
- A DELETE the method check could not decide is refused when A's read shows its data unchanged. A real DELETE that the app accepts but does not carry out (a soft delete that leaves the page the same) is refused too; that is what the read showed.
- An action on an object A's recording deleted is a named gap, not a finding. It is untested: a scan that needs it tested must record a flow that leaves the object in place.
- Run comparisons stop calling SiegeKit's own refutations and block-page drops "fixed".
- A C replay refused by A's read lowers B's accepted replay of the same write to `b-only-write` (low), as every refusal by A's read already did. An app that deletes in the background, so that A's read is unchanged right after C's DELETE, makes both wrong; the first `/code-review` raised it, and it is the known limit of every read-based refusal, not new here.
- Accepted by the owner (decision card, 2026-12-09 19:46Z): gate run 48375269246's "Re-check ZAP's findings on Gitea (podman, arm64)" failed. ZAP raised 61 alerts instead of 151 to 165, so 10104 on `/user/login` was missing. This change does not touch the ZAP path ([PR comment](https://github.com/Gobbuwu/SiegeKit/pull/131#issuecomment-7562337852)). It is the second failure of this class on that platform, after 90035 in run 48370808855. Root-causing it is the next M2 item.

## Alternatives considered

- Q3 as an undetermined medium with the reason: honest, but the false alarm stays (coordinator chose the named gap).
- Read the page from a prefetch too: a prefetch fetches only a segment, not the page A saw.
