# 0074. Server Actions, RSC prefetches and page noise in the access checks

- Status: Accepted (owner, 2026-11-26 03:43Z: "R3: skip RSC prefetch requests" on card 2, all options measured through SiegeKit; owner, 2026-11-28 22:33Z: "Keep main's key for reads" on the card for item 6, measured through SiegeKit on Juice Shop and the gate's Next.js app on Docker amd64 only; card 1's A5 was replaced after seven owner reviews each found one more case of its heuristics: the coordinator, under the owner's delegated decisions of 2026-11-29 06:45Z, approved S2 on card 3 at 08:42Z and M1D on card 4 with undetermined replays as medium at 13:27Z, all options measured through SiegeKit on all four platforms)
- Date: 2026-11-26
- Amends: [0049](0049-write-replay.md) (item 1: when a write is accepted; item 3 and [0051](0051-outsider-account-c.md) item 2: the order of senders; item 6: the caps), [0035](0035-access-control-replay.md) (what is compared), [0007](0007-findings-format.md) (a write finding's key can hold a variant; a merged finding keeps one finding's own text)
- Related: issues [#95](https://github.com/Gobbuwu/SiegeKit/issues/95) and [#96](https://github.com/Gobbuwu/SiegeKit/issues/96) (`from-porchlet`), threat model T26

## Context

Porchlet's R2 run (Next.js 16.4.6 and Supabase) gave a false high and 10 false mediums in `access-control-write` (#95) and a false medium in `access-control` (#96). Causes, each reproduced through SiegeKit:

1. **A refused Server Action answers 200.** Next.js answers a Server Action with 200 and the form's state whether it ran or not, so the 2xx rule (ADR 0049 item 1) accepted every refusal. Every Server Action of a page posts to the page's URL, so the writes of one page were also merged into one finding, and the merged finding paired one write's severity with another's message (the wrong "C may have expired" note).
2. **A page differs on every answer.** A Content-Security-Policy nonce and React's per-request IDs are new in every answer, so no answer was ever "the same as A's", and A's read of a page always "changed".
3. **A page streams in one of two layouts at random** (Porchlet's workspace page: 9,717 or 9,856 bytes on 8 reads by hand, for GET and DELETE alike).
4. **A page route answers any method with the page.** A DELETE on the workspace URL "was accepted" with the page.
5. **An RSC prefetch holds the route's layout, not its data.** The router's prefetch of `/w` is the same skeleton for every account, so C "read A's data".
6. **No login was sent after C**, and C's false acceptance stopped it (ADR 0051 item 2).

Records: `siegekit/pr-c-95-96/measurements.md` and `redesign.md` in the project files (gate runs [45738560116](https://github.com/Gobbuwu/SiegeKit/actions/runs/45738560116) and [45746228551](https://github.com/Gobbuwu/SiegeKit/actions/runs/45746228551), and the local Porchlet runs).

### Card 1: when is a replayed write accepted?

All options were measured through SiegeKit (a prototype build with the rule as a switch) on the gate's Juice Shop v20.4.0, Gitea 1.24.6 and a Porchlet-like Next.js 16.4.6 app (`.github/gate/logins`), on rootless Podman and Docker, amd64 and arm64: each set was identical on all 4. Porchlet itself ran on Docker 29.9.3 rootful, cgroup v1, amd64 only.

| Rule | Next.js app (4 true, 4 traps) | Juice Shop (18 true) | Gitea (B's 3) | Porchlet |
|---|---|---|---|---|
| A0 any 2xx (before) | 4 false, 4 true, 38 requests | 18 | 3 | 6 false mediums, 43 requests |
| A1 a Server Action needs A's Next.js success headers | 1 false, 41 requests | 18 | 3 | not run |
| A2 a write needs A's redirect-type header | 2 false, 40 requests | 18 | 3 | not run |
| A3 A's read changed | 0 false, loses the webhook, 103 requests | 12 | 1 | not run |
| A4 hybrid for every write: A's success header if A's answer had one, else A's read changed | 0 false, 4 true, 51 requests | 16 (loses PUT `/api/Products/1` as C and with no login: it replays A's own value) | 3 | 0, 47 requests |
| **A5 A4 for Server Actions, A0 for every other write** | 0 false, 4 true, 51 requests | 18 | 3 | 0, 52 requests |

A1 to A3 were dropped from the card after gate run 1: each is beaten by A4 or A5 on every app.

### Card 2: what proves C read A's data?

| Rule | Next.js app (2 true leaks) | Juice Shop (4 true) | Porchlet |
|---|---|---|---|
| R0 any non-blank body (before) | 7 false | 4 | the #96 medium |
| R1 an RSC answer needs non-structural content | 3 false | 4 | 1 false |
| R2 an answer without an ID needs a value of A's recording | 4 false | 3 (drops Complaints) | 0 |
| R2b every answer needs a value of A's recording | 0 false | 2 (drops basket and Complaints) | 0 |
| **R3 a router prefetch is not compared** | 0 false | 4 | 0 |

Every rule kept both Next.js leaks (the notes page and `/latest`'s RSC answer). R3 costs no request.

### Card 3: the redesign of when a Server Action is accepted

A5 stacked three heuristics: Next.js success headers, a page comparison by word positions with layout re-reads, and the pairing of senders' answers. Each of seven owner reviews of this pull request found one more case they got wrong (a session refresh sends `x-action-revalidated: 1`, rows that move, a ticking date, a second layout, and others). The rules below were measured through SiegeKit (a prototype build with the rule as a switch) on the gate's Next.js app with 8 added pattern actions (`.github/gate/logins/app/z`: 3 flawed, 5 refusals that look like success), fresh and with C's session expired, and with every recorded answer body removed, on rootless Podman 5.7.0 and Docker, amd64 and arm64 (cgroup v2): identical on all four (measure runs 46240359273 and 46242460858). Porchlet df7df7c: 0 findings under every rule on all four. Juice Shop v20.4.0: identical under every rule (no Server Actions).

| Rule | Flaws found (7) | False findings | Highs right (4) | Write requests, gate app |
|---|---|---|---|---|
| S0 A5 (before) | 6 (misses z7) | 4: z1, z2, z3, z5 | 1 | 129 |
| S1 A's read alone | 4 (misses the webhook, z6, z7) | 0 | 4 | 208 |
| **S2 the action's outcome, else A's read** | 7 | 1: z5 | 4 | 192 |
| S2L S2 with A reading only when the outcome says nothing | 7 | 1: z5 | 0 | 71 |
| S3 S2, and A's changed read also accepts | 7 | 1: z5; 1 false high on Porchlet (a layout miss) | 4 | 192 |

z5 answers its refusal exactly as its success, with only a cookie different, so no rule can tell them apart from outside; it stays a medium that says to check it by hand. With every answer body removed, S2 finds 5 of 7 (z6 and z7 change nothing A can read). S2 costs about 4 times A5's write requests on Porchlet (138 to 195 against 45 to 50), which buys a proven high when A's page shows the change.

### Card 4: what tells two answers apart

| Rule | Gate app (3 recordings x 4 platforms) | Porchlet (3 x 4) |
|---|---|---|
| M0 word positions, layout re-reads (before) | the same findings as M1; y3 (a silent flaw) missed 2 of 3 times locally | 1 false finding in 12 (a DELETE the page ignored, two layouts not lined up); 138 to 157 write requests |
| M1 what a page shows: text, form values, JSON leaves, RSC answers' rows | misses y4, whose data is only in a client component's props | 0; 140 |
| M1R M1 and the rows a page streams in `self.__next_f.push` scripts | finds y4 in 12 of 12 | 1 false finding and up to 6 extra requests on amd64, from React's stream-end row (C), whose ID varies |
| **M1D M1R with only data rows (untagged and T)** | finds y4 in 24 of 24, nothing else added or lost | 0 in 12; 140 |

Measure runs 46246143476, 46261167190 and 46264299866 (rootless Podman 5.7.0 amd64, rootless Podman 4.9.3 arm64, Docker 29.4.2 amd64, Docker 28.0.4 arm64, cgroup v2). M1D sends 3 fewer write requests than M1 per gate recording: it accepts y4 as C after 4 reads and does not send B (5 requests), where M1 sends y4 as C and as B with 3 reads each (8); every other replay is the same (measure run 46268614703).

## Decision

1. **Accepted, for a Server Action** (a `Next-Action` header; S2, replaces A5): the 2xx rule, then the action's outcome as Next.js 16.4.6 answers it: the status, the `x-action-redirect` path and query (ID-shaped parts as `:id`), the action's return value (flight row 0's `a`, IDs as `:id`) and whether it answered an error row. An error is refused. When A's recorded outcome says something (a redirect or a value), the replay is accepted when its outcome is the same and refused when it is another. When it says nothing (an action that returns nothing) or cannot be read (another flight format, a body the HAR lost), A's read of the page decides: a change that stays on the settle read is accepted, none is refused. A read that proves nothing (no recorded GET of the page, A's two reads before not comparable or not 2xx, the read after failed, or the settle read failed or got another status, such as a 429) leaves the replay **undetermined**: reported as medium with that reason and "check it by hand", never as refused (TestActionVerdict, TestWriteCheckInconclusiveRead). Severity: high when the replay is accepted and A's read changed, medium when it is accepted or undetermined. The success headers, `x-action-revalidated` and the cookie rules of A5 are gone. A refusal by C whose answer set a cookie, or that is undetermined, does not lower B's finding to b-only-write (C's session may have changed during the request; TestWriteCheckSessionRefresh). Every other write keeps ADR 0049 item 1.
2. **A router prefetch is not compared** (R3): a GET with `RSC: 1` and `Next-Router-Prefetch: 1` is replayed but never a finding, and the result counts them. In Next.js 16.4.6 the value 1 is the loading-boundary and segment-tree prefetch (`segment-cache/cache.js`); a full prefetch (`prefetch={true}`) sends no such header, and the runtime prefetches (2 and 3) are compared.
3. **Answers are compared by what they show** (M1D, replaces the word noise and the layouts): an HTML page's text runs (scripts, styles, templates, markup, comments and React's pending Suspense fallbacks left out) and form values (inputs, checked boxes, selected options, textareas), a JSON answer's leaf values, and the data rows of React's flight format (untagged model rows and T text rows; I, H, C, D, W and E rows are protocol), in an RSC answer. A Next.js page's HTML also streams flight rows in its `self.__next_f.push` scripts, where a client component's props are even when it does not render them; from those, only the prop values the HTML does not show as text or an attribute count, once each, in the slot of their prop's key (element types and keys, `$` references, null, booleans and values in no prop left out). Next.js streams one page in two shapes: on Porchlet, the not-found page C's DELETE got repeats the page's metadata in a second payload and sets a bare number row to another value (2,841 or 2,892), with the same HTML; counting every streamed row (M1D as first built) read that as a change, so the DELETE counted as "done" and gave a false medium in 5 of 79 scans (diagnostic dumps of each, kept out of the repository; TestContentStreamedLayouts). Each value has a slot (a text without its digits, a control's name, a key path, a row's tag and key path); the slots whose values differ between two of A's own reads are noise. The read check (ADR 0035): C's or B's answer counts as A's when it is A's bytes, or shows the same values as A's outside the noise and has a slot outside it; A's request is sent once more when an answer has A's shape (the same slots, as many values each). The write check: A reads the page twice before every replay that has a page to read, once after, and once more (settle read) when the read after changed; a change is a slot outside the noise that differs after and shows the same values on the settle read (a render time differs on every read and does not stay). Layouts, rows in another order and a ticking date need no rule of their own (TestWriteCheckLayouts, TestWriteCheckShuffledPage, TestWriteCheckSettle, TestContentStreamedRows, TestContentStreamedLayouts).
4. **A method the page ignored.** A PUT, PATCH or DELETE answered 2xx with an HTML page, whose read did not change, is followed by two of the sender's GETs of the same URL; when the answer shows the same as the first GET outside what differs between the two, the write is not accepted (TestWriteCheckMethodIgnored). Other answers are not checked: a JSON API that answers a PUT with the stored object, as its GET does, took the write (TestWriteCheckJSONEcho reports medium).
5. **Order: no login first**, then C, then B (amends ADR 0051 item 2). A no-login acceptance no longer stops C or B, and C's acceptance no longer keeps no login from being sent. Gate run 45738560116 found 2 real Juice Shop no-login writes this way (a review posted and a product changed, checked by hand). The "C's session may have expired" note is given only when a write was sent both as C and with no login. A request with no login that was accepted on A's recorded object changed it before C and B were sent: that write's C and no-login answers are not a pair for C's session (ADR 0051 item 4), C's refusal there does not lower B's finding to b-only-write, and B's finding says why C was not compared (the owner's fourth review of this pull request; TestWriteCheckExpiredCAfterNoLogin). C's and B's own acceptances on the changed object are still reported: a write open to anyone is open to them.
6. **One finding per operation** (owner card, 2026-11-29 00:37Z: "Form field names", all three options measured through SiegeKit on the gate's Next.js app, Docker amd64 only). Writes that differ only in their Next-Action header are not duplicates of each other: each Server Action is replayed (TestParseWritesActions). A Server Action write finding's key holds a variant, the names of the form fields it sends without the fields that carry its ID (`$ACTION_...`), so each Server Action of a page is its own finding and keeps its fingerprint across rebuilds (TestWriteFindingsOneURL). Not the action's ID: Next.js 16.4.6 makes new IDs on every clean build (measured: the same IDs on 2 rebuilds with the build cache, new ones on each of 2 clean builds). Measured through SiegeKit across two clean builds (Docker 29.9.3 rootful, cgroup v1, amd64): the ID as key gave 4 findings, all 4 fixed and new after the rebuild; the page URL alone 3 (two flawed actions merged); the field names 4, none changed. Other writes and every read keep the key they had (owner card, 2026-11-28 22:33Z). A merged finding keeps the most severe finding's own text and lists every source.
7. **Caps.** At most 13 requests per replay (A's copy, 3 earlier steps, 2 reads before, a form page, the write, a read after, a settle read, 2 method reads and a DELETE), sent as no login, C and B: at most 3,900 for 100 writes and tries (ADR 0049 item 6 said 2,000 for 10 per replay and two senders). Measured in gate run [46287882335](https://github.com/Gobbuwu/SiegeKit/actions/runs/46287882335) (head d14db96, Docker 29.4.2 rootful amd64, cgroup v2): 268 write requests for the gate's Next.js app's 63 replays; Porchlet 140 per scan (verify run [46287882328](https://github.com/Gobbuwu/SiegeKit/actions/runs/46287882328)).
8. **The gate records the pattern pages** (`/z`, `/y`) with the workspace flow, and its Next.js job checks the exact finding list (severity, rule, method, path and whether it is a Server Action), so a lost or added finding fails it. The recorder fetches each Server Action's answer itself and writes back any body Chromium dropped from the HAR (1 to 4 of 17 per recording on CI before; `Network.getResponseBody` failing before Playwright reads it).

## Consequences

- Porchlet's R2 false findings are gone: 0 write and 0 read findings in 80 scans, each from a fresh recording (20 on each of rootless Podman and Docker, amd64 and arm64, every recording complete; verify run [46287882328](https://github.com/Gobbuwu/SiegeKit/actions/runs/46287882328), head d14db96; before the streamed-row rule, 5 of 79 had the false medium, verify run 46284597085), and Porchlet has no true write or read leak to keep. The gate's Next.js app keeps every true write and read: its exact list of 15 findings (8 high, including y4, 5 medium and 2 low) on all four platforms in gate run [46287882335](https://github.com/Gobbuwu/SiegeKit/actions/runs/46287882335).
- Three of the gate app's mediums become high (the feedback as C and with no login, and a workspace action as C), because A's page shows the change; none is lost or lowered.
- A refused Server Action that answers exactly as its success (z5) is still a medium; an accepted one whose outcome differs from A's (such as "already exists" for "created") reads as refused unless A's outcome said nothing (not seen on either app).
- Fingerprints change only for Server Action write findings (the variant is part of the key), once; those were false or merged under one URL before. Two Server Actions of one page that send the same form fields, or no form, share a finding.
- More requests on apps with Server Actions: A reads the page around every action (Porchlet 140 write requests per scan, from 45 to 50; the gate app 261 to 268 with the pattern pages); Juice Shop's write replay sends 381 requests (gate run [46287882335](https://github.com/Gobbuwu/SiegeKit/actions/runs/46287882335), Docker amd64).

### Gaps

- A Server Action whose outcome says nothing and whose page A cannot read, or whose read proves nothing, is a medium to check by hand (undetermined). One whose outcome is the one A's recording had but that changes nothing A's page shows is a medium too (setWebhook; z6 and z7 when the HAR lost the answer body). One whose outcome says nothing and that changes nothing A's readable page shows reads as refused: a flawed action that writes only data the page does not show, or writes A's own value again, is missed (TestActionVerdict).
- Data an app keeps only in attributes or in script text other than streamed flight rows is not compared: a change there is not seen, and a leak there is not found (none on the gate apps or Porchlet: 24 scans each measured with a log of such changes, measure runs 46254057101 and 46257296548).
- Values that move between slots of the same name, and a page whose two layouts show different text, are compared as values per slot, not in order (rows in another order are the same answer).
- A page whose text changes on its own once in a while, such as "3 minutes ago" turning into "4 minutes ago" between A's reads before a replay and the read after, reads as a change that stayed: a refused write can be reported as high (the independent review of PR #99, by a unit probe; no gate app or Porchlet page has such text). The same holds on main for A's reads after other writes. On the M2 check list, to be measured with a gate pattern page.
- Behaviour change for apps that set a per-request value in every page, such as a CSP nonce: a logged-in page that shows no account's data (a "new workspace" form) now gives a medium cross-account-read when C gets the same page, as it already did under ADR 0035 on apps without such a value, because answers are now compared by what they show rather than byte for byte (the independent review of PR #99, by a unit probe; no such finding on the gate apps or Porchlet). On the M2 check list.
- The flight format is Next.js 16.4.6's; another version's outcome that cannot be read falls back to A's read.
- A HAR exported without cookies (Chrome's sanitized export) still replays, but SiegeKit does not keep the cookie a refresh sets, so an expired session is refreshed on every request and Supabase's refresh limit (150 per 5 minutes per IP by default) can log it out partway through a scan (pre-existing, on the M2 check list).
- A router prefetch that holds data is not compared (none seen; Next.js 16.4.6's value 1 prefetches the skeleton).
- An HTML app whose PUT, PATCH or DELETE answers with the page its GET gives, replayed with A's own value, is read as a method the page ignored (no such app measured; HTML forms send GET and POST only).
- Unverified, outside SiegeKit: (1) why Supabase Auth's fetch of its email templates from Kong times out for tens of seconds after a cold start on rootless Podman arm64 (Supabase or Podman networking); Auth then sends no confirmation email, so Porchlet's own recorder failed 2 of 5 cold starts there. It cannot affect a SiegeKit result: the recording fails before any scan, so no scan runs on partial data, and this pull request's Porchlet verification waited before each recording until a throwaway sign-up got its email (at most 12 sign-ups). (2) What held port 54322 once in a Podman amd64 job (run 46253839390) with 54320-54329 reserved: 10 later cold starts were clean, and the only `supabase start` in SiegeKit's CI was in the temporary measure workflow, which this pull request deletes; SiegeKit itself opens no such port.

## Alternatives considered

- A0 (keep the 2xx rule): 6 false mediums on Porchlet.
- A4 (card 1's hybrid for every write): loses a real Juice Shop write whose replay changes nothing A can read.
- A5 (card 1's pick, used until card 3): each owner review found one more case its heuristics got wrong.
- S1 (A's read alone): loses writes A cannot see. S2L: no highs. S3: lets a layout miss decide acceptance.
- M0 (word positions with layout re-reads): a false finding on Porchlet and more requests. M1: misses data only in a client component's props. M1R: a false finding from React's stream-end row.
- R1 (parse the RSC answer), R2 and R2b (A's markers): false findings left (R1, R2) or real leaks lost (R2, R2b).
- Not sending prefetches at all: fewer requests, but not measured, and their answers also show whether C's session works.
