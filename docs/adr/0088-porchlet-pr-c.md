# 0088. Linked pages for the start-page checks, an Origin test for ZAP's anti-CSRF alert, and per-check counts after merging

- Status: Accepted (coordinator, full control of 2026-12-01; build plan `porchlet-pr-c/build-plan.md` approved 2026-12-08 05:49Z with the recommended answers Q1 to Q7; the picks under them are the owner's of 2026-11-25 00:54Z on the Porchlet R1 fix plan: S1 + S2 for #83, B for #84, counts after merging for N3)
- Date: 2026-12-08
- Amends: [0032](0032-served-secrets.md) (which pages served-secrets reads), [0043](0043-zap-reports-every-alert.md) (10202's severity and message), [0087](0087-url-check-caps-are-gaps.md) (a new cap, linked pages), [0048](0048-get-replay-skips-actions.md) (the action-word rule now also skips linked pages)
- Related: issues [#83](https://github.com/Gobbuwu/SiegeKit/issues/83) and [#84](https://github.com/Gobbuwu/SiegeKit/issues/84) (from Porchlet); Porchlet R1 note N3; threat model T36
- Serves: DoD 1.7 (served-secrets names the pages it leaves out), DoD 2: Known false positives closed (#84), DoD 2: One report and one fix plan (N3)

## Context

- **#83.** served-secrets, public-maps, backend-live and storage-write read the start page and the scripts and styles it loads. A Next.js app splits its scripts by page, so a key bundled into the chunk of `/dashboard` or `/signup` is never fetched when the start page is `/`. Porchlet's planted key sat in such a chunk.
- **#84.** ZAP's passive rule 10202 ("Absence of Anti-CSRF Tokens", medium) knows only token field names. Next.js Server Actions and SvelteKit form actions protect forms by checking the `Origin` header instead, so every such form was a medium false positive: Porchlet's run had one on each form page.
- **N3.** The terminal and HTML report gave each check the tool's own alert count (ZAP: 135 on Porchlet), while the run's findings list held far fewer after merging (ADR 0043's dedupe), so the two numbers disagreed.

The 2026-11-25 picks predate ADR 0077 (one Finish), 0082 to 0085 (the egress session and the typed outcome rule) and 0087 (caps are gaps); the build plan's Clarify questions fit them to the code on 2288dfb.

## Decision

1. **Linked pages, one cap (Q1).** The start-page fetch (`served.Collect`) also follows same-origin `<a href>` and `<area href>` page links, breadth first, and reads up to 20 such pages (`served.MaxPages`) with no depth limit. Each page read is saved as a page and its scripts, styles and page links join the same queue, under the existing 200-request and 10 MiB caps. A page redirected to one already read is not saved twice. Measured before the build (2026-11-25, through prototypes on Porchlet, Juice Shop and Gitea): depth 3 read the same pages as depth 2 on all three apps, so one cap names every page left out instead of a silent depth cut.
2. **What is a gap (Q2).** A linked page not read for the 20-page cap is an `over-limit` gap by path (ADR 0087 decision 1). A page whose path or query names an action (ADR 0048: `/logout`, `/signup`, `?delete=`) and a link answered with something other than HTML are exclusions by design: counted in the result text ("N linked page(s) whose path or query names an action", "N not answered with HTML"), not gaps (ADR 0087 decision 5).
3. **Named pages (Q3).** The form pages the person names, `--login-page`, `--reset-page` and `--signup-page`, are read right after the start page, outside the cap and the action-word skip, since the person named them (at most 3). Their links join the queue. Endpoints (`--login-url`, `--reset-url`, a HAR recording's requests) are not pages and are not read.
4. **Where the Origin test runs (Q4).** In the zap row, after ZAP and before findings merge: each 10202 alert (one per form, before dedupe) is tested on the form ZAP flagged, found by its SARIF snippet, which is the form's start tag exactly as the page has it (A1, verified). Requests, failures and gaps are charged to zap's row. Dedupe then keeps the most severe alert per page, so one unprotected form keeps its page medium.
5. **Consent (Q5).** The posts run the form's action, so they are sent only on local targets confirmed for data changes: a private target (its host typed, as today) or loopback with a typed `yes` or `--authorized-host`. When zap is planned on loopback the existing yes prompt gains one sentence for it, and the plan says so under zap's line. Not confirmed, or a deployed target (read-only, ADR 0023): nothing is posted, the alert stays medium and its message says the Origin check was not tested and why. zap itself still runs. A deployed run also has a backstop in the runner that refuses the test whatever the caller set.
6. **Decision rule (Q6).** SiegeKit GETs the page (for its cookies and the current form), then posts the form with `Origin: http://siegekit-origin-test.invalid` (a name that cannot be registered, RFC 2606), then with the app's own Origin, then with the other site's again. The alert drops to info only when both of the other site's posts were refused (answered 400 or more, not 429 or 408, or a server error) and the app's own was accepted (answered below 400); the message gives all three statuses. The other site's post accepted (below 400), on either try: stays medium, the message says another site's Origin was accepted. Anything else (the app's own refused too, 429, no answer, too large, no form matches the snippet, a GET form, the page not 200): stays medium, "could not tell" with the reason. At most 20 forms a run (`runner.MaxOriginForms`); the rest are `over-limit` gaps by page path. **Refinement beyond the measured option B:** the second foreign post, so a single random 5xx on the first post cannot pass as an Origin check; it costs one request per protected form.
7. **Counts after merging (Q7).** The terminal and HTML per-check count is the number of findings in the run that list the check as a source (`Run.FoundBy`), with "(N result(s) from the tool before merging)" when that differs. `report.json`'s per-check `findings` stays the tool's own count, since the gate's known answers read it; its meaning is written in `docs/agents.md`.

Status reads in the Origin test come after `errkind.OutcomeOf` and are on the outcome rule's allow list with reasons (ADR 0085). The posts go through the run's `egress.Session` under its host watch (ADR 0082), so a host that stops serving the app stops them.

Not changed: every other check; `report.json`'s schema; exit codes; ZAP's own scan; 10202 alerts on deployed targets.

## Evidence

- A1 (development sandbox, linux/amd64, Docker 29.9.3 rootful, cgroup v1, ZAP 2.17.0 pinned, main 2288dfb, 2026-12-08): `--only zap` on a page with two POST forms gave two 10202 findings with snippets `<form method="post" action="/plain">` and `<form id="two" method="POST" action="/other">`, exactly as in the source, startLine 2 and 3, so they stay separate after dedupe.
- A2 (2026-11-25, prototypes through SiegeKit, Docker amd64): Next.js 16.4.6 refuses a foreign-Origin Server Action with 500 and SvelteKit 2.21.1 with 403; a plain route handler accepts.
- Unit tests (sandbox, linux/amd64, Go 1.27.4): `TestBuildTag` (webform); `TestLinks`, `TestCollectPages` (depth, action skip, non-HTML, redirect to a page already read, named pages outside the cap), `TestCollectPageCap` (gaps) (served); `TestNamedPagesAreRead` (urlcheck); `TestOriginTest` (12 cases: Next.js 500 and 303, SvelteKit 403, a plain handler, the app's own refused, a flaky 502, 429, a GET form, no matching form, equal tags, page 404, another origin, no tag), `TestOriginTestNotAllowed`, `TestOriginTestCap`, `TestRunURLOriginTest` (allowed: 4 posts sent; not allowed and deployed: none) (runner); `TestOriginTestConsent` (loopback yes, no, no terminal, `--authorized-host`, private target) (cmd); `TestFoundBy` (report, terminal and HTML text); `TestOneOutcomeRule` with five allow-list entries.
- Gate step `gate.sh csrf` on the logins app (sandbox, linux/amd64, Docker 29.9.3 rootful, cgroup v1, Node 22.23.5, Next.js 16.4.6, 2026-12-08), the app's form runs counted by Origin at the server: on this branch every check passes: `/note` (Server Action) 10202 info with statuses 500, 500, 200, its action run once, only with the app's own Origin; `/plain` (plain form) 10202 medium, its handler run by the other site's post; served-secrets read 5 pages (the start page, the 3 it links, `/signup2` named with `--signup-page`) and found both keys planted after the build in a script only `/plain` loads and one only `/signup2` loads. On main (2288dfb) all five checks fail: no posts, `/note` medium, 1 page read, neither key found.

## Consequences

- Runs that name form pages or whose start page links pages make more requests in the four start-page checks (at most 20 pages more, inside the existing 200-request cap).
- On a local, confirmed run each 10202 alert costs up to four requests (one GET, three posts) and runs the form's action once with the app's own Origin, and on an unprotected form once with the other site's. The plan line and the loopback prompt say so.
- A 10202 alert at info names the Origin check and its statuses; a medium one says why it stayed medium.

## Alternatives considered

- **Depth 2 and 20 pages** (the 2026-11-25 wording): a depth cut is a gap nobody names; one cap with breadth first reads the same pages on the three measured apps.
- **Option A for #84, lower 10202 on any Next.js page** (detected by its markers): no request, but a plain form or a route handler on a Next.js page would be hidden; rejected on 2026-11-25.
- **Two posts only** (option B as measured): a single random 5xx on the foreign post would pass as protection.

## Unverified

- A3: following page links changes only the four start-page checks' rows on the gate apps, and only by the new pages' files. To verify with gate rows main against branch before merge.
- The gate step on rootless Podman and on arm64: to verify in the PR's gate run.
