# 0091. SiegeKit re-checks a wrapped tool's URL findings

- Status: Accepted (coordinator, full control of 2026-12-01; proposal `security-audit-skill/proposal.md` item P1 approved 2026-12-08, build plan `security-audit-skill/build-plan-p1.md` approved 2026-12-09 04:53Z with the recommended answers Q1 to Q8; the deviations below to be approved at the merge check-in)
- Date: 2026-12-09
- Amends: [0089](0089-typed-verdicts.md) (a tool's finding can be `confirmed`), [0090](0090-refuted-candidates-kept.md) decision 6 and its Q5 (a refuted tool finding leaves `findings`, carries its rule and fingerprint, and the run comparison lists it as refuted), [0043](0043-zap-reports-every-alert.md) decision 3 (Juice Shop's 10104 is a known refuted finding, no longer a required one), [0067](0067-checks-finish-or-say-so.md) (the re-check's cap is a named gap)
- Serves: DoD 2: Known false positives closed (ZAP 10104 on Juice Shop, Gitea 40018), DoD 2: Hand triage, DoD 1.7 (a refuted finding is listed and counted, never dropped silently)

## Context

Cloudflare's security-audit skill re-tests each candidate against a control before it reports it. SiegeKit's own checks do (ADR 0089, 0090), but a wrapped tool's finding was reported as the tool's claim (`tool`), and two known false positives stayed open on the DoD list: ZAP's User Agent Fuzzer (10104) on Juice Shop's `/assets` and `/assets/public`, and ZAP's boolean SQL injection (40018) on Gitea's login and sign-up. ZAP 2.17.0's SARIF carries what it sent for every alert (`webRequest`: method, URL, headers, body), the attack, the evidence and, for a boolean SQL injection, the two conditions it compared (all 194 alerts of the two runs measured for the plan).

## Decision

1. **What is re-checked** (Q1). `sarif` types each ZAP alert's technique at decode and keeps ZAP's request on the finding (`findings.Replay`, `json:"-"`, never written):
   - `user-agent`: rule 10104;
   - `condition-pair`: a SQL-injection alert whose message names `[true] and [false]` conditions;
   - `evidence`: an allow-list of attack rules whose evidence is text in the answer (40018 error-based, 40012, 6, 7, 40009, 90019, 90020, 90021, 90023). Not persistent cross-site scripting (40014): what an earlier attack stored shows in the control's answer too, so the control would refute a real one.
   Every other finding stays `tool`. Only `zap-active` today: it is the only wrapped tool whose report names the request it sent.
2. **How each technique decides** (Q2, changed after measurement: see Deviations).
   - **user-agent**: ZAP's User-Agent and SiegeKit's own, 3 reads each (SiegeKit's own is what ZAP's baseline request carried: ZAP's requests have an empty User-Agent, which SiegeKit's proxy labels `SiegeKit/<version>`; `TestZAPReplay` on the recorded ZAP 2.17.0 report), interleaved, redirects not followed. The groups are compared with `authz.CompareGroups`, plus the redirect target and markup (`recheck.decide`). Alike: refuted, `same-as-control`. Unlike on every read: `confirmed`. A split only in numbers: 3 more reads each, and a split that holds is not decided. Anything else stays `tool` with what SiegeKit saw in its message.
   - **condition-pair**: the two values ZAP compared, placed where ZAP put them (exactly once in the path or body, in the encoding found there), 3 each, interleaved, the values the answer shows back removed. Alike: refuted, `no-effect`. Unlike: `confirmed`. Otherwise as above.
   - The values a page shows back are removed however it writes them (query, path, JSON, HTML entities `&#39;`, `&#x27;`, `&apos;`, JSON `\u0027`; `TestStrip`), so they cannot make two values' answers differ.
   - Alike answers refute nothing when one was a server error: the app failed rather than showed what the value did (an overloaded app answers 503 to both values of a real injection). SiegeKit's own sentences name the request's path, never its query, as findings do (ADR 0035 item 9).
   - **evidence**: ZAP's request and a control with a harmless value of the same length in the attack's place, twice each, interleaved. The evidence is read where the tool took it from: a status line (ZAP's server-error test, such as `HTTP/1.1 500 Internal Server Error`) as the answer's status, otherwise a header line or the body. The evidence in both attack answers and in neither control: `confirmed`. Otherwise `tool`: evidence in a control's answer refutes nothing, as a letter can break a numeric SQL context as the quote did, and an attack an earlier request stored shows to every request.
3. **`CompareGroups`** (in `authz/content.go`, beside `compare`, so `TestCompareOnly` still holds): statuses must be one per group; then each content slot. A slot where a read of each group shows the same is noise. A value only one read of all shows (a per-request token) is left out first, as access-control leaves out the values that differ between A's reads (ADR 0074 item 11). Values that would overlap with their numbers left out are a split, read again with 3 more reads a side; one stable value per side that differs in words is Unlike; anything else is Unclear.
4. **A refuted finding** leaves `findings`, so the exit code and counts follow, and goes to the check's `refuted` list (ADR 0090) with its cause, path, `rule` and `fingerprint` (Q3). The run comparison puts a finding that moved there under `refuted`, not `fixed`: it is disputed, not fixed. It matches by rule and fingerprint, as a tool's fingerprint can be shared by rules (ZAP's is the URL and the CWE). A merged finding (ZAP reports 10104 once per user agent, 12 on a URL) is refuted only when every instance is, and `confirmed` when one is (Q4).
5. **Where and when** (Q5). Only for `zap-active`, which runs only on local targets under the attack scan's confirmation (ADR 0005, 0023); the runner refuses a deployed run again. It runs after the plugin, on its own host-block watch unit and `egress.Session` (pinning, pacing, failure counts, extra headers), with the tool's User-Agent labelled as the proxy labels it (`egress.Label`). A request to any other origin is not sent.
6. **Applied after the watch.** What the re-check decided is applied to the row only after its watch unit's end read saw no block page; on a block the row is stopped as ADR 0071 says, every finding stays the tool's claim, and the Origin test (ADR 0088) is not run. The row's finding count is the findings kept, as after a block-page drop.
7. **Cap** (Q6). At most 50 (rule, URL) groups a run; the findings over it keep `tool` and are named `over-limit` gaps. The groups and gaps are decided before any request, so nothing that compares answers writes a count.
8. **Known answers** (Q7). A tool check may list `confirmed` verdicts (the default is `tool`), and `refutedFindings` lists keys that must be among the check's refuted entries and not among its findings.
9. **Gate** (Q8). A new job, `zap-gitea`, runs `zap-active` on Gitea with no recording on both engines and chips, against `testdata/known-answers/gitea-url.json`.

### Deviations from the build plan

- **Task 1: no shared package.** The plan moved access-control's comparison to a new package. `CompareGroups` instead sits beside `compare` in `authz/content.go`: it reuses the slots without moving them, and keeps the one-file rule (`TestCompareOnly`) that a fresh review of ADR 0074 asked for.
- **Q2: groups of reads instead of a noise pair.** The plan read SiegeKit's own answer twice to learn the noise, then ZAP's once. Measured through SiegeKit on Gitea, that confirmed 10104 on 3 URLs falsely: two control reads matched on Gitea's render time ("1ms") and ZAP's read showed "0ms". Groups of 3 with overlap as noise, and more reads on a split in numbers, fixed it.
- **Evidence confirms only.** The plan refuted an evidence finding when the control's answers held the evidence too (`control-matches`). `/code-review` found two true positives that would be refuted: a letter breaks a numeric SQL context as the quote does, and a stored payload shows to the control. The cause is dropped, as ADR 0090 dropped its own `control-matches`.
- **Interleaving.** Sent one group after the other, Gitea's CSRF token, which rotates with time, fell on one side only and confirmed 10104 on `/explore/organizations` and `/user/login`. Every technique now interleaves its reads.
- **Numbers that coincide, and per-request tokens.** Two render times that are equal on one read ("0ms" twice) were one value counted twice, so the split read as a difference in words and confirmed 10104 once more; values are now counted after the numbers are written as 0, and any slot whose values overlap that way is a split that more reads decide, not only one stable value a side (Gitea's render times also fell apart on 2 of 2,000 rounds). A form token each read has its own left 10104 on Gitea's login page undecided; such values are now left out (decision 3).

- **Evidence in the status line.** The plan read evidence in the body only. On the gate, Juice Shop's two recorded-request 40018s stayed `tool`: their evidence was `HTTP/1.1 500 Internal Server Error`, ZAP's server-error test, not an error message in the body or a condition pair (the plan had assumed the pair for the login). Evidence that is a status line is now the answer's status, and a header line is read too, so every place ZAP takes evidence from is read. `confirmed` then says what ZAP saw happens again: the quote makes a server error and the letter does not.

## Evidence

All local runs: Docker 29.9.3 rootful, cgroup v1, linux/amd64; pinned ZAP 2.17.0, Juice Shop v20.4.0, Gitea 1.24.6; through SiegeKit (`scan --only zap-active`).

| Claim | Backed by |
|---|---|
| ZAP's request, attack, evidence and condition pair are decoded for every technique, including Gitea's sign-up alert, whose attack names `OR 1=1` while its body holds `AND 1=1` | `TestZAPReplay` (Gitea's shapes and `testdata/recorded/zap-active/zap.json`) |
| Each technique reaches each outcome; render-time noise, a split that holds, a token, a redirect, the order of reads, a failed request, a value not found in the request, and evidence in the status line or a header | `TestUserAgent`, `TestUserAgentEach`, `TestConditionPair`, `TestEvidence` |
| The cap names a gap; another origin is not sent | `TestLimitAndOrigin` |
| Wiring: refuted with rule, path, cause and fingerprint; confirmed; `tool` left; the request cleared; the session cookie forwarded; failures counted | `TestRunURLRecheck` |
| The group comparison | `TestCompareGroups` (incl. Gitea's two render times) |
| A refuted finding is not "fixed"; another rule with the same fingerprint is | `TestComparisonRefuted` |
| A block page at the end of the re-check stops the row and drops what it decided | `TestRunURLRecheckBlocked` (fails when the result is applied before the end read) |
| Alike server errors refute nothing; a letter that breaks a numeric context refutes nothing; sentences carry no query | `TestConditionPair` (server errors), `TestEvidence` (numeric context), `check` in `recheck_test.go` (fails with the query in the sentence) |
| Known answers | `TestCompareRefutedFindings` |
| No true positive is refuted (A3) | `TestZAPFindsPlantedIssues` asserts the planted 40012, 40018, 6 and 90023 come out `confirmed` and none refuted: ran green locally (Docker); CI runs it on both engines (later joined by `TestZAPFindsPlantedSSTI` for rule `90035` in [ADR 0093](0093-zap-gitea-recheck-and-ssti.md), PR #133) |
| Gitea: every 10104 and both 40018 refuted, nothing falsely confirmed | Final design: 129 ZAP results, 128 refuted (10104 on 7 pages, 40018 on the login and sign-up), 10058 left as ZAP's claim, 9,427 requests in all. Before the fixes: the noise-pair design confirmed 10104 on 3 URLs; sequential groups on `/explore/organizations`, `/explore/organizations?q` and `/user/login`; groups without the numbers fix on `/explore/organizations`, with `/user/login` undecided. With `CompareGroups` alone, 2,000 interleaved rounds of 3+3 reads against the live app gave no Unlike and 2 Unclear, which would leave a finding as ZAP's claim; with a split only in numbers read more (decision 3, last deviation), 300 full re-checks of each of Gitea's `/`, `/explore/organizations`, `/explore/repos`, `/explore/users`, `/user/login` and `/user/sign_up`, and Juice Shop's `/`, `/assets` and `/assets/public`, through `decideMore` and `decide` with ZAP's and SiegeKit's User-Agents: 2,700 of 2,700 refuted (a test harness, not committed) |
| Juice Shop: all 24 instances of 10104 refuted | Final design and the first: 24 of 24 refuted (`/assets`, `/assets/public`), 3,536 requests; the 14 server errors and 51 failed requests are ZAP's, the same with every design |
| Gate (A3 included) | On b9947d1, gate run [48247881213](https://github.com/Gobbuwu/SiegeKit/actions/runs/48247881213) and CI run [48247881200](https://github.com/Gobbuwu/SiegeKit/actions/runs/48247881200) green, all 138 checks, rootless Podman and rootful Docker, amd64 and arm64: Gitea's known answer met on 4 of 4 (the 10104s and any 40018 refuted, only 10058 left); Juice Shop's 40018 on the search and the login `confirmed` and 10104 on `/assets` and `/assets/public` refuted on 4 of 4; `TestZAPFindsPlantedIssues` (planted issues confirmed, none refuted) in the CI container tests. ZAP's Gitea findings vary run to run (73 to 193 refuted on run 48244981804; 10104 on `/explore/organizations` missing on 1 of 8 runs), so the known answer requires only the refutes seen on all 8 |

## Consequences

- The two open false positives on the DoD list are refuted on every run, with the reason in the report; a person can read it and disagree.
- A refuted finding no longer fails the exit code. That is the point, and the run comparison says it was refuted rather than fixed.
- The re-check sends ZAP's own requests again, a few per finding: see threat model T37.
- Known gaps: only `zap-active`'s findings, and only its three techniques; ZAP's passive scan (`zap`) and Nuclei name no request SiegeKit can send again yet. A finding whose attack is not in its request exactly once is not re-checked, and says so.

## Alternatives considered

- **Re-check every ZAP rule by replaying the attack and diffing the answer.** Not chosen: without the technique, a difference cannot be told from noise, and a refutation would rest on a guess.
- **Drop 10104 or turn it off.** Rejected in ADR 0043, and still: it hides a rule instead of deciding it.
