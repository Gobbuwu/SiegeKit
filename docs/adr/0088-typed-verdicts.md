# 0088. Every finding says who stands behind it

- Status: Accepted (coordinator, full control of 2026-12-01; proposal `security-audit-skill/proposal.md` item P2 and build plan `security-audit-skill/build-plan-p2.md` approved 2026-12-08 06:38Z and 06:41Z with the recommended answers Q1 to Q5)
- Date: 2026-12-08
- Amends: [0007](0007-findings-format.md) (a finding carries a verdict; a merged finding keeps the strongest), [0009](0009-honest-results.md) item 5 (users judge false positives from the verdict as well as the tool's confidence), [0039](0039-known-answers-and-engine-parity.md) (known answers pin own checks' verdicts)
- Serves: DoD 2: Hand triage, DoD 2: Known false positives closed (the base for the re-check of tools' findings that follows), DoD 4: Documentation

## Context

Cloudflare's security-audit skill ([cloudflare/security-audit-skill](https://github.com/cloudflare/security-audit-skill), MIT, read at c1c8a8c) ends every candidate in one of three typed verdicts:
- `confirmed`, with an observed result;
- `needs_validation`, with no severity, "an exact unresolved blocker" and a plan;
- `rejected`, with a reason.

A fresh verifier "tries to refute it" before a verdict is given (`VALIDATION-AND-REPORTING.md`, Phase 3).

SiegeKit's own checks already refuse to report what their evidence cannot prove (control answers, A's reads before and after a write; ADR 0035, 0049, 0074). On main at 2288dfb, though, a report did not say which findings rest on such a decision:
- Findings of wrapped tools (ZAP, Nuclei, gosec and the rest) and findings SiegeKit decided looked the same. `confidence` was only Bandit's own.
- Undecided findings carried their doubt in prose only: "check it by hand" (`internal/authz/write.go`, `internal/authz/authz.go`), "check that this is the URL you meant" (`internal/ratelimit/ratelimit.go`), "it may still limit those" (`internal/ratelimit/page.go`).

## Decision

1. **`verdict` on every finding.** The values are `confirmed`, `tool` and `check-by-hand`. It is saved in `report.json`, as the SARIF result property `siegekit-verdict`, and shown in the HTML report per finding and in a count line. The terminal prints the same count line under the headline. It is not part of the fingerprint.
   - `confirmed`: SiegeKit's own check decided it on complete evidence (Q1). That means a live answer compared against a control or the effect itself, or a static rule evaluated in full on the parsed file.
   - `tool`: the wrapped tool's claim, not checked again by SiegeKit.
   - `check-by-hand`: SiegeKit's own check saw a sign it could not decide. It carries `blocker`, a fixed word (Q5), and `step`, the check a person makes.
2. **Blockers.**
   - `no-control`: nothing rules out an answer every request gets.
   - `outcome-unseen`: SiegeKit could not see what the request did.
   - `maybe-by-design`: the access may be allowed on purpose.
   - `pattern-only`: the decision rests on a name rule SiegeKit cannot check further.
3. **Severity, exit codes, finding counts and fingerprints do not change (Q2).** The skill gives `needs_validation` no severity. SiegeKit keeps the severity, because exit codes depend on it (ADR 0009 item 4); the verdict sits beside it.
4. **The "proved nothing" reads are not findings (Q3).** They stay in the access-control summary; the next step (refuted and inconclusive candidates kept and counted) types them.
5. **Merging (ADR 0007).** A merged finding keeps the strongest verdict (`confirmed` over `check-by-hand` over `tool`) with that verdict's own blocker and step; at equal verdicts the more severe source's blocker and step go with its text. The text is still that of the most severe source (issue #95). Each source keeps its own `verdict`, so known answers check an own check's verdict even when a tool reported the same finding.
6. **Known answers (Q4).** Every finding of an own check is listed in `verdicts` with the verdict it is known to get. A different or missing verdict fails the gate, and a tool's finding that is not `tool` fails too. `AnswerFrom` writes them.
7. **A guard instead of a run-time refusal.** `TestEveryFindingHasAVerdict` reads `cmd` and `internal`. Every `findings.Finding` literal with fields names its `Verdict`, unless its function is on an exact list that sets the verdict before returning. A finding made with `var` or `new` fails, and package-level values are read too. The build plan had `report.json` refuse a finding with no verdict; that was dropped, because it would lose a person's whole report over one missing word, while the guard and the known answers catch the same bug before a release.

### Verdict of each check

| Check | Finding | Verdict, blocker |
|---|---|---|
| Wrapped tools (gosec, gitleaks, served-secrets' gitleaks, checkov, bandit, trivy, ZAP, Nuclei, ffuf, Schemathesis) | all | `tool` |
| access-control | `cross-account-read` on a URL with an ID (told apart from A's request for an ID that does not exist) | `confirmed` |
| access-control | `cross-account-read` on a URL with no ID (no control; may be every account's answer) | `check-by-hand`, `no-control` |
| access-control | `b-only-read`; `no-login-read` (public pages name their author) | `check-by-hand`, `maybe-by-design` |
| access-control | `no-login-secret` (field names like a secret; values are not kept) | `check-by-hand`, `pattern-only` |
| access-control-write | high: A's read changed and stayed changed | `confirmed` |
| access-control-write | undetermined, or accepted with no change A can read | `check-by-hand`, `outcome-unseen` |
| access-control-write | `b-only-write` | `check-by-hand`, `maybe-by-design` |
| rate-limit | `rate-not-limited` (a catch-all page answers the same) | `check-by-hand`, `no-control` |
| rate-limit pages | `signup-not-limited`, `reset-not-limited` with the emails counted (G1: the requests reached the app), `code-limit-high` | `confirmed` |
| rate-limit pages | `reset-not-limited` with the messages not counted | `check-by-hand`, `outcome-unseen` |
| rate-limit pages | `code-not-limited` (nothing shows the codes reached the app's check) | `check-by-hand`, `no-control` |
| login, spray | `login-not-limited` (a right-password login first reached the login code), `spray-not-limited` | `confirmed` |
| backend-live | `supabase-table-readable` (the table may hold public data) | `check-by-hand`, `maybe-by-design` |
| backend-live, storage-write | other reads, file uploaded | `confirmed` |
| public-maps | `public-api-spec` (an API may be public on purpose) | `check-by-hand`, `maybe-by-design` |
| public-maps | source map served | `confirmed` |
| Supabase SQL | `supabase-policy-always-true` that lets through reads only (the message says such a table may be public) | `check-by-hand`, `maybe-by-design` |
| backend-rules, Supabase SQL and config, `.env`, weak passwords | other static rules evaluated in full | `confirmed` |

The finding messages are unchanged, including the sentence "This is a heuristic, not proof: compare both answers yourself" on a `confirmed` cross-account read with an ID. Rewording it changes what the report says about a high finding; it goes to the M2 milestone check's message review.

## Evidence

| Claim | Backed by |
|---|---|
| Every finding literal names its verdict or is on the exact list | `TestEveryFindingHasAVerdict`. Removing trivy's `Verdict` made it fail at `internal/trivy/trivy.go:121` (2026-12-08, local). |
| Verdict fields are valid only in the allowed combinations | `TestVerdictErr` |
| The verdict is not part of the fingerprint | `TestVerdictNotInFingerprint` |
| A merged finding keeps the strongest verdict with its own blocker | `TestDedupeKeepsStrongestVerdict` |
| Known answers catch a weaker, a stronger or an unlisted verdict, and a decided tool finding; they read each source's verdict, skip unstable findings and fall back to the base verdicts for an engine override | `TestCompareVerdicts`, `TestLoadRejectsVerdicts`, `TestVerdictsPerSource`, `TestVerdictsUnstableAndByEngine` |
| A read-only always-true Supabase policy is `check-by-hand`, a write one `confirmed` | `TestSupabaseRules` |
| No count line when nothing ran or nothing was found | `TestVerdictSentence` |
| Report output | The URL-check goldens (`cmd/siegekit/testdata/golden/urlcheck`) and the recorded tool goldens (`internal/runner/testdata/recorded`) gain only the new fields and the count line |
| The agents guide names every verdict and blocker | `TestAgentsGuideListsEveryField`, `TestAgentsGuideListsEveryBlocker` |
| The gate apps' own-check verdicts | Gate run [48006350097](https://github.com/Gobbuwu/SiegeKit/actions/runs/48006350097) on 911ad03 failed only on the missing verdicts (every failure line was "known answer is \"\""), with the same verdict for each finding on rootless Podman 5.7.0 and Docker, amd64 and arm64, cgroup v2. Its printed answers filled all 43 fixtures; psf/black's static checks, whose jobs had not finished, were filled from the code (dotenv-gitignore, weak-passwords and backend-rules always confirm). Gate run [48012696951](https://github.com/Gobbuwu/SiegeKit/actions/runs/48012696951) on e494865: all 128 jobs green, psf/black's included, so the verdicts filled from the code hold there |

## Consequences

- A person, and an AI assistant through `siegekit agents`, can tell at a glance which findings SiegeKit decided and which still need a person.
- Hand triage (DoD 2) can sample by verdict.
- A check that stops deciding what it decided before fails the gate.
- The next steps build on it:
  - refuted and inconclusive candidates kept and counted;
  - a re-check of tools' URL findings against a control, which can move a finding from `tool` to `confirmed` or to refuted.
- A new finding site must choose a verdict. The guard fails the build otherwise.

## Alternatives considered

- **No severity on `check-by-hand` findings, as the skill does.** Not chosen (Q2): it would change exit codes for CI users. It can be raised as its own decision.
- **Free-text blockers.** Not chosen (Q5): a fixed word list can be counted and tested, as gap causes are (ADR 0067).
- **Refusing to write a report with a missing verdict.** Dropped during the build (decision 7).
