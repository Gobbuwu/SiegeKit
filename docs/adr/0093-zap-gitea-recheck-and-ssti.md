# 0093. Re-checking ZAP 90035 template probes and tolerating timing-sensitive refuted heuristics on Gitea

- Status: Accepted
- Date: 2026-12-09
- Amends: [0091](0091-recheck-tool-findings.md), [0039](0039-known-answers-and-engine-parity.md), [0038](0038-run-environment.md)
- Serves: DoD 2 (Known false positives closed, Root causes first), DoD 1.7

## Context

After PR #130 added `zap-gitea` (`zap-active` on Gitea 1.24.6, ADR 0091) and PR #131 merged, two intermittent CI failures occurred on `zap-gitea` across `ubuntu-24.04-arm` (`linux/arm64`, Podman 4.9.3 rootless and Docker 28.0.4 rootful, cgroup v2) and `ubuntu-latest` (`linux/amd64`, Podman 5.7.0 rootless and Docker 29.4.2 rootful, cgroup v2), all running pinned ZAP 2.17.0, Gitea 1.24.6, and Go 1.27.4:

1. **Alert-count drops (`10104` / `40018` missing from `refutedFindings`) on both Podman and Docker arm64**:
   - PR #131 run `48375269246` (job `148558355255`, Podman arm64): `9,077` requests, `61` refuted (vs 151–165 expected earlier), missing `10104 /user/login` and `40018`.
   - PR #131 run `48389838677` (job `148610488164`, Docker arm64): `9,198` requests, `96` refuted, missing `10104 /user/login`. (This disproved the earlier assumption in `docs/milestones/M2.md` that the drop happened on Podman arm64 alone.)
   - Phase A diagnostic runs on Draft PR #133 — `48422238134` (4 legs × 5 runs = 20 runs: `107–184` refuted) and `48425637122` (30+ runs) — captured compiled ZAP 2.17.0 bytecode (`zap-classes.txt`), Gitea HTTP responses (`gitea-responses.txt`), Gitea access logs (`gitea.log`), raw pre-recheck `zap.json`, `zap-stdout.log`, `zap-stderr.log`, and `egress-requests.log`:
     - Job `148738550352` (Podman arm64, `iter-2`, `116` refuted) failed `10104 /explore/users is not among the refuted findings`. Raw `zap.json` confirmed `0` `10104` alerts on `/explore/users` (vs `12` in `iter-1`), and `gitea.log` showed the cold spider baseline `getBaseMsg()` rendered `/explore/users` in `1.4ms` (`Page: 1ms`) while all 12 warm User-Agent probes also rendered in `1.4–1.7ms` (`Page: 1ms`), yielding byte-identical HTML.
     - Job `148738550379` (Docker arm64, `iter-1`, `84` refuted) failed `10104 /user/login is not among the refuted findings` (`10104 /user/login` fired 9/10; `/explore/organizations` 8/10; `40018 /user/login` 7/10; `/user/forgot_password` 1/10) and `iter-2`/`iter-6` missed `10104 /explore/organizations`.
     - Job `148738550012` (Docker amd64) spanned `143–189` refuted.
   - Across all 50 Phase A diagnostic runs, ZAP ran 100% to completion (`activeScan` exit 0 in ~1m40s, 134 spider URLs, `8,613–8,721` egress requests, 0 timeouts or silent drops).
   - **Bytecode and HTTP proof**: `UserAgentScanRule.java` sends 12 alternate `User-Agent` probes per URL and raises `10104` only when `statusCode != baseStatus || baseMsg.getResponseBody().hashCode() != newMsg.getResponseBody().hashCode()`. Gitea 1.24.6's shared `footer.tmpl` embeds integer-millisecond timings (`Page: <strong>Nms</strong>` and `Template: <strong>Mms</strong>`) on every HTML page (plus `_csrf` rotation when unauthenticated without a reused cookie). On arm64, warm requests cluster tightly inside one `[1ms, 2ms)` bucket, so when the baseline also lands in `1ms`, all 12 probes hash identically and ZAP raises `0` `10104` alerts. `knownanswers.Check.RefutedFindings` assumes deterministic generation on every run (valid for Juice Shop's `10104 /assets` 301 redirect), not timing-sensitive heuristics across shared HTML footers.

2. **Intermittent HIGH `90035` (Server Side Template Injection) false positive on `/explore/repos`**:
   - PR #131 run `48370808855` (job `148542213680`, Podman arm64): `9,518` requests, `151` refuted, plus an unexpected HIGH `90035` on `GET /explore/repos?...&private=zj{{print "2522" "3318"}}zj...`.
   - **Bytecode and HTTP proof**: `SstiScanRule.java`, `GoTemplateFormat.java`, and `TemplateFormat.java` (`zap-classes.txt`) pick random `n1, n2 ∈ [1111, 9900]` (`RAND.nextInt(8790) + 1111`), send `zj{{print "<n1>" "<n2>"}}zj` (or arithmetic `n1*n2` / Django `n10|add:n20`), and check `contains(expected) && matches("(?s).*zj.*" + expected + ".*zj.*")` against response body + headers, provided `engineSpecificCheck` passes (the matched `zj...zj` span does not contain `attack.replaceAll("[^A-Za-z0-9]+", "")`, e.g., `"zjprint25223318zj"`).
   - Gitea reflects the full URL double-URL-encoded in the navbar `"Sign In"` `redirect_to` `href` (`%2522` for `%22`): `href="/user/login?redirect_to=%2fexplore%2frepos%3f...%26private%3dzj%257B%257Bprint%2b%25222522%2522%2b%25223318%2522%7D%7Dzj..."` (`gitea-responses.txt`; note that the `curl` capture sent literal `}}` yielding `%7D%7D` in `redirect_to`, whereas ZAP sends `%7B%7B...%7D%7D` yielding `%257B%257B...%257D%257D` in `redirect_to`, and in both cases Gitea double-encodes `"` as `%2522`).
   - Whenever `n1 == 2522` (`1/8790` per probe; Phase A `egress-requests.log` observed ~22 `GoTemplateFormat` probes per scan, ~0.25% per scan across `/explore/repos`, `/explore/users`, and `/explore/organizations`), `%2522` immediately preceding `n2` (`3318`) literally forms `%25223318`, matching `25223318` inside `zj...zj` while URL-encoding removes `zjprint25223318zj`.
   - `internal/sarif/zap.go` did not map `90035` into `findings.Replay`, and `internal/recheck/recheck.go` had no template-evaluation technique (`evidence` cannot handle `90035` because `SstiScanRule` leaves SARIF `evidence` empty and `%2522` collisions repeat identically under the original numbers).

## Decision

1. **Systemic `90035` (`TemplateEval`) re-check (`internal/findings`, `internal/sarif`, `internal/recheck`, `docs/threat-model.md`)**:
   - Add `TemplateEval Technique = "template-eval"` to `internal/findings/replay.go` reusing existing `Replay` fields (`Method`, `URL`, `Header`, `Body`, `Attack`).
   - In `internal/sarif/zap.go`, map `sstiRule = "90035"` when `Locations[0].Properties["attack"]` parses as one of ZAP 2.17.0's `zj...zj` two-number render probes in priority order — Go template (`zj.*?\{\{print "(\d+)" "(\d+)"\}\}.*?zj` -> concat), Django (`zj.*?\{\{(\d+)\|add:(\d+)\}\}.*?zj` -> add), Dust (`zj.*?\{@math key="(\d+)" method="multiply" operand="(\d+)"/\}.*?zj` -> multiply), then generic `*` (`zj.*?(\d+)\s*\*\s*(\d+).*?zj` -> multiply) — with digit tokens bounded to `1..9` digits and validated via `strconv.ParseInt` (fuzz-safe for `FuzzSARIF`). Error-based polyglots without two-number expressions return `nil` and stay `verdict: tool`.
   - In `internal/recheck/recheck.go`, `templateEval` checks `placed(rp, path, rp.Attack)`, preserves `rp.Header.Get("User-Agent")`, and sends two independent witness pairs chosen from non-hex-colliding 4-digit, 4-candidate pools (`["7319", "8647", "9157", "4783"]` / `["8647", "7319", "9157", "4783"]` and `["6143", "9421", "5839", "4397"]` / `["9421", "6143", "5839", "4397"]`, avoiding `origA` and `origB`, preserving trailing `"0"` scale for Django `|add:`), encoded through `enc` and swapped via `swap` (with `encoders` in `internal/recheck/recheck.go` supporting Java `URLEncoder`'s unescaped `*` alongside Go `url.QueryEscape`'s `%2A`).
   - `answerText` builds `body + "\n" + headers` (sorted `k: v` lines, matching `SstiScanRule`). `evalMatched` strips `stripNonAlnum(attack)` from a copy of `text` before matching `(?s)zj.*?(?:<e1>|<e2>|...).*?zj` against plain decimal and US (`,`) / DE (`.`) thousands-formatted expectations:
     - Neither witness matches: `refuted` (`report.RefutedNoEffect`).
     - Both witnesses match: send `control(old)`; if neither witness expectation matches the control answer, `confirmed` (ADR 0093); otherwise `keep` (`verdict: tool`).
     - Mixed witnesses or `errkind.ServerError` (`a.o == errkind.ServerError`) or transport failure: `keep` (`verdict: tool`).
   - All messages use `report.URLGapPath(path)` only (never `rp.URL`, preserving T9). Update `docs/threat-model.md` row `T37` for `90035`'s `2` to `3` requests within `MaxGroups = 50`.

2. **Systemic timing-sensitive refuted model (`internal/knownanswers`, `testdata/known-answers/gitea-url.json`)**:
   - Extend `knownanswers.Check` with `UnstableRefuted []string` (`json:"unstableRefuted,omitempty"`) and `MinRefuted int` (`json:"minRefuted,omitempty"`).
   - `validate()` enforces: `MinRefuted >= 0`; `Refuted != nil => MinRefuted <= *Refuted`; `len(UnstableRefuted) > 0 => Why != ""`; `Count > 0` allowed alongside `UnstableRefuted`; each `UnstableRefuted` key has valid `"rule path"` form, no duplicates, and no overlap with `RefutedFindings`, `Findings`, or `Unstable`; `Skipped` forbids `UnstableRefuted` and `MinRefuted`.
   - `Compare()` inherits `UnstableRefuted` and `MinRefuted` under `ByEngine`, fails if any `UnstableRefuted` key leaks into `got.Findings` (`"is a finding again, known answer is unstable-refuted (ADR 0093)"`), does not fail if absent from `got.RefutedFindings`, fails if `MinRefuted > 0 && got.Refuted < want.MinRefuted`, and records an informational `res.Unstable` notice when `len(want.UnstableRefuted) > 0`. Deterministic `RefutedFindings` (such as Juice Shop `10104 /assets`) remains unchanged.
   - `AnswerFrom()` preserves `prev.UnstableRefuted` and `prev.MinRefuted`, strips `UnstableRefuted` entries from `RefutedFindings` (preserving `TestAnswerFromRoundTrip`), and clears both on `Skipped`.
   - Update `testdata/known-answers/gitea-url.json` to keep `status: "ran"`, `match: "exact"`, `findings: ["10058 /user/login"]`, `count: 1`, and `minRequests: 8221`; move the 8 timing-sensitive Gitea HTML rules (`10104 /`, `10104 /explore`, `10104 /explore/organizations`, `10104 /explore/repos`, `10104 /explore/users`, `10104 /user/login`, `10104 /user/sign_up`, `40018 /user/login`) into `unstableRefuted`; set `minRefuted: 30` (below the lowest observed `61` across 52+ runs spanning `61–189`); and strip all `TEMP-PHASE-A` diagnostic code from PR #133 (`internal/egress/egress.go`, `internal/runner/url.go`, `plugins/zap-active/plugin.json`, `.github/workflows/gate.yml`).

## Evidence

| Claim | Backed by |
|---|---|
| `10104` / `40018` drop occurs on both Podman and Docker arm64 due to `UserAgentScanRule` body-hash equality inside Gitea `footer.tmpl` `Page: Nms` timing buckets | PR #131 runs `48375269246` (`148558355255`, podman arm64, `61` refuted) and `48389838677` (`148610488164`, docker arm64, `96` refuted); Phase A runs `48422238134` (20 runs, `107–184` refuted) and `48425637122` (`148738550352` podman arm64 `iter-2` `1.4ms` baseline / `1.4–1.7ms` probes -> `0` `10104` on `/explore/users`; `148738550379` docker arm64 `iter-1` `84` refuted missing `10104 /user/login`; `148738550012` docker amd64 `143–189` refuted) |
| `90035` false positive on `/explore/repos` is caused by `%2522` double-URL-encoding in Gitea's `Sign In` `redirect_to` colliding when `n1 == 2522` | PR #131 run `48370808855` (`148542213680`, podman arm64, `151` refuted + HIGH `90035`); Phase A `zap-classes.txt` (`SstiScanRule`, `GoTemplateFormat`, `TemplateFormat`), `gitea-responses.txt`, and `egress-requests.log` |
| `90035` `TemplateEval` SARIF decoding and re-check logic handle `%25223318` collisions, static collisions, sanitized-echo + real SSTI, Go/Django/Dust/`*` formats, `control(old)`, error polyglots, 5xx, mixed results, and `URLGapPath` redaction | Local Go 1.27.4 TDD unit and fuzz tests (`TestZAPReplayTemplateEval`, `FuzzSARIF`, `TestTemplateEval` including `witness_pool_exhaustion` and `java_URLEncoder_literal_asterisk`, `TestOneOutcomeRule`, `TestRunURLRecheck`, `TestHideEveryField`) |
| `UnstableRefuted` and `MinRefuted` validation, `ByEngine` inheritance, `Compare` behavior, and `AnswerFrom` round-trip preserve deterministic `RefutedFindings` while tolerating timing-sensitive Gitea heuristics | Local Go 1.27.4 TDD unit tests (`TestValidateUnstableRefutedAndMinRefuted`, `TestCompareUnstableRefutedAndMinRefuted`, `TestAnswerFromUnstableRefutedAndMinRefuted`, `TestFixtureFiles`) |
| Final CI `Test (x4)`, `DCO sign-off`, and `gate.yml` (`zap-gitea` across all 4 legs) | PR `#133` (`b5acb37`): CI run [`48434948754`](https://github.com/Gobbuwu/SiegeKit/actions/runs/48434948754) (success), DCO run [`48434948755`](https://github.com/Gobbuwu/SiegeKit/actions/runs/48434948755) (success), Real-repo gate run [`48434948775`](https://github.com/Gobbuwu/SiegeKit/actions/runs/48434948775) (success, including `zap-gitea` across all 4 legs) |

## Consequences

- `90035` template-evaluation false positives (including Gitea's `%2522` double-encoding collisions) are refuted locally in 2 requests (`RefutedNoEffect`) while real template evaluations are confirmed in 3 requests against `control(old)`, without exempting any rule or URL. Error-based `90035` polyglots without two-number expressions remain `verdict: tool`.
- `zap-gitea` keeps strict exact matching on `findings: ["10058 /user/login"]` (`count: 1`, `minRequests: 8221`), blocks any regression of the 8 timing-sensitive heuristics back into `findings`, and enforces `minRefuted: 30` so complete runs continue exercising re-check refutation, while deterministic `refutedFindings` (such as Juice Shop `10104 /assets`) remain strictly required.
- Temporary Phase A diagnostic hooks and repeat loops are removed from production and workflow files.

## Alternatives considered

### Issue 1 (`10104` / `40018` drop & `refutedFindings`)

- **Option A (Rejected — single-URL removal from `refutedFindings`)**: Removing `/user/login` and `/explore/users` individually is whack-a-mole because every Gitea HTML page renders `footer.tmpl` (`Page: Nms`), so `/explore/organizations`, `/explore/repos`, `/`, and `/user/sign_up` fail the same way depending on millisecond bucket alignment.
- **Option B (Rejected — modifying Gitea templates or injecting timing jitter via proxy)**: Altering Gitea's `footer.tmpl` or injecting artificial timing variance masks real target behavior on unmodified pinned Gitea 1.24.6.
- **Option C (Chosen — `UnstableRefuted` + `MinRefuted` in `knownanswers`)**: Models timing-sensitive refuted heuristics symmetrically with `Unstable` and `MinRequests`, keeps strict `findings` and `minRefuted` guards, and leaves deterministic `refutedFindings` intact.

### Issue 2 (`90035` SSTI false positive)

- **Option A (Rejected — global `90035` suppression or Gitea/`2522` exemption)**: Violates ADR 0043 and ADR 0091 and hides genuine SSTI vulnerabilities.
- **Option B (Rejected — reusing the `evidence` technique in `recheck`)**: `SstiScanRule` leaves SARIF `evidence` empty, and replaying the original numbers reproduces static or `%2522` collisions identically; `evidence` also cannot confirm by changing the evaluated witness numbers.
- **Option C (Chosen — `TemplateEval` re-check with independent non-hex-colliding witnesses)**: Proves or refutes template evaluation directly using independent witness numbers and `control(old)`, covering all 14 `SstiScanRule` render-test formats.
