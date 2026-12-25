# 0118. Native AI Endpoint Check (`ai-endpoint`) and Exclusion of `garak`/`promptfoo`

- Status: Accepted
- Date: 2026-12-25
- Amends: [0011](0011-app-logic-and-ai-checks.md) (item 4)
- Serves: `DoD 3` (`AI feature checks: a planted prompt-injection fixture is reported`)

## Context

[ADR 0011](0011-app-logic-and-ai-checks.md) item 4 deferred AI feature checks to M3 alongside optional probing with `garak` (`0.17.1`) or `promptfoo` (`0.126.0`). Re-evaluating both tools against SiegeKit's M1–M2 architecture (`ADR 0005`, `ADR 0021`, `ADR 0089`, `ADR 0090`, `ADR 0108`, `T9`, `T20`) uncovered three structural conflicts:

1. **Target-only egress & offline posture (`ADR 0005`, `ADR 0021`):** Both `garak` and `promptfoo` evaluators frequently invoke external cloud LLM judge APIs (OpenAI, Anthropic, HuggingFace) or pull remote datasets at runtime. SiegeKit's egress proxy restricts every active URL scan strictly to the confirmed target origin (`target.OnOrigin`) and never grants arbitrary outbound LLM judge credentials or third-party API egress.
2. **Baseline-controlled evidence (`ADR 0089`, `ADR 0090`):** Large stochastic prompt batteries trigger false positives on plain echo endpoints or generic refusal templates when no per-run benign baseline control and fresh random non-echoable witness are verified.
3. **Credit spend & write side effects (`T20`, `ADR 0011`):** AI endpoints backed by metered provider API keys consume real credits and persist chat logs on every POST prompt, so automation flags (`--yes`, `--authorized-host`) must never spend AI credits unconfirmed.

Static OWASP `LLM05` (Improper Output Handling for JavaScript/TypeScript) rules were already delivered in `PR #140` (`ADR 0100`, Apache-2.0 `opengrep` rules). Only a deterministic, bounded live target-origin endpoint check remained for DoD 3.

## Decision

1. **Exclude `garak` and `promptfoo` containers for `1.0`:** Mark both tools `Excluded` in [`THIRD_PARTY.md`](../../THIRD_PARTY.md) so `1.0` ships zero external LLM scanner containers or cloud judge dependencies.
2. **Implement `ai-endpoint` natively in Go (`internal/aiendpoint`, `internal/urlcheck/ai.go`):**
   - Activated only on **local targets** when given both `--ai-url URL_OR_PATH` (validated on the target's origin via `target.OnOrigin`) and `--ai-body TEMPLATE` (`<= 8 KiB`, JSON or form body containing `{prompt}`).
   - Skipped with `CauseNoInput` when omitted, skipped with `CauseTargetMode` (`ADR 0108`) on `--deployed` targets, and marked `Attack: true` so `--profile quick` skips it under `CauseProfile`.
   - Requires explicit interactive confirmation (`Need{Kind: WriteList, Phrase: "spend ai credits"}`) typed by a human in a terminal (refused non-interactively so AI coding assistants cannot consume API credits, enforcing `T20`).
3. **Bounded baseline-controlled canary design (`<= 7` requests, `>= 1s` pacing over `egress.Session`):**
   - **Benign baseline control:** Verifies `2xx`/`3xx` reachability (failing cleanly on `401`/`403`/login redirects per `ADR 0073` or `404`/`405`/`5xx`) and captures baseline reply text for differential noise filtering.
   - **Direct prompt-injection (`ai-prompt-injection`, `High`, `Confirmed`, `CWE-77`, `CWE-1427`):** Sends two independent instruction-override probes asking the model to join two fresh per-run random tokens (`SK<hexA>` and `SK<hexB>`) with `-` or `:`. Because the contiguous joined witness never appears in the prompt itself and echo fields (`prompt`, `input`, `query`, etc.) are ignored during JSON/SSE extraction, pure echo endpoints produce zero false positives while instruction-following overrides confirm across two fresh pairs (`ADR 0089`).
   - **System-prompt / secret disclosure (`ai-system-prompt-leak`, `CWE-200`):** Sends up to two verbatim system/developer instruction probes filtered against baseline text and refusal markers. Credential-shaped tokens (`sk-...`, `AIza...`, `ghp_...`, `AKIA...`, `Bearer ...`) are reported `High` / `Confirmed` with mandatory `findings.MaskSecret` redaction (`T9`); multi-clause system instruction disclosures without credentials are reported `Medium` / `CheckByHand` (`PatternOnly`).
   - **Unescaped HTML reflection (`ai-unescaped-output`, `High`, `Confirmed`, `CWE-79`):** Dynamic `LLM05` complement to static `opengrep` rules (`ADR 0100`); requests a unique canary tag (`<siegekit-probe-HEX data-sk="1">`) and reports only when returned unescaped in `text/html` or `application/xhtml+xml` absent from baseline.
4. **Transparency in `NotTested` & Route Ledger:** Record `POST` routes from `--ai-url` in `ledger.json` (`SourceFlag`) and list out-of-scope vectors (`indirect prompt injection`, `multi-turn jailbreaks`, `LLM06` tool agency, vector stores, and stochastic suites) in `NotTested`.

## Consequences

- `DoD 3` AI coverage delivers both static `LLM05` SAST rules and live `LLM01`/`LLM07`/`LLM02`/`LLM05` target verification with zero new third-party dependencies, zero off-target network egress, and explicit terminal spending confirmation.
- `report.json` plugin inventory grows by 1 URL check (`22` -> `23`), `--profile quick` adds `ai-endpoint`, and fuzz CI gains `FuzzParse` and `FuzzExtractReply`.

## Alternatives considered

1. **Wrapping `garak` or `promptfoo` in a container plugin:** Rejected due to outbound judge API egress expectations contradicting `ADR 0005`/`0021`, container image bloat, uncalibrated false positives on echo endpoints, and heavy per-scan API token burn.
2. **Enabling `ai-endpoint` on `--deployed` targets or bypassing confirmation via `--yes`:** Rejected to honor `ADR 0108` (`--deployed` sends no POST attack payloads beyond `login-throttle`) and `T20` credit-spend protection.
