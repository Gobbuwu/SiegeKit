# Standards mapping

How SiegeKit's planned checks map to four widely used lists. "Auto" means a planned plugin targets it; "Partial" means automated checks find some cases but a human review is still needed; "Manual" means not automated (see the [pre-deploy checklist](pre-deploy-checklist.md)). Checked 2026-11-18 against the sources listed at the end. On 2026-11-19 Semgrep was replaced by Opengrep (M2) in the plans, and this page was updated to match.

## OWASP Top 10 (2025)

| Item | Coverage | How |
| --- | --- | --- |
| A01 Broken Access Control | Partial | `access-control`: a browser recording replayed as a second account and with no login (M2.7a, [ADR 0035](adr/0035-access-control-replay.md)); `access-control-write`: its writes replayed the same way on local targets ([ADR 0049](adr/0049-write-replay.md)); `backend-live`: Supabase tables and Realtime Database paths readable with the project's public key (M2.7c, [ADR 0037](adr/0037-backend-live-check.md)); `storage-write`: Firebase and Supabase Storage buckets anyone can upload to, on local targets ([ADR 0058](adr/0058-storage-write-test.md)); see [coverage](coverage.md) for what it misses |
| A02 Security Misconfiguration | Auto | Checkov (IaC); ZAP, Nuclei (headers, CORS, exposed files); `setup-page` ([ADR 0105](adr/0105-porchlet-checks-and-engine-breaker.md)); `public-maps` (`public-api-spec`, [ADR 0046](adr/0046-public-api-maps.md)); `backend-rules` checks (ADR 0011); `mobsf` mobile static checks (`.apk`/`.aab`/`.ipa`: manifest, ATS, and configuration checks, [ADR 0116](adr/0116-mobile-mobsf-targets.md)) |
| A03 Software Supply Chain Failures | Auto | OSV-Scanner ([ADR 0098](adr/0098-osv-scanner-plugin.md): 15 offline OSV ecosystem databases covering OSV `MAL-*` malicious-package advisories alongside CVE/GHSA/ecosystem advisories), Grype, Trivy, Syft SBOM |
| A04 Cryptographic Failures | Partial | Opengrep weak-crypto rules; ZAP and Nuclei TLS and cookie checks; offline `hashcat` password hash audit (`CWE-521`, `CWE-916` for weak algorithms/low KDF work factors; [ADR 0117](adr/0117-hashcat-cpu-plugin.md)); `mobsf` mobile static checks (`.apk`/`.aab`/`.ipa`: weak cryptography, certificate, and binary protection checks, [ADR 0116](adr/0116-mobile-mobsf-targets.md)) |
| A05 Injection | Auto | Opengrep, Bandit, gosec; ZAP, Nuclei |
| A06 Insecure Design | Manual | Threat modelling and design review |
| A07 Authentication Failures | Partial | Login throttling, password spraying past a per-account lockout and second-factor code limits ([ADR 0055](adr/0055-rate-limit-pages.md)), default credentials ([ADR 0010](adr/0010-login-checks.md)); ZAP session checks |
| A08 Software or Data Integrity Failures | Partial | Opengrep (unsafe deserialization); SCA |
| A09 Security Logging and Alerting Failures | Manual | Checklist item 7 |
| A10 Mishandling of Exceptional Conditions | Auto | Schemathesis (error leakage, crashes); fuzzers (M3) |

## OWASP API Security Top 10 (2023)

| Item | Coverage | How |
| --- | --- | --- |
| API1 Broken Object Level Authorization | Partial | `access-control`, recorded requests replayed as a second account (ADR 0035); `access-control-write`, recorded writes, local targets (ADR 0049); `graphql`, recorded HAR GraphQL `query` operations replayed as C/B/no-login on local targets (ADR 0112); `websocket`, recorded HAR `_webSocketMessages` read calls (DDP, Socket.IO, JSON-RPC) replayed on local targets (ADR 0113) |
| API2 Broken Authentication | Partial | `access-control` and `access-control-write` with no login (ADR 0035, 0049), login throttling (ADR 0030), spraying and code limits (ADR 0055) |
| API3 Broken Object Property Level Authorization | Partial | Differential test compares returned fields; mass-assignment remains manual |
| API4 Unrestricted Resource Consumption | Partial | `rate-limit`: capped burst to one URL the user names, local targets (GET or POST, up to 50) and `--deployed` targets (GET only, up to 20; ADR 0011, 0036, 0108); `graphql`: bounded 20-alias and 10-array batching checks on local targets (ADR 0112); no load testing by design |
| API5 Broken Function Level Authorization | Partial | `access-control` with two accounts of different roles (ADR 0035; GET and HEAD only; writes with `access-control-write` on local targets, ADR 0049) |
| API6 Unrestricted Access to Sensitive Business Workflows | Partial | `access-control-write`: tests up to 10 recorded multi-step workflows on local targets with intermediate gate steps omitted (`workflow-step-skipped`, `CWE-841`, [ADR 0111](adr/0111-unrecorded-spec-writes-and-workflow-flows.md)); price tampering and unlinked flows stay manual |
| API7 Server Side Request Forgery | Auto | Opengrep; ZAP, Nuclei |
| API8 Security Misconfiguration | Auto | As A02 |
| API9 Improper Inventory Management | Partial | ffuf and Nuclei find undocumented and old endpoints; compared with the OpenAPI spec |
| API10 Unsafe Consumption of APIs | Partial | Opengrep rules on how third-party API responses are used |

## CWE Top 25 (2025)

| CWEs | Coverage | How |
| --- | --- | --- |
| 79 XSS, 89 SQL injection, 78/77 command injection, 94 code injection, 22 path traversal, 918 SSRF, 502 deserialization, 20 input validation | Auto | SAST (Opengrep, Bandit, gosec) and DAST (ZAP, Nuclei) |
| 352 CSRF | Auto | ZAP; `websocket` (`websocket-cross-origin`, `CWE-1385` Cross-Site WebSocket Hijacking on `Origin` validation, ADR 0113) |
| 434 Unrestricted file upload | Partial | Opengrep rules; ZAP upload checks where forms are found |
| 862, 863, 284, 639, 841 authorization; 306 missing authentication | Partial | Authorization differential test, unauthenticated route check, `setup-page` (`CWE-284`, `CWE-306`, `CWE-862`, [ADR 0105](adr/0105-porchlet-checks-and-engine-breaker.md)), and multi-step workflow step-skip check (ADR 0011, ADR 0111); `backend-live` for Supabase tables and Realtime Database paths (ADR 0037); `storage-write` for storage buckets anyone can upload to (ADR 0058) |
| 200 Sensitive information exposure | Auto | Secrets scanning in code and git history (M1), served content (M2), and container images via `trivy` + `gitleaks` (M3, [ADR 0115](adr/0115-container-image-targets.md)); `public-maps` (`public-api-spec` `CWE-200` and `public-source-map` `CWE-540`, [ADR 0046](adr/0046-public-api-maps.md)); `setup-page` ([ADR 0105](adr/0105-porchlet-checks-and-engine-breaker.md)); `graphql` open `__schema` introspection (M2, ADR 0112); ZAP |
| 770 No resource limits | Partial | `rate-limit` (`rate-not-limited`, ADR 0011, 0036); `graphql` (`graphql-batch-not-limited`, ADR 0112) |
| 799 Improper control of interaction frequency | Partial | `reset-limit` (`reset-not-limited`), `signup-limit` (`signup-not-limited`), local targets (ADR 0055) |
| 787, 416, 125, 120, 476, 121, 122 memory-safety bugs | Auto (fuzzing) | `go-fuzz`, `atheris` (libFuzzer), and `cargo-fuzz` (libFuzzer) via opt-in `--fuzz` (M3, [ADR 0114](adr/0114-fuzzing-plugins.md); `AFL++` excluded); only for code with a harness |

## OWASP Top 10 for LLM Applications (2025)

| Item | Coverage | How |
| --- | --- | --- |
| LLM01 Prompt Injection | Partial | `ai-endpoint` direct instruction-override composite canaries (`ai-prompt-injection`, `--ai-url`, `--ai-body`, local targets, [ADR 0118](adr/0118-ai-endpoint-check.md)); indirect prompt injection and multi-turn jailbreaks stay manual (`garak`/`promptfoo` excluded) |
| LLM02 Sensitive Information Disclosure | Partial | Masked credential/token disclosure in `ai-endpoint` probes (`ai-system-prompt-leak`, [ADR 0118](adr/0118-ai-endpoint-check.md)); AI keys in code and served scripts found by Gitleaks |
| LLM03 Supply Chain | Partial | SCA on AI libraries; model files not scanned |
| LLM04 Data and Model Poisoning | Manual | Not in scope |
| LLM05 Improper Output Handling | Auto | Static `opengrep` JS/TS rules for model output reaching eval, shell, SQL or HTML ([ADR 0100](adr/0100-opengrep-plugin.md)), plus live `ai-endpoint` `ai-unescaped-output` check ([ADR 0118](adr/0118-ai-endpoint-check.md)) |
| LLM06 Excessive Agency | Manual | Design review of what tools the model can call |
| LLM07 System Prompt Leakage | Partial | `ai-endpoint` baseline-filtered system-instruction disclosure probes (`ai-system-prompt-leak`, [ADR 0118](adr/0118-ai-endpoint-check.md)) |
| LLM08 Vector and Embedding Weaknesses | Manual | Not in scope |
| LLM09 Misinformation | Manual | Not in scope |
| LLM10 Unbounded Consumption | Partial | `rate-limit` on an AI endpoint the user names, if it answers without a login (ADR 0036) |

## Sources

- OWASP Top 10 2025 names: [Qualys summary](https://blog.qualys.com/qualys-insights/2026/06/15/what-changed-in-owasp-top-10-2025-and-recommendations-for-each-category) (official list at owasp.org/Top10/2025/ not fetched)
- [CWE Top 25 (2025), MITRE](https://cwe.mitre.org/top25/archive/2025/2025_cwe_top25.html)
- OWASP API Security Top 10 2023 names: [Veracode summary](https://www.veracode.com/blog/breaking-down-owasp-top-10-api-security-risks-2023-what-changed-2019/); no newer edition found
- OWASP Top 10 for LLM Applications 2025 names: [HackerOne summary](https://www.hackerone.com/blog/owasp-top-10-llms-2025-how-genai-risks-are-evolving)
