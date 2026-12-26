# Glossary

Terms SiegeKit's code and decisions use with one meaning. Decisions are in [docs/adr](docs/adr/).

- **Request outcome**: what one request to the target came to (`errkind.Outcome`, decided only by
  `errkind.OutcomeOf`): answered, server error, try again, too large, no answer by kind, or the tool
  gave up (ADR 0076).
- **Check finish**: the facts about how one check ended (`report.Finish`): unavailable or ran, stops,
  gaps, failed requests, dropped findings, problems and notes. A check's report line, `Reason`
  included, is made only from these facts (ADR 0075, ADR 0077).
- **URL check**: a check SiegeKit runs itself against a URL target, not a tool plugin (login-throttle,
  access-control and the others in `internal/urlcheck`). Each declares when it cannot run, its plan
  line, the confirmations it needs and its host-watch variant (ADR 0078).
- **Target session**: the transport one URL check holds against one host (`egress.Session`): requests
  through `egress.SendHeader` (ReadOnly, extra headers, body cap, host watch), pacing and the clock,
  and each request's outcome. Judgements such as the limit and login-wall rules stay with the check
  (ADR 0082).
- **Verdict**: who stands behind a finding (`findings.Verdict`, [ADR 0089](docs/adr/0089-typed-verdicts.md)):
  `confirmed` (SiegeKit's own check decided it on complete evidence, or a re-check confirmed a
  wrapped tool's finding against a control), `tool` (a wrapped tool's claim that SiegeKit did not
  confirm or refute), or `check-by-hand` (SiegeKit saw a sign it could not decide; carries a fixed
  `blocker` and a manual `step`). Merging keeps the strongest verdict (`confirmed` over
  `check-by-hand` over `tool`).
- **Refuted vs inconclusive**: the two dispositions of a candidate that a check tested further and
  did not report (`report.Finish`, [ADR 0090](docs/adr/0090-refuted-candidates-kept.md),
  [ADR 0091](docs/adr/0091-recheck-tool-findings.md)): `refuted` entries were ruled out by
  SiegeKit's evidence with a typed `cause` (`other-data`, `block-page`, `refused-by-read`,
  `method-ignored`, `same-as-control`, `no-effect`) and keep their `fingerprint` so run comparisons
  list them as refuted rather than fixed; `inconclusive` entries proved nothing either way and carry
  a finding `blocker` (`no-control`, `outcome-unseen`, `maybe-by-design`, `pattern-only`) for human
  review.
- **Gap vs stop**: the two ways a check can leave work undone (`report.Finish`,
  [ADR 0067](docs/adr/0067-checks-finish-or-say-so.md), [ADR 0087](docs/adr/0087-url-check-caps-are-gaps.md),
  [ADR 0102](docs/adr/0102-tool-completeness-signals.md)): a `gap` names a specific file, path,
  rule, or operation a check could not inspect (`too-large`, `too-deep`, `not-parsed`, `over-limit`,
  `no-answer`, `binary`, `symlink`, `object-gone`, `not-run`) without failing the run unless
  `--require-complete` is given; a `stop` (`time-limit`, `memory-kill`, `process-limit`, `killed`,
  `output-limit`, `counters-unread`, `target-stopped`, `file-limit`, `tool-limit`, `host-blocked`)
  means the check was cut short partway through, failing the check (exit code `4` unless findings
  set `3`) while keeping valid findings collected before the stop.
- **Completeness**: whether a check that ran accounted for everything it was given
  (`report.CompletenessValues`, [ADR 0067](docs/adr/0067-checks-finish-or-say-so.md),
  [ADR 0102](docs/adr/0102-tool-completeness-signals.md)): `complete` (compared input against
  checked work with zero gaps), `gaps` (named one or more `gaps`), or `not-proven` (the wrapped
  tool provides no complete count of what it inspected).
- **Target mode**: how URL targets are authorized and bounded (`target.Mode`,
  [ADR 0005](docs/adr/0005-target-authorization.md),
  [ADR 0108](docs/adr/0108-m2-10-rates-deployed-and-dropped-scanners.md)): `local` (loopback or
  confirmed private network addresses; `100 req/s` default limit, allows local-only attack and write checks
  after confirmation) vs `--deployed` (public or non-local hosts after host confirmation and proof
  of control; `10 req/s` limit, `MaxServerErrors: 10`, egress proxy restricted to `GET`/`HEAD`,
  destructive checks permanently skipped, allowing only opt-in `GET` `rate-limit` and HTTPS
  `login-throttle` up to `20` attempts after typing `lock test account`).
- **Host watch**: the per-run start-page detector (`egress.Watch`,
  [ADR 0071](docs/adr/0071-host-block-detector.md), [ADR 0078](docs/adr/0078-url-checks-module.md))
  that checks whether a host stopped serving the app and began returning a block or challenge page
  (using `BeforeOnly`, `StartPage`, or `WholeRun` watches and 10-in-a-row repeated answer shapes
  against the run's initial start page), stopping affected checks with `host-blocked` and dropping
  findings read from the block page as `refuted` (`block-page`).
- **Route coverage ledger**: the per-route HTTP disposition file written beside `report.json` on
  every URL scan (`ledger.json`, [ADR 0094](docs/adr/0094-per-route-ledger.md)), keyed by
  `(method, canonical path)` across `--har`, OpenAPI, `--source` server code, flags, start-page links, and
  tool results, recording each route's `sources` and per-check status (`finding`, `inconclusive`,
  `refuted`, `tested`, or `untested` with typed causes), capped at `2,000` serialized routes with
  sanitized paths and no query parameters or secrets.
- **Known answer**: a pinned fixture regression expectation (`internal/knownanswers`,
  [ADR 0039](docs/adr/0039-known-answers-and-engine-parity.md),
  [ADR 0089](docs/adr/0089-typed-verdicts.md),
  [ADR 0090](docs/adr/0090-refuted-candidates-kept.md),
  [ADR 0093](docs/adr/0093-zap-gitea-recheck-and-ssti.md)) asserting required `exact` or
  `includes` findings, `verdicts`, `refuted`/`inconclusive` counts, `unstableRefuted`/`minRefuted`,
  and `minRequests` per check across container engines and architectures in the `Real-repo gate`.
- **Relay**: SiegeKit's pinned Alpine `3.24.4` rootfs and in-container socket forwarders
  (`RelayImage`, `internal/relay`, `siegekit-waiter --relay`, [ADR 0021](docs/adr/0021-built-in-relay.md),
  [ADR 0107](docs/adr/0107-supply-chain-update-egress-and-signatures.md)): `RelayImage` provides the
  minimal Alpine rootfs both for host-downloaded binary plugins (`ffuf`, `opengrep`,
  `opengrep-community`) and for active-URL relay containers. For active URL scans on Linux,
  `StartRelay` launches a dedicated `--network none` relay container running SiegeKit's own static
  `internal-relay` subcommand (`127.0.0.1:8080` to a bind-mounted Unix socket, up to `1,024`
  concurrent connections), and the tool container joins it via `--network container:<relay>`
  instead of attaching to the host network. Separately, for Linux `siegekit update` containers
  constrained by `allowedHosts`, `siegekit-waiter --relay` runs `relay.Serve` inside the `--network
  none` update container to forward `127.0.0.1:8080` over a bind-mounted Unix socket to SiegeKit's
  host-side HTTPS allowlist proxy.
