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
