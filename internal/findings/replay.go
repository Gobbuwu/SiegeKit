package findings

import "net/http"

// Technique is how a wrapped tool decided a URL finding, typed when its
// report is read, which says how SiegeKit can re-check it (ADR 0091).
type Technique string

// Techniques SiegeKit re-checks; any other finding stays the tool's claim.
const (
	// UserAgent: the answer differed when only the User-Agent changed
	// (ZAP 10104).
	UserAgent Technique = "user-agent"
	// ConditionPair: the answers to two values of one shape that differ in
	// a condition, such as SQL's AND 1=1 and AND 1=2, differed (ZAP's
	// boolean SQL injection).
	ConditionPair Technique = "condition-pair"
	// Evidence: the answer to the attack held a text, the evidence, that
	// shows the weakness, such as a database error or the attack
	// reflected in a page.
	Evidence Technique = "evidence"
	// TemplateEval: a template expression evaluated its inputs into the
	// answer (ZAP 90035, ADR 0093).
	TemplateEval Technique = "template-eval"
)

// Replay is what a wrapped tool sent for a URL finding, kept so SiegeKit
// can send it again (ADR 0091). It is never saved: its headers can hold a
// session. The runner clears it once the re-check is done.
type Replay struct {
	Technique Technique
	Method    string
	URL       string
	Header    http.Header
	Body      []byte
	// Attack is the value the tool sent; Evidence what it saw in the
	// answer (Evidence technique).
	Attack   string
	Evidence string
	// Pair is the two values the tool compared (ConditionPair).
	Pair [2]string
}
