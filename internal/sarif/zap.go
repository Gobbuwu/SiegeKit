package sarif

import (
	"encoding/base64"
	"net/http"
	"regexp"
	"slices"
	"strings"

	"github.com/Gobbuwu/SiegeKit/internal/findings"
)

// WebRequest is the request ZAP's SARIF report gives for a result: the one
// whose answer raised the alert (ADR 0091).
type WebRequest struct {
	Target  string            `json:"target"`
	Method  string            `json:"method"`
	Headers map[string]string `json:"headers"`
	Body    struct {
		Text   string `json:"text"`
		Binary string `json:"binary"` // base64
	} `json:"body"`
}

// ZAP rules SiegeKit re-checks (ADR 0091).
const (
	// userAgentRule is ZAP's User Agent Fuzzer: the answer differed for
	// another User-Agent.
	userAgentRule = "10104"
)

// evidenceRules are ZAP's attack rules whose evidence is text in the
// answer to the attack: SQL injection (error messages), reflected
// cross-site scripting, path traversal, remote file inclusion, server-side
// include, code and command injection, XML external entity, XPath
// injection (ADR 0091). A rule that decides by time or by a callback is
// not here: its evidence is not text a second request can show. Nor is
// persistent cross-site scripting (40014): what an earlier attack stored
// is shown to the control too, so the control would refute a real one.
var evidenceRules = []string{"40018", "40012", "6", "7", "40009", "90019", "90020", "90021", "90023"}

// reConditionPair is the first line of ZAP's boolean SQL injection message
// (SqlInjectionScanRule): the two values whose answers differed.
var reConditionPair = regexp.MustCompile(`^The page results were successfully manipulated using the boolean conditions \[(.*)\] and \[(.*)\]\s*$`)

// zapReplay types how ZAP decided the result and keeps the request it
// sent, or returns nil when SiegeKit cannot re-check it (ADR 0091).
func zapReplay(res Result, ruleID, evidence string) *findings.Replay {
	wr := res.WebRequest
	if wr == nil || wr.Target == "" || wr.Method == "" || ruleID != userAgentRule && !slices.Contains(evidenceRules, ruleID) {
		return nil
	}
	r := &findings.Replay{Method: strings.ToUpper(wr.Method), URL: wr.Target, Header: http.Header{}, Evidence: evidence}
	for k, v := range wr.Headers {
		r.Header.Set(k, v)
	}
	switch {
	case wr.Body.Binary != "":
		b, err := base64.StdEncoding.DecodeString(wr.Body.Binary)
		if err != nil {
			return nil
		}
		r.Body = b
	case wr.Body.Text != "":
		r.Body = []byte(wr.Body.Text)
	}
	if len(res.Locations) > 0 {
		r.Attack, _ = res.Locations[0].Properties["attack"].(string)
	}
	first, _, _ := strings.Cut(res.Message.Text, "\n")
	m := reConditionPair.FindStringSubmatch(first)
	switch {
	case ruleID == userAgentRule && r.Attack != "":
		r.Technique = findings.UserAgent
	case ruleID != userAgentRule && m != nil:
		if m[1] == "" || m[2] == "" || m[1] == m[2] {
			return nil
		}
		r.Technique, r.Pair = findings.ConditionPair, [2]string{m[1], m[2]}
	case ruleID != userAgentRule && r.Attack != "" && evidence != "":
		r.Technique = findings.Evidence
	default:
		return nil
	}
	return r
}
