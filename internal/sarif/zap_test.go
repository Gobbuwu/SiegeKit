package sarif

import (
	"encoding/base64"
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/Gobbuwu/SiegeKit/internal/findings"
)

// TestZAPReplay: ZAP's request is kept on the findings SiegeKit re-checks,
// with the technique ZAP decided by (ADR 0091), in the shapes measured on
// 2026-12-09 (Juice Shop and Gitea through SiegeKit, ZAP 2.17.0) and the
// recorded real-ZAP fixture; other findings carry none.
func TestZAPReplay(t *testing.T) {
	login := "_csrf=abc&user_name=ZAP+AND+1%3D1+--+&password=ZAP"
	msg := func(s string) string { b, _ := json.Marshal(s); return string(b) }
	req := func(method, target, body string) string {
		b := `{}`
		if body != "" {
			b = `{"binary":"` + base64.StdEncoding.EncodeToString([]byte(body)) + `"}`
		}
		return `"webRequest":{"protocol":"HTTP","version":"1.1","target":"` + target + `","method":"` + method + `","headers":{"Cookie":"i_like_gitea=1","user-agent":""},"body":` + b + `}`
	}
	result := func(rule, text, attack, evidence, web string) string {
		r := `{"ruleId":"` + rule + `","level":"error","message":{"text":` + msg(text) + `},"locations":[{"physicalLocation":{"artifactLocation":{"uri":"http://app.test/x"},"region":{"startLine":1,"snippet":{"text":` + msg(evidence) + `}}},"properties":{"attack":` + msg(attack) + `}}]`
		if web != "" {
			r += "," + web
		}
		return r + "}"
	}
	pairText := "The page results were successfully manipulated using the boolean conditions [ZAP AND 1=1 -- ] and [ZAP AND 1=2 -- ]\nThe parameter value being modified was stripped from the HTML output for the purposes of the comparison."
	signUp := "The page results were successfully manipulated using the boolean conditions [zaproxy@example.com AND 1=1] and [zaproxy@example.com OR 1=1]\nData was NOT returned for the original parameter."
	results := []string{
		result("10104", "Check for differences in response based on fuzzed User Agent", "msnbot/1.1", "", req("GET", "http://app.test/assets", "")),
		result("40018", pairText, "ZAP AND 1=1 -- ", "", req("POST", "http://app.test/user/login", login)),
		result("40018", signUp, "zaproxy@example.com OR 1=1", "", req("POST", "http://app.test/user/sign_up", "email=zaproxy%40example.com+AND+1%3D1")),
		result("10058", "GET for POST", "", "GET http://app.test/user/login?x", req("GET", "http://app.test/user/login?x", "")),
		result("40018", "RDBMS [MySQL] likely", "'", "SQL syntax", ""),                                           // no request
		result("40024", "time based", "case randomblob(1000000000)", "", req("GET", "http://app.test/?q=1", "")), // decided by time
	}
	l, err := Read(strings.NewReader(`{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"ZAP"}},"results":[` + strings.Join(results, ",") + `]}]}`))
	if err != nil {
		t.Fatal(err)
	}
	fs, err := ToFindings(l, Options{Plugin: "zap-active", Family: "dast", Parser: "sarif-zap"})
	if err != nil {
		t.Fatal(err)
	}
	ua, pair, other := fs[0].Replay, fs[1].Replay, fs[2].Replay
	if ua == nil || ua.Technique != findings.UserAgent || ua.Attack != "msnbot/1.1" || ua.Method != "GET" || ua.URL != "http://app.test/assets" || ua.Header.Get("Cookie") != "i_like_gitea=1" {
		t.Errorf("10104: %+v", ua)
	}
	if pair == nil || pair.Technique != findings.ConditionPair || pair.Pair != [2]string{"ZAP AND 1=1 -- ", "ZAP AND 1=2 -- "} || string(pair.Body) != login {
		t.Errorf("boolean: %+v", pair)
	}
	if other == nil || other.Pair != [2]string{"zaproxy@example.com AND 1=1", "zaproxy@example.com OR 1=1"} {
		t.Errorf("sign-up: %+v", other)
	}
	for _, f := range fs[3:] {
		if f.Replay != nil {
			t.Errorf("%s re-checked: %+v", f.RuleID, f.Replay)
		}
	}
	// The real-ZAP fixture: every planted attack rule is re-checked by its
	// evidence.
	b, err := os.ReadFile("../runner/testdata/recorded/zap-active/zap.json")
	if err != nil {
		t.Fatal(err)
	}
	l, err = Read(strings.NewReader(string(b)))
	if err != nil {
		t.Fatal(err)
	}
	fs, err = ToFindings(l, Options{Plugin: "zap-active", Family: "dast", Parser: "sarif-zap"})
	if err != nil || len(fs) != 4 {
		t.Fatal(len(fs), err)
	}
	for _, f := range fs {
		if r := f.Replay; r == nil || r.Technique != findings.Evidence || r.Attack == "" || r.Evidence != f.Snippet || !strings.HasPrefix(r.URL, "http://app.test:") {
			t.Errorf("%s: %+v", f.RuleID, f.Replay)
		}
		// ZAP's own requests carry an empty User-Agent (its attacks copy
		// the request they start from), which SiegeKit's proxy labels
		// "SiegeKit/<version>". The User Agent Fuzzer's re-check sends
		// that same label as its control (ADR 0091).
		if ua, ok := f.Replay.Header["User-Agent"]; !ok || len(ua) != 1 || ua[0] != "" {
			t.Errorf("%s: ZAP's User-Agent %q", f.RuleID, ua)
		}
	}
}

// TestZAPReplayTemplateEval: ZAP 90035 (SSTI) render-test probes with two
// bounded numbers decode to findings.TemplateEval from
// Locations[0].Properties["attack"]; error polyglots and oversized/overflow
// numbers leave Replay nil so the finding stays the tool's claim.
func TestZAPReplayTemplateEval(t *testing.T) {
	msg := func(s string) string { b, _ := json.Marshal(s); return string(b) }
	web := `"webRequest":{"protocol":"HTTP","version":"1.1","target":"http://app.test/explore/repos?private=x","method":"GET","headers":{"user-agent":""},"body":{}}`
	res := func(attack string) string {
		return `{"ruleId":"90035","level":"error","message":{"text":"Server Side Template Injection"},"locations":[{"physicalLocation":{"artifactLocation":{"uri":"http://app.test/explore/repos"}},"properties":{"attack":` + msg(attack) + `}}],` + web + `}`
	}

	valid := []string{
		`zj{{print "2522" "3318"}}zj`,
		`zj{{12340|add:56780}}zj`,
		`zj{@math key="1234" method="multiply" operand="5678"/}zj`,
		`zj{{1234*5678}}zj`,
		`zj"${1234 * 5678}"zj`,
	}
	invalid := []string{
		`<%={{={@{#{${zj}}%>`,
		`zj{{9999999999*9999999999}}zj`,
		`zj{{1234567890|add:1}}zj`,
		`zj{{print "1234567890" "1"}}zj`,
		`zj{@math key="1234567890" method="multiply" operand="2"/}zj`,
		``,
	}

	var raw []string
	for _, atk := range append(append([]string{}, valid...), invalid...) {
		raw = append(raw, res(atk))
	}
	l, err := Read(strings.NewReader(`{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"ZAP"}},"results":[` + strings.Join(raw, ",") + `]}]}`))
	if err != nil {
		t.Fatal(err)
	}
	fs, err := ToFindings(l, Options{Plugin: "zap-active", Family: "dast", Parser: "sarif-zap"})
	if err != nil {
		t.Fatal(err)
	}
	if len(fs) != len(valid)+len(invalid) {
		t.Fatalf("got %d findings, want %d", len(fs), len(valid)+len(invalid))
	}
	for i, atk := range valid {
		r := fs[i].Replay
		if r == nil || r.Technique != findings.TemplateEval || r.Attack != atk || r.Method != "GET" || r.URL != "http://app.test/explore/repos?private=x" {
			t.Errorf("valid[%d] (%q): got Replay %+v", i, atk, r)
		}
	}
	for i, atk := range invalid {
		if r := fs[len(valid)+i].Replay; r != nil {
			t.Errorf("invalid[%d] (%q): expected Replay == nil, got %+v", i, atk, r)
		}
	}
}
