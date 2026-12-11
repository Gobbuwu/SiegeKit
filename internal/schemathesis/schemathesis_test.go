package schemathesis

import (
	"bytes"
	"os"
	"slices"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/Gobbuwu/SiegeKit/internal/findings"
)

var opt = Options{Plugin: "schemathesis", Family: "api", Origin: "http://127.0.0.1:18090", BasePath: "/api", BaseKnown: true}

// The report of a real run (Schemathesis 4.33.4, 2026-11-20) against a test
// API whose GET /api/items/{id} answers 500 for negative ids.
func TestReal(t *testing.T) {
	f, err := os.Open("testdata/report-4.33.4.json")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	res, err := Parse(f, opt)
	if err != nil {
		t.Fatal(err)
	}
	fs := res.Findings
	got := map[string]findings.Finding{}
	for _, x := range fs {
		got[x.RuleID+" "+x.Location.URI] = x
	}
	want := map[string]findings.Severity{
		"ST101 http://127.0.0.1:18090/api/items/{id}": findings.Medium,
		"ST101 http://127.0.0.1:18090/api/items":      findings.Medium,
		"ST103 http://127.0.0.1:18090/api/items/{id}": findings.Low,
		"ST204 http://127.0.0.1:18090/api/items":      findings.Low,
		"ST204 http://127.0.0.1:18090/api/items/{id}": findings.Low,
	}
	if len(got) != len(want) || len(fs) != len(want) {
		t.Fatalf("got %d findings %v, want %v", len(fs), got, want)
	}
	for k, sev := range want {
		x, ok := got[k]
		if !ok || x.Severity != sev || x.Fingerprint == "" || x.Sources[0].Plugin != "schemathesis" {
			t.Errorf("%s: %+v", k, x)
		}
	}
	if m := got["ST101 http://127.0.0.1:18090/api/items/{id}"].Message; m != "Server error (Schemathesis check ST101) for GET, TRACE requests to /api/items/{id} generated from the OpenAPI spec." {
		t.Errorf("message %q", m)
	}
}

func TestUnknownBase(t *testing.T) {
	f, _ := os.Open("testdata/report-4.33.4.json")
	defer f.Close()
	o := opt
	o.BasePath, o.BaseKnown = "", false
	res, err := Parse(f, o)
	if err != nil || len(res.Findings) == 0 {
		t.Fatal(err)
	}
	for _, x := range res.Findings {
		if !strings.HasPrefix(x.Location.URI, "http://127.0.0.1:18090/items") || !strings.Contains(x.Message, "could not read the API's base path") {
			t.Errorf("%+v", x)
		}
	}
}

// A run that could not reach the API reports errors and is not a clean
// result.
func TestUnreachable(t *testing.T) {
	f, _ := os.Open("testdata/unreachable-4.33.4.json")
	defer f.Close()
	if _, err := Parse(f, opt); err == nil || !strings.Contains(err.Error(), "Network Error") {
		t.Fatalf("err = %v", err)
	}
}

func TestInvalid(t *testing.T) {
	ok := `"complete":true,"operations":{"selected":1,"tested":1},"errors":[]`
	for _, in := range []string{
		``, `[]`, `{}`, `{"complete":true,"operations":{"tested":1}}`,
		("{" + ok + "}")[:20],
		`{"complete":true,"operations":{"selected":2,"tested":0},"failures":[]}`,
		`{` + ok + `,"failures":[{"code":"X1","title":"t","operations":["GET /a"]}]}`,
		`{` + ok + `,"failures":[{"code":"ST101","title":"t","operations":[]}]}`,
		`{` + ok + `,"failures":[{"code":"ST101","title":"t","operations":["GET a"]}]}`,
		`{` + ok + `,"failures":[{"code":"ST101","title":"t","operations":["get /a"]}]}`,
		`{` + ok + `,"failures":[{"code":"ST101","title":"t","operations":["GET /a b"]}]}`,
		`{` + ok + `,"failures":[{"code":"ST101","title":"t","operations":["GET /a\n"]}]}`,
		`{` + ok + `,"failures":[{"code":"ST101","title":"t","operations":["GET /é"]}]}`,
		`{` + ok + `,"failures":[{"code":"ST101","title":"t","operations":["GET /` + strings.Repeat("a", 2048) + `"]}]}`,
		`{` + ok + `,"failures":[]}` + strings.Repeat(" ", MaxSize),
	} {
		if res, err := Parse(strings.NewReader(in), opt); err == nil {
			t.Errorf("%.60q accepted: %v", in, res.Findings)
		}
	}
	if res, err := Parse(strings.NewReader(`{`+ok+`,"failures":[]}`), opt); err != nil || res.Findings == nil || len(res.Findings) != 0 {
		t.Errorf("empty: %v %v", res, err)
	}
	if _, err := Parse(strings.NewReader(`{}`), Options{}); err == nil {
		t.Error("no options accepted")
	}
}

func TestClean(t *testing.T) {
	in := `{"complete":true,"operations":{"selected":1,"tested":1},"failures":[{"code":"ST101","title":"a\u001b[31mb` + strings.Repeat("x", 300) + `","operations":["GET /a"]}]}`
	res, err := Parse(strings.NewReader(in), opt)
	if err != nil || len(res.Findings) != 1 {
		t.Fatal(err)
	}
	if strings.ContainsRune(res.Findings[0].Title, 0x1b) || len([]rune(res.Findings[0].Title)) != 200 {
		t.Errorf("title %q", res.Findings[0].Title)
	}
}

func FuzzSchemathesis(f *testing.F) {
	b, err := os.ReadFile("testdata/report-4.33.4.json")
	if err != nil {
		f.Fatal(err)
	}
	f.Add(b)
	f.Fuzz(func(t *testing.T, b []byte) {
		res, err := Parse(strings.NewReader(string(b)), opt)
		if err != nil {
			return
		}
		for _, x := range res.Findings {
			if !strings.HasPrefix(x.Location.URI, opt.Origin+opt.BasePath+"/") || strings.ContainsAny(x.Location.URI, " \t\r\n") || x.Fingerprint == "" {
				t.Fatalf("%+v", x)
			}
		}
	})
}

func TestParseIncompleteKeepsFindings(t *testing.T) {
	in := `{"complete":false,"stop_reason":"max_failures","operations":{"selected":5,"tested":2,"skipped":1},"errors":[],"failures":[{"code":"ST101","title":"Server error","operations":["GET /items"]}]}`
	res, err := Parse(strings.NewReader(in), opt)
	if err != nil {
		t.Fatal(err)
	}
	if res.Complete || res.StopReason != "max_failures" || res.Selected != 5 || res.Tested != 2 || res.Skipped != 1 {
		t.Fatalf("got %+v", res)
	}
	if len(res.Findings) != 1 || res.Findings[0].RuleID != "ST101" {
		t.Fatalf("findings = %+v", res.Findings)
	}
}

func TestParseSkipReasons(t *testing.T) {
	in := `{"complete":true,"operations":{"selected":3,"tested":1,"skipped":2,"skip_reasons":["No examples in schema","Filtered\u0000 out","No examples in schema","","\u0000   \u0000"]},"errors":[],"failures":[]}`
	res, err := Parse(strings.NewReader(in), opt)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"No examples in schema", "Filtered out"}
	if !slices.Equal(res.SkipReasons, want) {
		t.Fatalf("SkipReasons = %q, want %q", res.SkipReasons, want)
	}
}

func TestReadJUnitSkipped(t *testing.T) {
	xmlDoc := `<?xml version="1.0" encoding="utf-8"?>
<testsuites>
  <testsuite name="schemathesis" tests="6" skipped="4" failures="1">
    <testcase name="POST /orders"><skipped type="skipped" message="No examples in schema"/></testcase>
    <testcase name="DELETE /orders/{id}"><skipped type="skipped">Filtered by expression</skipped></testcase>
    <testcase name="PUT /trim"><skipped type="skipped" message="Fallback msg">&#x7f;   &#x7f;</skipped></testcase>
    <testcase name="POST //evil.example/orders"><skipped type="skipped">scheme-relative</skipped></testcase>
    <testcase name="GET /orders"><failure type="failure">` +
		`curl -H "Authorization:` + ` Bearer secret123" http://127.0.0.1/orders` +
		`</failure></testcase>
    <testcase name="Schema validation"><skipped type="skipped">Non-operation testcase</skipped></testcase>
  </testsuite>
</testsuites>`

	got, err := ReadJUnitSkipped(strings.NewReader(xmlDoc), "/v1", true)
	if err != nil {
		t.Fatal(err)
	}
	want := []SkippedOperation{
		{Method: "POST", Path: "/v1/orders", Reason: "No examples in schema"},
		{Method: "DELETE", Path: "/v1/orders/{id}", Reason: "Filtered by expression"},
		{Method: "PUT", Path: "/v1/trim", Reason: "Fallback msg"},
	}
	if !slices.Equal(got, want) {
		t.Fatalf("ReadJUnitSkipped(baseKnown=true) = %+v, want %+v", got, want)
	}
	for _, op := range got {
		if strings.Contains(op.Reason, "secret123") || strings.Contains(op.Path, "secret123") {
			t.Fatalf("failure secret leaked into skipped operation: %+v", op)
		}
	}

	gotNoBase, err := ReadJUnitSkipped(strings.NewReader(xmlDoc), "/v1", false)
	if err != nil {
		t.Fatal(err)
	}
	if len(gotNoBase) != 3 || gotNoBase[0].Path != "/orders" || gotNoBase[1].Path != "/orders/{id}" || gotNoBase[2].Path != "/trim" {
		t.Fatalf("ReadJUnitSkipped(baseKnown=false) = %+v", gotNoBase)
	}

	rootSuite := `<testsuite><testcase name="PATCH /items/{id}"><skipped type="skipped"/></testcase></testsuite>`
	gotRoot, err := ReadJUnitSkipped(strings.NewReader(rootSuite), "/api", true)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(gotRoot, []SkippedOperation{{Method: "PATCH", Path: "/api/items/{id}"}}) {
		t.Fatalf("root testsuite = %+v", gotRoot)
	}

	if _, err := ReadJUnitSkipped(strings.NewReader("<<<bad xml"), "", false); err == nil {
		t.Error("malformed XML should fail")
	}
	if _, err := ReadJUnitSkipped(strings.NewReader("<other/>"), "", false); err == nil {
		t.Error("unexpected root element should fail")
	}
	giantTag := strings.Repeat("a", 4096) + "\u0085"
	if _, err := ReadJUnitSkipped(strings.NewReader("<"+giantTag+"/>"), "", false); err == nil || len(err.Error()) > 300 || strings.ContainsRune(err.Error(), '\u0085') {
		t.Errorf("giant root tag error not capped/sanitized: len=%d err=%v", len(err.Error()), err)
	}
	if _, err := ReadJUnitSkipped(strings.NewReader("<testsuites></"+giantTag+">"), "", false); err == nil || len(err.Error()) > 300 || strings.ContainsRune(err.Error(), '\u0085') {
		t.Errorf("giant syntax error not capped/sanitized: len=%d err=%v", len(err.Error()), err)
	}
	oversize := bytes.NewReader(bytes.Repeat([]byte("a"), MaxJUnitSize+1))
	if _, err := ReadJUnitSkipped(oversize, "", false); err == nil {
		t.Error("oversized JUnit XML should fail")
	}
}

func FuzzSchemathesisJUnit(f *testing.F) {
	f.Add([]byte(`<testsuites><testsuite><testcase name="POST /orders"><skipped type="skipped">No examples</skipped></testcase></testsuite></testsuites>`), "/api", true)
	f.Add([]byte(`<testsuite><testcase name="GET /a"><skipped message="filtered"/></testcase></testsuite>`), "", false)
	f.Fuzz(func(t *testing.T, b []byte, base string, known bool) {
		if len(base) > 64 || (base != "" && !strings.HasPrefix(base, "/")) || strings.ContainsAny(base, " \t\r\n") {
			return
		}
		ops, err := ReadJUnitSkipped(bytes.NewReader(b), base, known)
		if err != nil {
			return
		}
		for _, op := range ops {
			if op.Method == "" || !strings.HasPrefix(op.Path, "/") || strings.HasPrefix(op.Path, "//") || strings.ContainsAny(op.Path, " \t\r\n") {
				t.Fatalf("invalid skipped op: %+v", op)
			}
			if op.Reason != strings.TrimSpace(op.Reason) || utf8.RuneCountInString(op.Reason) > 200 {
				t.Fatalf("reason untrimmed or too long: %q", op.Reason)
			}
			for _, r := range op.Reason {
				if r < ' ' || r == 0x7f || (r >= 0x80 && r < 0xa0) {
					t.Fatalf("control char in reason: %q", op.Reason)
				}
			}
		}
	})
}
