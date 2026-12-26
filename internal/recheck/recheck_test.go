package recheck

import (
	"context"
	"fmt"
	"html"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Gobbuwu/SiegeKit/internal/authz"
	"github.com/Gobbuwu/SiegeKit/internal/egress"
	"github.com/Gobbuwu/SiegeKit/internal/errkind"
	"github.com/Gobbuwu/SiegeKit/internal/findings"
	"github.com/Gobbuwu/SiegeKit/internal/report"
	"github.com/Gobbuwu/SiegeKit/internal/target"
)

// sent is one request the fake app got.
type sent struct {
	agent, method, path string
	header              http.Header
	body                string
}

// app answers from serve and records every request.
type app struct {
	serve func(n int, s sent) (int, string, http.Header)
	got   []sent
}

func (a *app) send(_ context.Context, cfg egress.Config, method, path string, h http.Header, body []byte, _ int64) (*egress.Answer, error) {
	s := sent{agent: egress.Label(cfg.Agent, cfg.Version), method: method, path: path, header: h, body: string(body)}
	a.got = append(a.got, s)
	st, b, hd := a.serve(len(a.got), s)
	if st == 0 {
		return nil, fmt.Errorf("the target did not answer: %w", errkind.Wrap(fmt.Errorf("connection refused")))
	}
	if hd == nil {
		hd = http.Header{}
	}
	return &egress.Answer{Status: errkind.Status(st), Header: hd, Body: []byte(b)}, nil
}

func session(t *testing.T, a *app) *egress.Session {
	t.Helper()
	u, err := target.Parse("http://app.test:8000/")
	if err != nil {
		t.Fatal(err)
	}
	cfg := egress.Config{Target: u, Addrs: []netip.Addr{netip.MustParseAddr("127.0.0.1")}, Version: "1.0"}
	return egress.NewSession(cfg, egress.Hooks{Send: a.send, Sleep: func(context.Context, time.Duration) error { return nil }})
}

func finding(rule, uri string, rp *findings.Replay) findings.Finding {
	f := findings.Finding{RuleID: rule, Title: rule, Message: "tool says", Severity: findings.High, Location: findings.Location{URI: uri}, Family: "dast",
		Sources: []findings.Source{{Plugin: "zap-active", RuleID: rule}}, Verdict: findings.Tool, Replay: rp}
	f.ComputeFingerprint()
	return f
}

func recheckAll(t *testing.T, a *app, fs ...findings.Finding) ([]findings.Finding, report.PluginResult) {
	t.Helper()
	f := report.NewFinish("zap-active", "dast", "zap", "2.17.0")
	res := Run(context.Background(), session(t, a), 0, fs)
	res.Apply(f)
	out := res.Findings
	for _, x := range out {
		if x.Replay != nil {
			t.Error("a finding kept its Replay")
		}
	}
	f.Ran(len(fs))
	return out, f.Done()
}

const page = `<html><body><p>Welcome</p><input name="_csrf" value="%s"><p>%s</p></body></html>`

// TestUserAgent: ZAP's 10104 is refuted when SiegeKit gets the same answer
// with ZAP's User-Agent as with its own, not following the redirect ZAP
// followed (Juice Shop, ADR 0043), and when only a per-request token
// differs (Gitea's CSRF field); it is confirmed when the page differs
// twice, and kept when it differs once.
func TestUserAgent(t *testing.T) {
	ua := "msnbot/1.1 (+http://search.msn.com/msnbot.htm)"
	rp := func() *findings.Replay {
		return &findings.Replay{Technique: findings.UserAgent, Method: "GET", URL: "http://app.test:8000/assets", Header: http.Header{"Cookie": {"s=1"}}, Attack: ua}
	}
	token := func(n int) string { return fmt.Sprintf("tok%04d", n) }
	isTool := func(s sent) bool { return strings.HasPrefix(s.agent, "msnbot") }
	timed := func(ms, text string) string { return "<p>" + text + "</p><p>Page: " + ms + "ms</p>" }
	for _, c := range []struct {
		name  string
		serve func(int, sent) (int, string, http.Header)
		want  string // refuted, confirmed or kept
		sends int
	}{
		{"redirect", func(int, sent) (int, string, http.Header) {
			return 301, "Moved", http.Header{"Location": {"/assets/"}}
		}, "refuted", 6},
		{"token in markup", func(n int, _ sent) (int, string, http.Header) {
			return 200, fmt.Sprintf(`<html><head><meta name="_csrf" content="%s"></head><body><p>home</p></body></html>`, token(n)), nil
		}, "refuted", 6},
		// Gitea's render time: what differs between the tool's answers
		// and SiegeKit's differs between SiegeKit's own too.
		{"render time", func(n int, _ sent) (int, string, http.Header) { return 200, timed(fmt.Sprint(n%3), "home"), nil }, "refuted", 6},
		// A render time that falls one way for each side on the first
		// reads: as many again tell noise from an effect.
		{"render time split, then not", func(n int, s sent) (int, string, http.Header) {
			ms := "0" // SiegeKit's first 3 and the tool's last 3
			if isTool(s) && n <= 6 || !isTool(s) && n > 6 {
				ms = "1"
			}
			return 200, timed(ms, "home"), nil
		}, "refuted", 12},
		// A split in numbers that holds, such as a count, is not decided.
		{"numbers split", func(_ int, s sent) (int, string, http.Header) {
			if isTool(s) {
				return 200, timed("5", "home"), nil
			}
			return 200, timed("0", "home"), nil
		}, "kept", 24},
		// A render time split across 6+6 sends is resolved by 12+12 sends.
		{"render time split across 6+6, resolved by 12+12", func(n int, s sent) (int, string, http.Header) {
			ms := "0"
			if isTool(s) && n <= 12 || !isTool(s) && n > 12 {
				ms = "1"
			}
			return 200, timed(ms, "home"), nil
		}, "refuted", 24},
		// Gitea /explore/organizations two-timer jitter (Page + Template) with
		// one-off ms values on each side must refute rather than turn Unclear.
		{"gitea explore organizations two-timer jitter", func(n int, _ sent) (int, string, http.Header) {
			pairs := [][2]string{{"2", "0"}, {"0", "0"}, {"3", "0"}, {"0", "0"}, {"1", "1"}, {"0", "0"}, {"1", "0"}, {"1", "0"}}
			p := pairs[(n-1)%len(pairs)]
			return 200, "<p>Orgs</p><footer>Page: <strong>" + p[0] + "ms</strong> Template: <strong>" + p[1] + "ms</strong></footer>", nil
		}, "refuted", 12},
		// Constant-length JSON base64url challenges whose random adjacent digits
		// collapse by different byte counts under reDigits must remain refuted.
		{"webauthn json challenge constant length varying digit runs", func(n int, s sent) (int, string, http.Header) {
			ch := fmt.Sprintf("a%d1234bb5678cc", n)
			if isTool(s) {
				ch = fmt.Sprintf("d%de2f3g4h5i6jj", n)
			}
			return 200, `{"publicKey":{"challenge":"` + ch + `","timeout":300000}}`, nil
		}, "refuted", 6},
		// A token in a form field: each read shows its own, so it tells
		// the groups apart no more than it tells reads apart (Gitea's
		// login page with no cookie).
		{"token in a form field", func(n int, _ sent) (int, string, http.Header) { return 200, fmt.Sprintf(page, token(n), "home"), nil }, "refuted", 6},
		{"mobile page", func(n int, s sent) (int, string, http.Header) {
			if isTool(s) {
				return 200, fmt.Sprintf(page, token(n), "crawler view"), nil
			}
			return 200, fmt.Sprintf(page, token(n), "home"), nil
		}, "confirmed", 6},
		{"other redirect", func(_ int, s sent) (int, string, http.Header) {
			if isTool(s) {
				return 302, "", http.Header{"Location": {"/m/"}}
			}
			return 302, "", http.Header{"Location": {"/"}}
		}, "confirmed", 6},
		// One answer of three that differs is not the User-Agent's doing:
		// the other two with it got what SiegeKit's own got.
		{"once", func(n int, s sent) (int, string, http.Header) {
			if n == 6 {
				return 200, "<p>other</p>", nil
			}
			return 200, "<p>home</p>", nil
		}, "refuted", 6},
		{"markup only", func(_ int, s sent) (int, string, http.Header) {
			if isTool(s) {
				return 200, `<p class="m">home</p>`, nil
			}
			return 200, `<p class="d">home</p>`, nil
		}, "kept", 6},
		{"no answer", func(int, sent) (int, string, http.Header) { return 0, "", nil }, "kept", 1},
	} {
		t.Run(c.name, func(t *testing.T) {
			a := &app{serve: c.serve}
			out, p := recheckAll(t, a, finding("10104", "http://app.test:8000/assets", rp()))
			check(t, c.want, out, p, report.RefutedSameAsControl)
			if len(a.got) != c.sends {
				t.Errorf("%d requests, want %d", len(a.got), c.sends)
			}
			if c.sends == 1 {
				return
			}
			// SiegeKit's own User-Agent and the tool's, interleaved.
			for i, s := range a.got {
				own := i%2 == 0
				if own && s.agent != "SiegeKit/1.0" || !own && s.agent != ua+" SiegeKit/1.0" || s.header.Get("Cookie") != "s=1" || s.path != "/assets" {
					t.Errorf("request %d: %+v", i, s)
				}
			}
		})
	}
}

// TestUserAgentEach: each of ZAP's User-Agents on one URL is re-checked
// with its own interleaved reads, so a token renewed between two of them
// cannot split the sides; all are listed once and counted each.
func TestUserAgentEach(t *testing.T) {
	a := &app{serve: func(n int, _ sent) (int, string, http.Header) {
		return 200, fmt.Sprintf(`<input name="_csrf" value="t%d">`, (n-1)/9), nil // renewed after 9 requests
	}}
	var fs []findings.Finding
	for _, ua := range []string{"a/1", "b/2", "c/3"} {
		fs = append(fs, finding("10104", "http://app.test:8000/", &findings.Replay{Technique: findings.UserAgent, Method: "GET", URL: "http://app.test:8000/", Header: http.Header{}, Attack: ua}))
	}
	out, p := recheckAll(t, a, fs...)
	if len(out) != 0 || p.RefutedCount() != 3 || len(p.Refuted()) != 1 || len(a.got) != 18 {
		t.Errorf("kept %d, refuted %d listed %d, %d requests", len(out), p.RefutedCount(), len(p.Refuted()), len(a.got))
	}
}

// TestConditionPair: ZAP's boolean SQL injection is confirmed when the
// two conditions answer differently both times (Juice Shop's login
// bypass), refuted when they answer the same (Gitea's login, measured
// 2026-12-09), with the value shown back in the page not counted; the
// value is found in a form body however ZAP wrote it, and from the
// message's pair when ZAP's attack is the other value (Gitea's sign-up).
func TestConditionPair(t *testing.T) {
	pair := [2]string{"ZAP AND 1=1 -- ", "ZAP AND 1=2 -- "}
	form := "_csrf=abc&user_name=ZAP+AND+1%3D1+--+&password=ZAP"
	rp := func(attack string) *findings.Replay {
		return &findings.Replay{Technique: findings.ConditionPair, Method: "POST", URL: "http://app.test:8000/user/login", Header: http.Header{"Content-Type": {"application/x-www-form-urlencoded"}},
			Body: []byte(form), Attack: attack, Pair: pair}
	}
	value := func(s sent) string {
		for _, kv := range strings.Split(s.body, "&") {
			if v, ok := strings.CutPrefix(kv, "user_name="); ok {
				return v
			}
		}
		return ""
	}
	for _, c := range []struct {
		name, attack string
		serve        func(int, sent) (int, string, http.Header)
		want         string
	}{
		{"same answer, value shown back", "ZAP AND 1=1 -- ", func(_ int, s sent) (int, string, http.Header) {
			v, _ := url.QueryUnescape(value(s))
			return 200, fmt.Sprintf(page, "tok", "Wrong user name "+html.EscapeString(v)), nil
		}, "refuted"},
		{"bypass", "ZAP AND 1=1 -- ", func(_ int, s sent) (int, string, http.Header) {
			if strings.Contains(value(s), "1%3D1") {
				return 200, `{"token":"t"}`, nil
			}
			return 401, "Invalid", nil
		}, "confirmed"},
		{"attack is the other form", "zaproxy@example.com OR 1=1", func(_ int, s sent) (int, string, http.Header) { return 200, "same", nil }, "refuted"},
		{"differs once", "ZAP AND 1=1 -- ", func(n int, s sent) (int, string, http.Header) {
			if n == 2 {
				return 500, "boom", nil
			}
			return 200, "same", nil
		}, "kept"},
		// An app that fails every request shows nothing about the values:
		// the same 503 to both refutes nothing.
		{"server errors on every read", "ZAP AND 1=1 -- ", func(int, sent) (int, string, http.Header) { return 503, "busy", nil }, "kept"},
	} {
		t.Run(c.name, func(t *testing.T) {
			a := &app{serve: c.serve}
			out, p := recheckAll(t, a, finding("40018", "http://app.test:8000/user/login", rp(c.attack)))
			check(t, c.want, out, p, report.RefutedNoEffect)
			if len(a.got) != 6 {
				t.Fatalf("%d requests", len(a.got))
			}
			for i, s := range a.got {
				want := strings.Replace(form, "ZAP+AND+1%3D1+--+", []string{"ZAP+AND+1%3D1+--+", "ZAP+AND+1%3D2+--+"}[i%2], 1)
				if s.body != want || s.method != "POST" || s.agent != "SiegeKit/1.0" {
					t.Errorf("request %d: %+v", i, s)
				}
			}
		})
	}
	// A value that is not in the request, or is there twice, is not
	// swapped: SiegeKit would not know which one ZAP changed.
	for _, body := range []string{"user_name=x", "a=ZAP+AND+1%3D1+--+&b=ZAP+AND+1%3D1+--+"} {
		r := rp("ZAP AND 1=1 -- ")
		r.Body = []byte(body)
		a := &app{serve: func(int, sent) (int, string, http.Header) { return 200, "same", nil }}
		out, p := recheckAll(t, a, finding("40018", "http://app.test:8000/user/login", r))
		check(t, "kept", out, p, "")
		if len(a.got) != 0 || !strings.Contains(out[0].Message, "not in its request exactly once") {
			t.Errorf("%q: %d requests, %q", body, len(a.got), out[0].Message)
		}
	}
}

// TestEvidence: a finding read from text in the answer is confirmed when
// only the attack's answer holds it, refuted when a harmless value of the
// same length gets it too, and kept when the attack's answer no longer
// holds it. The attack is found in a query, a path, or a JSON body.
func TestEvidence(t *testing.T) {
	for _, c := range []struct {
		name, url, body, attack, evidence string
		serve                             func(int, sent) (int, string, http.Header)
		want                              string
	}{
		{"query", "http://app.test:8000/search?q=apple%27", "", "apple'", "SQLITE_ERROR", func(_ int, s sent) (int, string, http.Header) {
			if strings.Contains(s.path, "%27") {
				return 500, "<title>Error: SQLITE_ERROR: near</title>", nil
			}
			return 200, `{"data":[]}`, nil
		}, "confirmed"},
		{"json body", "http://app.test:8000/login", `{"email":"a@b' OR 1=1--","password":"x"}`, "a@b' OR 1=1--", "SQLITE_ERROR", func(_ int, s sent) (int, string, http.Header) {
			if strings.Contains(s.body, "'") {
				return 500, "SQLITE_ERROR", nil
			}
			return 401, "no", nil
		}, "confirmed"},
		// ZAP's evidence for a server error is the status line.
		{"status line", "http://app.test:8000/search?q=apple%27", "", "apple'", "HTTP/1.1 500 Internal Server Error", func(_ int, s sent) (int, string, http.Header) {
			if strings.Contains(s.path, "%27") {
				return 500, "Internal Server Error", nil
			}
			return 200, `{"data":[]}`, nil
		}, "confirmed"},
		{"status line on the control too", "http://app.test:8000/search?q=apple%27", "", "apple'", "HTTP/1.1 500 Internal Server Error", func(int, sent) (int, string, http.Header) {
			return 500, "HTTP/1.1 500 Internal Server Error", nil
		}, "kept"},
		{"status line in the body only", "http://app.test:8000/search?q=apple%27", "", "apple'", "HTTP/1.1 500 Internal Server Error", func(_ int, s sent) (int, string, http.Header) {
			if strings.Contains(s.path, "%27") {
				return 200, "HTTP/1.1 500 Internal Server Error", nil
			}
			return 200, "fine", nil
		}, "kept"},
		{"header", "http://app.test:8000/go?to=x%27", "", "x'", "X-Error: SQLITE_ERROR", func(_ int, s sent) (int, string, http.Header) {
			if strings.Contains(s.path, "%27") {
				return 200, "fine", http.Header{"X-Error": {"SQLITE_ERROR: near"}}
			}
			return 200, "fine", nil
		}, "confirmed"},
		{"every page", "http://app.test:8000/item?id=%27", "", "'", "SQL syntax", func(int, sent) (int, string, http.Header) {
			return 200, "<p>Help: how to read an SQL syntax error</p>", nil
		}, "kept"},
		// A letter breaks a numeric SQL context as the quote does: the
		// control's error is no sign the attack's is not real.
		{"numeric context", "http://app.test:8000/item?id=1%27", "", "1'", "SQLITE_ERROR", func(int, sent) (int, string, http.Header) {
			return 500, "SQLITE_ERROR: no such column", nil
		}, "kept"},
		{"not seen again", "http://app.test:8000/item?id=%27", "", "'", "SQL syntax", func(int, sent) (int, string, http.Header) {
			return 200, "fine", nil
		}, "kept"},
	} {
		t.Run(c.name, func(t *testing.T) {
			rp := &findings.Replay{Technique: findings.Evidence, Method: "GET", URL: c.url, Header: http.Header{}, Attack: c.attack, Evidence: c.evidence}
			if c.body != "" {
				rp.Method, rp.Body = "POST", []byte(c.body)
			}
			a := &app{serve: c.serve}
			out, p := recheckAll(t, a, finding("40018", c.url, rp))
			check(t, c.want, out, p, "")
			if len(a.got) != 4 {
				t.Fatalf("%d requests", len(a.got))
			}
			ctl := control(c.attack)
			if strings.Contains(a.got[0].path+a.got[0].body, c.attack) || !strings.Contains(a.got[0].path+a.got[0].body, ctl) || len(ctl) != len(c.attack) {
				t.Errorf("control request %+v (control %q)", a.got[0], ctl)
			}
		})
	}
}

// TestLimitAndOrigin: groups past MaxGroups are named gaps and kept, as
// is a request to another origin; nothing is sent for either.
func TestLimitAndOrigin(t *testing.T) {
	a := &app{serve: func(int, sent) (int, string, http.Header) { return 200, "same", nil }}
	var fs []findings.Finding
	for i := range MaxGroups + 2 {
		u := fmt.Sprintf("http://app.test:8000/p%d", i)
		fs = append(fs, finding("10104", u, &findings.Replay{Technique: findings.UserAgent, Method: "GET", URL: u, Header: http.Header{}, Attack: "x/1"}))
	}
	fs = append(fs, finding("10104", "http://other.test/", &findings.Replay{Technique: findings.UserAgent, Method: "GET", URL: "http://other.test/", Header: http.Header{}, Attack: "x/1"}))
	out, p := recheckAll(t, a, fs...)
	if p.RefutedCount() != MaxGroups || len(out) != 3 || p.GapCount() != 2 || len(a.got) != 6*MaxGroups {
		t.Errorf("refuted %d, kept %d, gaps %d, requests %d", p.RefutedCount(), len(out), p.GapCount(), len(a.got))
	}
	if !strings.Contains(out[2].Message, "not to the target's origin") {
		t.Errorf("message %q", out[2].Message)
	}
}

// check asserts what Run did with one finding: refuted (left out and
// listed with its cause, rule and fingerprint), confirmed (verdict) or
// kept (the tool's claim, with a sentence added).
func check(t *testing.T, want string, out []findings.Finding, p report.PluginResult, cause report.RefuteCause) {
	t.Helper()
	switch want {
	case "refuted":
		if len(out) != 0 || p.RefutedCount() != 1 {
			t.Fatalf("not refuted: %+v, %d", out, p.RefutedCount())
		}
		c := p.Refuted()[0]
		if c.Cause != string(cause) || c.Rule == "" || c.Fingerprint == "" || c.Detail == "" || strings.Contains(c.Path, "?") {
			t.Errorf("refuted entry %+v", c)
		}
	case "confirmed", "kept":
		if len(out) != 1 || p.RefutedCount() != 0 {
			t.Fatalf("got %d findings, %d refuted", len(out), p.RefutedCount())
		}
		v := findings.Tool
		if want == "confirmed" {
			v = findings.Confirmed
		}
		if out[0].Verdict != v || !strings.HasPrefix(out[0].Message, "tool says\n\nSiegeKit ") {
			t.Errorf("verdict %s, message %q", out[0].Verdict, out[0].Message)
		}
		// A query can hold a token: SiegeKit's text names the path only,
		// as findings do (ADR 0035 item 9).
		if strings.Contains(out[0].Message, "?q=") || strings.Contains(out[0].Message, "?id=") {
			t.Errorf("message names the query: %q", out[0].Message)
		}
	}
}

// TestStrip: a value shown back in any of the ways apps write it is
// removed, so two values' answers do not differ by the value alone.
func TestStrip(t *testing.T) {
	v := `x' AND "1"<2`
	for _, shown := range []string{
		v, url.QueryEscape(v), url.PathEscape(v),
		`x&#39; AND &#34;1&#34;&lt;2`, `x&#x27; AND &#x22;1&#x22;&lt;2`, `x&apos; AND &quot;1&quot;&lt;2`,
		`x' AND \"1\"<2`, `x' AND \"1\"<2`, `x' AND "1"<2`,
	} {
		if got := string(strip([]byte("<p>"+shown+"</p>"), shownForms(v))); got != "<p></p>" {
			t.Errorf("%s: %q", shown, got)
		}
	}
}

func httpSession(t *testing.T, handler http.HandlerFunc) (*egress.Session, string, *[]sent) {
	t.Helper()
	var got []sent
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		got = append(got, sent{
			agent:  r.Header.Get("User-Agent"),
			method: r.Method,
			path:   r.URL.RequestURI(),
			header: r.Header.Clone(),
			body:   string(b),
		})
		handler(w, r)
	}))
	t.Cleanup(srv.Close)
	su, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	tu, err := target.Parse("http://app.test:" + su.Port() + "/")
	if err != nil {
		t.Fatal(err)
	}
	cfg := egress.Config{
		Target:  tu,
		Addrs:   []netip.Addr{netip.MustParseAddr("127.0.0.1")},
		Version: "1.0",
	}
	return egress.NewSession(cfg, egress.Hooks{Sleep: func(context.Context, time.Duration) error { return nil }}), su.Port(), &got
}

func recheckHTTP(t *testing.T, sess *egress.Session, fs ...findings.Finding) ([]findings.Finding, report.PluginResult) {
	t.Helper()
	f := report.NewFinish("zap-active", "dast", "zap", "2.17.0")
	res := Run(context.Background(), sess, 0, fs)
	res.Apply(f)
	out := res.Findings
	for _, x := range out {
		if x.Replay != nil {
			t.Error("a finding kept its Replay")
		}
	}
	f.Ran(len(fs))
	return out, f.Done()
}

func fmtThousands(n int64, sep string) string {
	s := strconv.FormatInt(n, 10)
	if len(s) <= 3 {
		return s
	}
	var out []string
	for len(s) > 3 {
		out = append([]string{s[len(s)-3:]}, out...)
		s = s[:len(s)-3]
	}
	out = append([]string{s}, out...)
	return strings.Join(out, sep)
}

// TestTemplateEval: ZAP 90035 (SSTI) re-check substitutes independent witness
// numbers into the template probe, refuting double-URL-encoding and static
// collisions in 2 requests, confirming real evaluation after a harmless
// control in 3 requests, and keeping mixed, colliding-control, server-error,
// or unplaced findings as the tool's claim (ADR 0093).
func TestTemplateEval(t *testing.T) {
	reGo := regexp.MustCompile(`zj\{\{print "(\d+)" "(\d+)"\}\}zj`)
	reDjango := regexp.MustCompile(`zj\{\{(\d+)\|add:(\d+)\}\}zj`)
	reDust := regexp.MustCompile(`zj\{@math key="(\d+)" method="multiply" operand="(\d+)"/\}zj`)
	reMul := regexp.MustCompile(`zj.*?(\d+)\s*\*\s*(\d+).*?zj`)

	t.Run("gitea double-url-encoding false positive", func(t *testing.T) {
		atk := `zj{{print "2522" "3318"}}zj`
		sess, port, got := httpSession(t, func(w http.ResponseWriter, r *http.Request) {
			// Exact Gitea navbar redirect_to double-URL-encoding reflection.
			_, _ = fmt.Fprintf(w, `<html><body><a href="/user/login?redirect_to=%s">Sign In</a></body></html>`, url.QueryEscape(r.URL.RequestURI()))
		})
		u := fmt.Sprintf("http://app.test:%s/explore/repos?private=%s&token=secret", port, url.QueryEscape(atk))
		rp := &findings.Replay{Technique: findings.TemplateEval, Method: "GET", URL: u, Header: http.Header{"Cookie": {"s=1"}}, Attack: atk}
		out, p := recheckHTTP(t, sess, finding("90035", u, rp))
		check(t, "refuted", out, p, report.RefutedNoEffect)
		if len(*got) != 2 {
			t.Fatalf("got %d requests, want 2", len(*got))
		}
		for i, s := range *got {
			if strings.Contains(s.path, "{{") || !strings.Contains(s.path, "%7B%7Bprint+") || !strings.Contains(s.path, "&token=secret") {
				t.Errorf("request %d did not use url.QueryEscape or dropped query: %q", i, s.path)
			}
		}
		c := p.Refuted()[0]
		if c.Path != "/explore/repos" || !strings.Contains(c.Detail, "/explore/repos") || strings.Contains(c.Detail, "secret") || strings.Contains(c.Detail, "private=") {
			t.Errorf("refuted candidate leaked query or missed path: %+v", c)
		}
	})

	t.Run("static number collision false positive", func(t *testing.T) {
		atk := `zj{{1234*5678}}zj`
		sess, port, got := httpSession(t, func(w http.ResponseWriter, _ *http.Request) {
			_, _ = fmt.Fprint(w, `<html><body><span data-id="zj-15241578750-zj">ok</span></body></html>`)
		})
		u := fmt.Sprintf("http://app.test:%s/item?q=%s", port, url.QueryEscape(atk))
		rp := &findings.Replay{Technique: findings.TemplateEval, Method: "GET", URL: u, Header: http.Header{}, Attack: atk}
		out, p := recheckHTTP(t, sess, finding("90035", u, rp))
		check(t, "refuted", out, p, report.RefutedNoEffect)
		if len(*got) != 2 {
			t.Fatalf("got %d requests, want 2", len(*got))
		}
	})

	t.Run("confirmed real SSTI variants", func(t *testing.T) {
		for _, tc := range []struct {
			name   string
			attack string
			eval   func(q string) (string, bool)
			checkQ func(t *testing.T, s sent)
		}{
			{
				name:   "go template with earlier sanitized raw echo",
				attack: `zj{{print "2522" "3318"}}zj`,
				eval: func(q string) (string, bool) {
					if m := reGo.FindStringSubmatch(q); m != nil {
						return fmt.Sprintf("<div>raw: zjprint%s%szj</div><div>eval: zj%s%szj</div>", m[1], m[2], m[1], m[2]), true
					}
					return "<div>raw: " + html.EscapeString(q) + "</div>", false
				},
			},
			{
				name:   "multiplication with US thousands separator",
				attack: `zj{{1234*5678}}zj`,
				eval: func(q string) (string, bool) {
					if m := reMul.FindStringSubmatch(q); m != nil {
						a, _ := strconv.ParseInt(m[1], 10, 64)
						b, _ := strconv.ParseInt(m[2], 10, 64)
						return "out=zj" + fmtThousands(a*b, ",") + "zj", true
					}
					return "out=" + q, false
				},
			},
			{
				name:   "multiplication syntax prefix with DE thousands separator",
				attack: `zj"${1234 * 5678}"zj`,
				eval: func(q string) (string, bool) {
					if m := reMul.FindStringSubmatch(q); m != nil {
						a, _ := strconv.ParseInt(m[1], 10, 64)
						b, _ := strconv.ParseInt(m[2], 10, 64)
						return "out=zj" + fmtThousands(a*b, ".") + "zj", true
					}
					return "out=" + q, false
				},
			},
			{
				name:   "dust math with US thousands separator",
				attack: `zj{@math key="1234" method="multiply" operand="5678"/}zj`,
				eval: func(q string) (string, bool) {
					if m := reDust.FindStringSubmatch(q); m != nil {
						a, _ := strconv.ParseInt(m[1], 10, 64)
						b, _ := strconv.ParseInt(m[2], 10, 64)
						return "out=zj" + fmtThousands(a*b, ",") + "zj", true
					}
					return "out=" + q, false
				},
			},
			{
				name:   "django add preserving *10 scale",
				attack: `zj{{12340|add:56780}}zj`,
				eval: func(q string) (string, bool) {
					if m := reDjango.FindStringSubmatch(q); m != nil {
						a, _ := strconv.ParseInt(m[1], 10, 64)
						b, _ := strconv.ParseInt(m[2], 10, 64)
						return "out=zj" + strconv.FormatInt(a+b, 10) + "zj", true
					}
					return "out=" + q, false
				},
				checkQ: func(t *testing.T, s sent) {
					t.Helper()
					u, _ := url.ParseRequestURI(s.path)
					q := u.Query().Get("q")
					if m := reDjango.FindStringSubmatch(q); m != nil {
						if !strings.HasSuffix(m[1], "0") || !strings.HasSuffix(m[2], "0") || len(m[1]) < 5 || len(m[2]) < 5 {
							t.Errorf("django witness did not preserve *10 scale: %q", q)
						}
					}
				},
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				sess, port, got := httpSession(t, func(w http.ResponseWriter, r *http.Request) {
					q := r.URL.Query().Get("q")
					body, _ := tc.eval(q)
					_, _ = fmt.Fprint(w, body)
				})
				u := fmt.Sprintf("http://app.test:%s/render?q=%s&token=secret", port, url.QueryEscape(tc.attack))
				rp := &findings.Replay{Technique: findings.TemplateEval, Method: "GET", URL: u, Header: http.Header{}, Attack: tc.attack}
				out, p := recheckHTTP(t, sess, finding("90035", u, rp))
				check(t, "confirmed", out, p, "")
				if len(*got) != 3 {
					t.Fatalf("got %d requests, want 3 (2 witnesses + 1 control)", len(*got))
				}
				if strings.Contains(out[0].Message, "secret") || !strings.Contains(out[0].Message, "/render") {
					t.Errorf("message leaked query or missed path: %q", out[0].Message)
				}
				if tc.checkQ != nil {
					tc.checkQ(t, (*got)[0])
					tc.checkQ(t, (*got)[1])
				}
			})
		}
	})

	t.Run("preserves original User-Agent", func(t *testing.T) {
		atk := `zj{{1234*5678}}zj`
		sess, port, got := httpSession(t, func(w http.ResponseWriter, r *http.Request) {
			if m := reMul.FindStringSubmatch(r.URL.Query().Get("q")); m != nil {
				a, _ := strconv.ParseInt(m[1], 10, 64)
				b, _ := strconv.ParseInt(m[2], 10, 64)
				_, _ = fmt.Fprintf(w, "zj%dzj", a*b)
				return
			}
			_, _ = fmt.Fprint(w, "ok")
		})
		u := fmt.Sprintf("http://app.test:%s/render?q=%s", port, url.QueryEscape(atk))
		rp := &findings.Replay{
			Technique: findings.TemplateEval,
			Method:    "GET",
			URL:       u,
			Header:    http.Header{"User-Agent": {"ZAP-Custom/2.17"}, "Cookie": {"s=1"}},
			Attack:    atk,
		}
		out, p := recheckHTTP(t, sess, finding("90035", u, rp))
		check(t, "confirmed", out, p, "")
		if len(*got) != 3 {
			t.Fatalf("got %d requests, want 3", len(*got))
		}
		for i, s := range *got {
			if s.agent != "ZAP-Custom/2.17 SiegeKit/1.0" || s.header.Get("Cookie") != "s=1" {
				t.Errorf("request %d: agent=%q cookie=%q", i, s.agent, s.header.Get("Cookie"))
			}
		}
	})

	t.Run("control collision keeps tool verdict", func(t *testing.T) {
		atk := `zj{{print "2522" "3318"}}zj`
		var firstEval string
		sess, port, got := httpSession(t, func(w http.ResponseWriter, r *http.Request) {
			if m := reGo.FindStringSubmatch(r.URL.Query().Get("q")); m != nil {
				firstEval = "zj" + m[1] + m[2] + "zj"
			}
			_, _ = fmt.Fprint(w, firstEval)
		})
		u := fmt.Sprintf("http://app.test:%s/render?q=%s", port, url.QueryEscape(atk))
		rp := &findings.Replay{Technique: findings.TemplateEval, Method: "GET", URL: u, Header: http.Header{}, Attack: atk}
		out, p := recheckHTTP(t, sess, finding("90035", u, rp))
		check(t, "kept", out, p, "")
		if len(*got) != 3 {
			t.Fatalf("got %d requests, want 3", len(*got))
		}
	})

	t.Run("mixed witness outcome keeps tool verdict", func(t *testing.T) {
		atk := `zj{{print "2522" "3318"}}zj`
		n := 0
		sess, port, got := httpSession(t, func(w http.ResponseWriter, r *http.Request) {
			n++
			if n == 1 {
				if m := reGo.FindStringSubmatch(r.URL.Query().Get("q")); m != nil {
					_, _ = fmt.Fprintf(w, "zj%s%szj", m[1], m[2])
					return
				}
			}
			_, _ = fmt.Fprint(w, "plain")
		})
		u := fmt.Sprintf("http://app.test:%s/render?q=%s", port, url.QueryEscape(atk))
		rp := &findings.Replay{Technique: findings.TemplateEval, Method: "GET", URL: u, Header: http.Header{}, Attack: atk}
		out, p := recheckHTTP(t, sess, finding("90035", u, rp))
		check(t, "kept", out, p, "")
		if len(*got) != 2 {
			t.Fatalf("got %d requests, want 2", len(*got))
		}
	})

	t.Run("server error keeps tool verdict", func(t *testing.T) {
		atk := `zj{{1234*5678}}zj`
		for _, tc := range []struct {
			name     string
			failOn   int
			status   int
			wantReqs int
		}{
			{"500 on first witness", 1, 500, 1},
			{"503 on second witness", 2, 503, 2},
			{"500 on control", 3, 500, 3},
		} {
			t.Run(tc.name, func(t *testing.T) {
				n := 0
				sess, port, got := httpSession(t, func(w http.ResponseWriter, r *http.Request) {
					n++
					if n == tc.failOn {
						w.WriteHeader(tc.status)
						_, _ = fmt.Fprint(w, "server error")
						return
					}
					if m := reMul.FindStringSubmatch(r.URL.Query().Get("q")); m != nil {
						a, _ := strconv.ParseInt(m[1], 10, 64)
						b, _ := strconv.ParseInt(m[2], 10, 64)
						_, _ = fmt.Fprintf(w, "zj%dzj", a*b)
						return
					}
					_, _ = fmt.Fprint(w, "plain")
				})
				u := fmt.Sprintf("http://app.test:%s/render?q=%s", port, url.QueryEscape(atk))
				rp := &findings.Replay{Technique: findings.TemplateEval, Method: "GET", URL: u, Header: http.Header{}, Attack: atk}
				out, p := recheckHTTP(t, sess, finding("90035", u, rp))
				check(t, "kept", out, p, "")
				if len(*got) != tc.wantReqs {
					t.Fatalf("got %d requests, want %d", len(*got), tc.wantReqs)
				}
			})
		}
	})

	t.Run("attack missing or duplicated is not sent", func(t *testing.T) {
		atk := `zj{{1234*5678}}zj`
		enc := url.QueryEscape(atk)
		for _, suffix := range []string{
			"/render?q=other",
			"/render?a=" + enc + "&b=" + enc,
		} {
			sess, port, got := httpSession(t, func(w http.ResponseWriter, _ *http.Request) {
				_, _ = fmt.Fprint(w, "ok")
			})
			u := "http://app.test:" + port + suffix
			rp := &findings.Replay{Technique: findings.TemplateEval, Method: "GET", URL: u, Header: http.Header{}, Attack: atk}
			out, p := recheckHTTP(t, sess, finding("90035", u, rp))
			check(t, "kept", out, p, "")
			if len(*got) != 0 || !strings.Contains(out[0].Message, "not in the tool's request exactly once") {
				t.Errorf("%s: got %d requests, msg=%q", suffix, len(*got), out[0].Message)
			}
		}
	})

	t.Run("witness pool exhaustion", func(t *testing.T) {
		for _, tc := range []struct {
			name   string
			attack string
			eval   func(q string) (string, bool)
		}{
			{
				name:   "go template",
				attack: `zj{{print "7319" "8647"}}zj`,
				eval: func(q string) (string, bool) {
					if m := reGo.FindStringSubmatch(q); m != nil {
						return fmt.Sprintf("zj%s%szj", m[1], m[2]), true
					}
					return "plain", false
				},
			},
			{
				name:   "multiplication pool 1",
				attack: `zj{{7319*8647}}zj`,
				eval: func(q string) (string, bool) {
					if m := reMul.FindStringSubmatch(q); m != nil {
						a, _ := strconv.ParseInt(m[1], 10, 64)
						b, _ := strconv.ParseInt(m[2], 10, 64)
						return fmt.Sprintf("zj%dzj", a*b), true
					}
					return "plain", false
				},
			},
			{
				name:   "multiplication pool 2",
				attack: `zj{{6143*9421}}zj`,
				eval: func(q string) (string, bool) {
					if m := reMul.FindStringSubmatch(q); m != nil {
						a, _ := strconv.ParseInt(m[1], 10, 64)
						b, _ := strconv.ParseInt(m[2], 10, 64)
						return fmt.Sprintf("zj%dzj", a*b), true
					}
					return "plain", false
				},
			},
			{
				name:   "django add pool 1",
				attack: `zj{{73190|add:86470}}zj`,
				eval: func(q string) (string, bool) {
					if m := reDjango.FindStringSubmatch(q); m != nil {
						a, _ := strconv.ParseInt(m[1], 10, 64)
						b, _ := strconv.ParseInt(m[2], 10, 64)
						return fmt.Sprintf("zj%dzj", a+b), true
					}
					return "plain", false
				},
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				sess, port, got := httpSession(t, func(w http.ResponseWriter, r *http.Request) {
					body, _ := tc.eval(r.URL.Query().Get("q"))
					_, _ = fmt.Fprint(w, body)
				})
				u := fmt.Sprintf("http://app.test:%s/render?q=%s", port, url.QueryEscape(tc.attack))
				rp := &findings.Replay{Technique: findings.TemplateEval, Method: "GET", URL: u, Header: http.Header{}, Attack: tc.attack}
				out, p := recheckHTTP(t, sess, finding("90035", u, rp))
				check(t, "confirmed", out, p, "")
				if len(*got) != 3 {
					t.Fatalf("got %d requests, want 3 (2 witnesses + 1 control)", len(*got))
				}
			})
		}
	})

	t.Run("java URLEncoder literal asterisk", func(t *testing.T) {
		atk := `zj{{1234*5678}}zj`
		rawQuery := "q=zj%7B%7B1234*5678%7D%7Dzj"

		t.Run("query refuted", func(t *testing.T) {
			sess, port, got := httpSession(t, func(w http.ResponseWriter, r *http.Request) {
				_, _ = fmt.Fprintf(w, "<div>no results for %s</div>", html.EscapeString(r.URL.Query().Get("q")))
			})
			u := fmt.Sprintf("http://app.test:%s/search?%s", port, rawQuery)
			rp := &findings.Replay{Technique: findings.TemplateEval, Method: "GET", URL: u, Header: http.Header{}, Attack: atk}
			out, p := recheckHTTP(t, sess, finding("90035", u, rp))
			if len(*got) == 0 {
				t.Fatalf("placed failed: got 0 requests, want 2")
			}
			check(t, "refuted", out, p, report.RefutedNoEffect)
			if len(*got) != 2 {
				t.Fatalf("got %d requests, want 2", len(*got))
			}
		})

		t.Run("query confirmed", func(t *testing.T) {
			sess, port, got := httpSession(t, func(w http.ResponseWriter, r *http.Request) {
				if m := reMul.FindStringSubmatch(r.URL.Query().Get("q")); m != nil {
					a, _ := strconv.ParseInt(m[1], 10, 64)
					b, _ := strconv.ParseInt(m[2], 10, 64)
					_, _ = fmt.Fprintf(w, "zj%dzj", a*b)
					return
				}
				_, _ = fmt.Fprint(w, "plain")
			})
			u := fmt.Sprintf("http://app.test:%s/search?%s", port, rawQuery)
			rp := &findings.Replay{Technique: findings.TemplateEval, Method: "GET", URL: u, Header: http.Header{}, Attack: atk}
			out, p := recheckHTTP(t, sess, finding("90035", u, rp))
			if len(*got) == 0 {
				t.Fatalf("placed failed: got 0 requests, want 3")
			}
			check(t, "confirmed", out, p, "")
			if len(*got) != 3 {
				t.Fatalf("got %d requests, want 3 (2 witnesses + 1 control)", len(*got))
			}
		})

		t.Run("form body confirmed", func(t *testing.T) {
			a := &app{serve: func(_ int, s sent) (int, string, http.Header) {
				vals, _ := url.ParseQuery(s.body)
				if m := reMul.FindStringSubmatch(vals.Get("q")); m != nil {
					x, _ := strconv.ParseInt(m[1], 10, 64)
					y, _ := strconv.ParseInt(m[2], 10, 64)
					return 200, fmt.Sprintf("zj%dzj", x*y), nil
				}
				return 200, "plain", nil
			}}
			u := "http://app.test:8000/search"
			rp := &findings.Replay{
				Technique: findings.TemplateEval,
				Method:    "POST",
				URL:       u,
				Header:    http.Header{"Content-Type": {"application/x-www-form-urlencoded"}},
				Body:      []byte(rawQuery),
				Attack:    atk,
			}
			out, p := recheckAll(t, a, finding("90035", u, rp))
			if len(a.got) == 0 {
				t.Fatalf("placed failed: got 0 requests, want 3")
			}
			check(t, "confirmed", out, p, "")
			if len(a.got) != 3 {
				t.Fatalf("got %d requests, want 3 (2 witnesses + 1 control)", len(a.got))
			}
		})
	})
}

func TestDecideEmptyAndTinyRate(t *testing.T) {
	if got := decide(nil, nil); got != authz.Unclear {
		t.Fatalf("decide(nil, nil) = %v, want Unclear", got)
	}
	if got := decide([]answer{{}}, nil); got != authz.Unclear {
		t.Fatalf("decide(non-empty, nil) = %v, want Unclear", got)
	}

	var slept []time.Duration
	a := &app{serve: func(_ int, _ sent) (int, string, http.Header) {
		return 200, "plain", nil
	}}
	u, err := target.Parse("http://app.test:8000/")
	if err != nil {
		t.Fatal(err)
	}
	cfg := egress.Config{Target: u, Addrs: []netip.Addr{netip.MustParseAddr("127.0.0.1")}, Version: "1.0"}
	sess := egress.NewSession(cfg, egress.Hooks{
		Send: a.send,
		Now:  func() time.Time { return time.Unix(1000, 0) },
		Sleep: func(_ context.Context, d time.Duration) error {
			slept = append(slept, d)
			return nil
		},
	})
	rp := &findings.Replay{
		Technique: findings.UserAgent,
		Method:    "GET",
		URL:       "http://app.test:8000/assets",
		Header:    http.Header{},
		Attack:    "ua",
	}
	Run(context.Background(), sess, 1e-20, []findings.Finding{finding("10104", rp.URL, rp)})
	if len(slept) == 0 {
		t.Fatal("expected Sleep to be called")
	}
	for i, d := range slept {
		if d != time.Hour {
			t.Fatalf("sleep[%d] = %v, want %v", i, d, time.Hour)
		}
	}
}
