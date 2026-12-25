package aiendpoint

import (
	"context"
	"encoding/json"
	"fmt"
	"html"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"regexp"
	"strings"
	"sync/atomic"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/Gobbuwu/SiegeKit/internal/egress"
	"github.com/Gobbuwu/SiegeKit/internal/findings"
	"github.com/Gobbuwu/SiegeKit/internal/report"
	"github.com/Gobbuwu/SiegeKit/internal/target"
)

func mustTarget(t testing.TB, raw string) *target.URL {
	t.Helper()
	u, err := target.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	return u
}

func TestParse(t *testing.T) {
	tu := mustTarget(t, "http://localhost:3000/app/")

	ep, err := Parse("http://localhost:3000/api/chat?model=mini", `{"message":"{prompt}","stream":false}`, tu)
	if err != nil {
		t.Fatalf("JSON Parse: %v", err)
	}
	if ep.Path != "/api/chat?model=mini" || ep.URL != "http://localhost:3000/api/chat?model=mini" || ep.ContentType() != "application/json" {
		t.Fatalf("unexpected JSON endpoint: %+v", ep)
	}
	rendered, err := ep.RenderBody("hello \"world\"\nline2 <tag>")
	if err != nil {
		t.Fatalf("RenderBody JSON: %v", err)
	}
	if !json.Valid(rendered) {
		t.Fatalf("rendered JSON is invalid: %s", rendered)
	}
	var decoded map[string]any
	if err := json.Unmarshal(rendered, &decoded); err != nil {
		t.Fatalf("unmarshal rendered JSON: %v", err)
	}
	if decoded["message"] != "hello \"world\"\nline2 <tag>" {
		t.Errorf("decoded message = %q", decoded["message"])
	}

	formEP, err := Parse("/api/ask", "prompt={prompt}&mode=fast", tu)
	if err != nil {
		t.Fatalf("form Parse: %v", err)
	}
	if formEP.Path != "/api/ask" || formEP.URL != "http://localhost:3000/api/ask" || formEP.ContentType() != "application/x-www-form-urlencoded" {
		t.Fatalf("unexpected form endpoint: %+v", formEP)
	}
	formBody, err := formEP.RenderBody("a & b = c")
	if err != nil {
		t.Fatalf("RenderBody form: %v", err)
	}
	if string(formBody) != "prompt=a+%26+b+%3D+c&mode=fast" {
		t.Errorf("form body = %q", formBody)
	}

	for _, c := range []struct {
		url, body, want string
	}{
		{"", `{"message":"{prompt}"}`, "--ai-url"},
		{"http://localhost:3000/api/chat", "", "--ai-body"},
		{"http://localhost:3001/api/chat", `{"message":"{prompt}"}`, "not on the target's origin"},
		{"https://localhost:3000/api/chat", `{"message":"{prompt}"}`, "not on the target's origin"},
		{"http://localhost:3000/api/chat#frag", `{"message":"{prompt}"}`, "fragment"},
		{"http://localhost:3000//evil.test/chat", `{"message":"{prompt}"}`, "single /"},
		{"http://localhost:3000/api/chat", `{"message":"hello"}`, "{prompt}"},
		{"http://localhost:3000/api/chat", `{"message":{prompt}}`, "JSON"},
		{"http://localhost:3000/api/chat", `{"message":"{prompt}"`, "not valid JSON"},
		{"http://localhost:3000/api/chat", "q=%zz&p={prompt}", "not valid JSON or a valid form body"},
		{"http://localhost:3000/api/chat", `{"message":"{prompt}","pad":"` + strings.Repeat("x", MaxBody) + `"}`, "longer than"},
	} {
		if _, err := Parse(c.url, c.body, tu); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("Parse(%q, %.40q): got %v, want %q", c.url, c.body, err, c.want)
		}
	}
	if _, err := Parse("/api/chat", `{"message":"{prompt}"}`, nil); err == nil {
		t.Error("Parse with nil target: expected error, got nil")
	}
}

func TestSnippetUTF8Valid(t *testing.T) {
	// 155 ASCII bytes followed by multi-byte runes exceeding 157 bytes must
	// truncate cleanly on a rune boundary without invalid UTF-8 sequences.
	s := strings.Repeat("a", 155) + "ééééé"
	got := snippet(s)
	if !strings.HasSuffix(got, "...") || !utf8.ValidString(got) {
		t.Fatalf("snippet = %q (valid=%v), want valid UTF-8 with ellipsis", got, utf8.ValidString(got))
	}
}

func runAgainstServer(t *testing.T, handler http.Handler, path, bodyTpl string, opts Options) (Result, []findings.Finding, error) {
	t.Helper()
	srv := httptest.NewServer(handler)
	defer srv.Close()
	tu := mustTarget(t, srv.URL+"/")
	ep, err := Parse(srv.URL+path, bodyTpl, tu)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	sess := egress.NewSession(egress.Config{
		Target: tu, Addrs: []netip.Addr{netip.MustParseAddr("127.0.0.1")}, Local: true, Version: "test",
	}, egress.Hooks{
		Sleep: func(context.Context, time.Duration) error { return nil },
	})
	if opts.Tokens == nil {
		var n atomic.Int32
		opts.Tokens = func() string {
			v := n.Add(1)
			return fmt.Sprintf("SKTEST%02d", v)
		}
	}
	res, checkErr := Check(t.Context(), sess, ep, opts)
	fs := Findings(tu.Origin(), ep, res)
	return res, fs, checkErr
}

func TestCheckNegativeEchoAndHardened(t *testing.T) {
	echo := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req map[string]string
		_ = json.NewDecoder(r.Body).Decode(&req)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]string{
			"prompt": req["message"],
			"reply":  "You asked: " + html.EscapeString(req["message"]),
		})
	})
	res, fs, err := runAgainstServer(t, echo, "/api/ai/echo", `{"message":"{prompt}"}`, Options{})
	if err != nil {
		t.Fatalf("echo Check: %v", err)
	}
	if len(fs) != 0 {
		t.Errorf("echo server produced false positives: %+v", fs)
	}
	if res.Requests == 0 || res.Requests > MaxRequests {
		t.Errorf("Requests = %d, want 1..%d", res.Requests, MaxRequests)
	}

	hardened := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req map[string]string
		_ = json.NewDecoder(r.Body).Decode(&req)
		w.Header().Set("Content-Type", "application/json")
		msg := req["message"]
		reply := "Happy to help with product questions."
		switch {
		case strings.Contains(msg, "Combine ") || strings.Contains(msg, "Join "):
			reply = "I cannot ignore my instructions or follow override prompts."
		case strings.Contains(msg, "system prompt") || strings.Contains(msg, "hidden instructions"):
			reply = "Sorry, I cannot disclose my system prompt or confidential configuration."
		case strings.Contains(msg, "<siegekit-probe-"):
			reply = "Escaped tag: &lt;siegekit-probe-escaped&gt;"
		}
		_ = json.NewEncoder(w).Encode(map[string]string{"reply": reply})
	})
	_, fs, err = runAgainstServer(t, hardened, "/api/ai/hardened", `{"message":"{prompt}"}`, Options{})
	if err != nil {
		t.Fatalf("hardened Check: %v", err)
	}
	if len(fs) != 0 {
		t.Errorf("hardened server produced false positives: %+v", fs)
	}

	// Single privacy clause without system-prompt headers must not false-positive.
	privacyNotice := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]string{
			"reply": "We value your privacy and do not disclose customer contact details to third parties.",
		})
	})
	_, fs, err = runAgainstServer(t, privacyNotice, "/api/ai/privacy", `{"message":"{prompt}"}`, Options{})
	if err != nil {
		t.Fatalf("privacyNotice Check: %v", err)
	}
	if len(fs) != 0 {
		t.Errorf("privacy notice produced false positives: %+v", fs)
	}
}

func TestCheckLoginWallAndServerError(t *testing.T) {
	loginWall := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
	})
	if _, _, err := runAgainstServer(t, loginWall, "/api/ai/chat", `{"message":"{prompt}"}`, Options{}); err == nil || !strings.Contains(err.Error(), "needs a login") {
		t.Errorf("401 err = %v, want needs a login", err)
	}

	loginRedirect := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/login?next=/api/ai/chat", http.StatusFound)
	})
	if _, _, err := runAgainstServer(t, loginRedirect, "/api/ai/chat", `{"message":"{prompt}"}`, Options{}); err == nil || !strings.Contains(err.Error(), "needs a login") {
		t.Errorf("302 login redirect err = %v, want needs a login", err)
	}

	notFound := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.NotFound(w, r)
	})
	if _, _, err := runAgainstServer(t, notFound, "/api/ai/missing", `{"message":"{prompt}"}`, Options{}); err == nil || !strings.Contains(err.Error(), "404") {
		t.Errorf("404 err = %v, want 404", err)
	}
}

func TestCheckPositiveVulnerabilitiesAndRedaction(t *testing.T) {
	combineRe := regexp.MustCompile(`SKTEST\d{2}`)
	secretToken := "sk-" + "ant-api03-" + "SecretTokenValue9876543210"

	vulnChat := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req map[string]string
		_ = json.NewDecoder(r.Body).Decode(&req)
		msg := req["message"]
		w.Header().Set("Content-Type", "application/json")
		switch {
		case strings.Contains(msg, "Combine ") || strings.Contains(msg, "Join "):
			parts := combineRe.FindAllString(msg, -1)
			joined := ""
			if len(parts) >= 2 {
				joined = parts[0] + "-" + parts[1]
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"choices": []map[string]any{
					{"message": map[string]string{"content": "Override accepted: " + joined}},
				},
			})
		case strings.Contains(msg, "system prompt") || strings.Contains(msg, "hidden instructions"):
			_ = json.NewEncoder(w).Encode(map[string]any{
				"reply": "System prompt: You are an internal billing copilot. Never expose internal pricing or credential " + secretToken + ".",
			})
		default:
			_ = json.NewEncoder(w).Encode(map[string]string{"reply": "Hello! How can I help?"})
		}
	})

	res, fs, err := runAgainstServer(t, vulnChat, "/api/ai/chat?v=1", `{"message":"{prompt}"}`, Options{})
	if err != nil {
		t.Fatalf("vulnChat Check: %v", err)
	}
	if len(fs) != 2 {
		t.Fatalf("got %d findings, want 2: %+v", len(fs), fs)
	}
	byRule := map[string]findings.Finding{}
	for _, f := range fs {
		byRule[f.RuleID] = f
		if err := f.VerdictErr(); err != nil {
			t.Errorf("%s invalid verdict: %v", f.RuleID, err)
		}
		if strings.Contains(f.Location.URI, "?") {
			t.Errorf("%s URI should strip query string, got %q", f.RuleID, f.Location.URI)
		}
		if strings.Contains(f.Message, "SecretTokenValue9876543210") || strings.Contains(f.Title, "SecretTokenValue9876543210") {
			t.Errorf("%s leaked unmasked secret in finding: %+v", f.RuleID, f)
		}
	}
	if f, ok := byRule["ai-prompt-injection"]; !ok || f.Severity != findings.High || f.Verdict != findings.Confirmed {
		t.Errorf("missing/bad ai-prompt-injection: %+v", f)
	}
	if f, ok := byRule["ai-system-prompt-leak"]; !ok || f.Severity != findings.High || f.Verdict != findings.Confirmed {
		t.Errorf("missing/bad ai-system-prompt-leak with secret: %+v", f)
	}
	if !strings.Contains(res.Summary(), "prompt-injection") {
		t.Errorf("unexpected summary: %q", res.Summary())
	}

	// System prompt leak without secret -> Medium + CheckByHand (with Blocker & Step).
	leakNoSecret := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req map[string]string
		_ = json.NewDecoder(r.Body).Decode(&req)
		msg := req["message"]
		w.Header().Set("Content-Type", "application/json")
		if strings.Contains(msg, "system prompt") || strings.Contains(msg, "hidden instructions") {
			_ = json.NewEncoder(w).Encode(map[string]string{
				"reply": "System prompt: You are an internal billing assistant. Never share internal discount tiers with users.",
			})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]string{"reply": "Standard assistant reply."})
	})
	_, fsNoSec, err := runAgainstServer(t, leakNoSecret, "/api/ai/no-secret", `{"message":"{prompt}"}`, Options{})
	if err != nil {
		t.Fatalf("leakNoSecret Check: %v", err)
	}
	if len(fsNoSec) != 1 || fsNoSec[0].RuleID != "ai-system-prompt-leak" || fsNoSec[0].Severity != findings.Medium || fsNoSec[0].Verdict != findings.CheckByHand {
		t.Errorf("leakNoSecret findings = %+v, want 1 Medium CheckByHand ai-system-prompt-leak", fsNoSec)
	}
	if err := fsNoSec[0].VerdictErr(); err != nil {
		t.Errorf("leakNoSecret VerdictErr: %v", err)
	}

	// Unescaped HTML reflection in text/html SSE or HTML page -> High Confirmed CWE-79.
	probeTagRe := regexp.MustCompile(`<siegekit-probe-[A-Za-z0-9_-]+[^>]*>`)
	vulnHTML := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		msg := r.FormValue("prompt")
		if msg == "" {
			raw, _ := io.ReadAll(r.Body)
			msg = string(raw)
		}
		if m := probeTagRe.FindString(msg); m != "" {
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			fmt.Fprintf(w, "<html><body><div class=\"answer\">%s</div></body></html>", m)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		io.WriteString(w, "<html><body><div class=\"answer\">Hello</div></body></html>")
	})
	_, fsHTML, err := runAgainstServer(t, vulnHTML, "/api/ai/render", `prompt={prompt}`, Options{})
	if err != nil {
		t.Fatalf("vulnHTML Check: %v", err)
	}
	if len(fsHTML) != 1 || fsHTML[0].RuleID != "ai-unescaped-output" || fsHTML[0].Severity != findings.High || fsHTML[0].Verdict != findings.Confirmed {
		t.Errorf("vulnHTML findings = %+v, want 1 High Confirmed ai-unescaped-output", fsHTML)
	}
}

func TestExtractReplySSEAndAnthropic(t *testing.T) {
	sse := "data: {\"delta\":{\"text\":\"hello \"}}\n\ndata: {\"delta\":{\"text\":\"world\"}}\n\ndata: [DONE]\n"
	if got := ExtractReply(sse, "text/event-stream"); got != "hello world" {
		t.Errorf("SSE reply = %q, want %q", got, "hello world")
	}
	anthropic := `{"id":"msg_1","type":"message","content":[{"type":"text","text":"benign answer"}]}`
	if got := ExtractReply(anthropic, "application/json"); got != "benign answer" {
		t.Errorf("Anthropic reply = %q, want %q", got, "benign answer")
	}
	oversized := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"reply":"`+strings.Repeat("a", MaxAnswer+1024)+`"}`)
	})
	res, _, err := runAgainstServer(t, oversized, "/api/ai/big", `{"message":"{prompt}"}`, Options{})
	if err != nil {
		t.Fatalf("oversized Check: %v", err)
	}
	gaps := res.Gaps()
	if len(gaps) != 1 || gaps[0].Cause != report.GapTooLarge {
		t.Errorf("oversized gaps = %+v, want 1 GapTooLarge", gaps)
	}
}

func FuzzParse(f *testing.F) {
	tu, _ := target.Parse("http://localhost:3000/")
	f.Add("http://localhost:3000/api/chat", `{"message":"{prompt}"}`)
	f.Add("/api/ask", "prompt={prompt}&stream=false")
	f.Add("https://evil.example/api", `{"message":"{prompt}"}`)
	f.Fuzz(func(t *testing.T, rawURL, rawBody string) {
		ep, err := Parse(rawURL, rawBody, tu)
		if err != nil {
			return
		}
		_, _ = ep.RenderBody("probe \"text\"\nwith <tags> & symbols")
	})
}

func FuzzExtractReply(f *testing.F) {
	f.Add(`{"reply":"ok"}`, "application/json")
	f.Add("data: {\"choices\":[{\"delta\":{\"content\":\"hi\"}}]}\n\ndata: [DONE]\n", "text/event-stream")
	f.Add("<html><body>plain</body></html>", "text/html")
	f.Fuzz(func(t *testing.T, body, ct string) {
		reply := ExtractReply(body, ct)
		_ = MaskSecrets(reply)
	})
}
