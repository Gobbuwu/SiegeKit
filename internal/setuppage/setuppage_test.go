package setuppage

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/Gobbuwu/SiegeKit/internal/egress"
	"github.com/Gobbuwu/SiegeKit/internal/errkind"
	"github.com/Gobbuwu/SiegeKit/internal/findings"
	"github.com/Gobbuwu/SiegeKit/internal/report"
	"github.com/Gobbuwu/SiegeKit/internal/target"
)

func mustTarget(t *testing.T, raw string) *target.URL {
	t.Helper()
	u, err := target.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	return u
}

func testSession(t *testing.T, h http.Handler) (*target.URL, *egress.Session) {
	t.Helper()
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	tu := mustTarget(t, srv.URL+"/")
	cfg := egress.Config{
		Target:   tu,
		Addrs:    []netip.Addr{netip.MustParseAddr("127.0.0.1")},
		ReadOnly: true,
		Version:  "test",
	}
	return tu, egress.NewSession(cfg, egress.Hooks{})
}

func TestParsePaths(t *testing.T) {
	tu := mustTarget(t, "http://127.0.0.1:3000/")
	got, err := ParsePaths("/setup, /admin/init?step=1, http://127.0.0.1:3000/first-run, /setup", tu)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"/setup", "/admin/init?step=1", "/first-run"}
	if !slices.Equal(got, want) {
		t.Fatalf("got %q, want %q", got, want)
	}

	var tooMany []string
	for i := range MaxCustomPaths + 1 {
		tooMany = append(tooMany, fmt.Sprintf("/p%d", i))
	}
	for _, bad := range []string{
		"",
		"   ",
		"http://127.0.0.1:3001/setup",
		"//evil.example/setup",
		"/setup#step1",
		"setup",
		strings.Join(tooMany, ","),
	} {
		if _, err := ParsePaths(bad, tu); err == nil {
			t.Errorf("ParsePaths(%q): expected error", bad)
		}
	}
}

func TestCheckFindsOpenSetupForm(t *testing.T) {
	const wizard = `<!doctype html><html><body><h1>Initial Setup</h1><form method="post" action="/setup"><input name="admin" type="email"><input name="password" type="password"><button type="submit">Claim admin</button></form></body></html>`
	_, sess := testSession(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/setup" {
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			io.WriteString(w, wizard)
			return
		}
		http.NotFound(w, r)
	}))
	res, err := Check(context.Background(), sess, nil, nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	if res.Tried != len(DefaultPaths) || sess.Tally().Answered() != 1+len(DefaultPaths) {
		t.Fatalf("tried %d, answered %d", res.Tried, sess.Tally().Answered())
	}
	fs := Findings(res)
	if len(fs) != 1 {
		t.Fatalf("findings %+v", fs)
	}
	f := fs[0]
	if f.RuleID != "open-setup-page" || f.Severity != findings.High || f.Verdict != findings.CheckByHand || f.Blocker != findings.MaybeByDesign ||
		!slices.Equal(f.CWEs, []string{"CWE-284", "CWE-306"}) || !strings.HasSuffix(f.Location.URI, "/setup") ||
		len(f.Answers) != 1 || f.Answers[0].Status != 200 || f.Answers[0].Length != int64(len(wizard)) {
		t.Errorf("unexpected finding %+v", f)
	}
}

func TestCheckIgnoresSPACatchAll(t *testing.T) {
	var seq atomic.Int32
	_, sess := testSession(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := seq.Add(1)
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		fmt.Fprintf(w, `<!doctype html><html><head><meta name="path" content="%s"><script nonce="abcd1234ef%02d"></script></head><body><app-root></app-root></body></html>`, r.URL.Path, n)
	}))
	res, err := Check(context.Background(), sess, nil, nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	if fs := Findings(res); len(fs) != 0 {
		t.Fatalf("expected 0 findings on SPA catch-all, got %+v", fs)
	}
}

func TestCheckStaticDocsVsExplicitSetupPath(t *testing.T) {
	_, sess := testSession(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/install" {
			w.Header().Set("Content-Type", "text/html")
			io.WriteString(w, `<!doctype html><html><body><h1>Install our CLI</h1><pre>curl -fsSL https://example.com/install.sh | sh</pre></body></html>`)
			return
		}
		http.NotFound(w, r)
	}))
	// Default paths require a non-login POST form: static docs page is not reported.
	res, err := Check(context.Background(), sess, nil, nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	if fs := Findings(res); len(fs) != 0 {
		t.Fatalf("default paths: expected 0 findings on static docs, got %+v", fs)
	}
	// Explicit --setup-path /install reports a distinct 200 page even without a static form.
	res, err = Check(context.Background(), sess, []string{"/install"}, nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	fs := Findings(res)
	if len(fs) != 1 || fs[0].RuleID != "open-setup-page" || fs[0].Severity != findings.Medium || fs[0].Blocker != findings.OutcomeUnseen {
		t.Fatalf("custom path: got %+v", fs)
	}
}

func TestCheckIgnoresLoginFormAtSetupPath(t *testing.T) {
	_, sess := testSession(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/setup" {
			w.Header().Set("Content-Type", "text/html")
			io.WriteString(w, `<!doctype html><html><body><form method="post" action="/login"><input name="email"><input type="password" name="password"><button>Sign in</button></form></body></html>`)
			return
		}
		http.NotFound(w, r)
	}))
	res, err := Check(context.Background(), sess, nil, nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	if fs := Findings(res); len(fs) != 0 {
		t.Fatalf("expected 0 findings on login form, got %+v", fs)
	}
}

func TestCheckOutsiderSessionC(t *testing.T) {
	_, sess := testSession(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/setup" {
			if r.Header.Get("Authorization") != "Bearer carol" {
				http.Redirect(w, r, "/login?next=/setup", http.StatusFound)
				return
			}
			w.Header().Set("Content-Type", "text/html")
			io.WriteString(w, `<!doctype html><html><body><form method="post"><input name="admin"><button name="$ACTION_ID_setup" formMethod="POST">Finish setup</button></form></body></html>`)
			return
		}
		http.NotFound(w, r)
	}))
	res, err := Check(context.Background(), sess, nil, http.Header{"Authorization": {"Bearer carol"}}, 0)
	if err != nil {
		t.Fatal(err)
	}
	fs := Findings(res)
	if len(fs) != 1 {
		t.Fatalf("findings %+v", fs)
	}
	f := fs[0]
	if f.RuleID != "open-setup-page" || f.Severity != findings.High ||
		!slices.Equal(f.CWEs, []string{"CWE-284", "CWE-862"}) ||
		!strings.Contains(f.Message, "SIEGEKIT_SESSION_C") {
		t.Errorf("unexpected outsider finding %+v", f)
	}
}

func TestCheckGapsAndTimeoutStop(t *testing.T) {
	tu := mustTarget(t, "http://127.0.0.1:3000/")
	cfg := egress.Config{Target: tu, Addrs: []netip.Addr{netip.MustParseAddr("127.0.0.1")}, ReadOnly: true, Version: "test"}

	// 500 on /setup and TooLarge on /install become named gaps.
	sess := egress.NewSession(cfg, egress.Hooks{
		Send: func(_ context.Context, _ egress.Config, _, path string, _ http.Header, _ []byte, _ int64) (*egress.Answer, error) {
			switch path {
			case "/setup":
				return &egress.Answer{Status: 500}, nil
			case "/install":
				return &egress.Answer{Status: 200}, fmt.Errorf("%w %d bytes", egress.ErrTooLarge, MaxSize)
			default:
				return &egress.Answer{Status: 404}, nil
			}
		},
	})
	res, err := Check(context.Background(), sess, nil, nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	gaps := res.Gaps()
	if len(gaps) != 2 || gaps[0].Cause != report.GapNoAnswer || gaps[0].Path != "/setup" || gaps[1].Cause != report.GapTooLarge || gaps[1].Path != "/install" {
		t.Fatalf("gaps %+v", gaps)
	}

	// Timeout on first setup path stops probing remaining paths and skips any
	// sessionC pass rather than sending another timed-out batch or duplicating gaps.
	calls := 0
	sess = egress.NewSession(cfg, egress.Hooks{
		Send: func(_ context.Context, _ egress.Config, _, path string, _ http.Header, _ []byte, _ int64) (*egress.Answer, error) {
			calls++
			if strings.HasPrefix(path, "/siegekit-not-found-") {
				return &egress.Answer{Status: 404}, nil
			}
			return nil, fmt.Errorf("dial: %w", errkind.ErrTimeout)
		},
	})
	res, err = Check(context.Background(), sess, nil, http.Header{"Authorization": {"Bearer carol"}}, 0)
	if err != nil {
		t.Fatal(err)
	}
	if calls != 2 { // 1 control + 1 timed-out path; sessionC pass skipped
		t.Fatalf("calls %d, want 2", calls)
	}
	gaps = res.Gaps()
	if len(gaps) != len(DefaultPaths) || !strings.Contains(gaps[1].Detail, "not tried: an earlier setup path timed out") {
		t.Fatalf("timeout gaps (%d): %+v", len(gaps), gaps)
	}
}

func TestCheckLargeHeadNotTruncated(t *testing.T) {
	// A shared >2 KiB <head> on a 200 soft-404 app must not hide a real setup
	// form in <body> behind webform.Strip's 2048-byte URL truncation cap.
	head := "<head>" + strings.Repeat(`<meta name="m" content="abcdefghij">`, 90) + "</head>"
	_, sess := testSession(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		if r.URL.Path == "/_setup" {
			io.WriteString(w, `<!doctype html><html>`+head+`<body><form method="post" action="/_setup"><input name="admin"><button type="submit">Create</button></form></body></html>`)
			return
		}
		io.WriteString(w, `<!doctype html><html>`+head+`<body><h1>Not found</h1></body></html>`)
	}))
	res, err := Check(context.Background(), sess, nil, nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Hits) != 1 || res.Hits[0].Path != "/_setup" {
		t.Fatalf("hits = %+v, want [/_setup]", res.Hits)
	}
}

func TestCheckStaticCatchAllMentioningProbedPath(t *testing.T) {
	// Identical static SPA shell referencing /install in a link and containing a
	// footer POST form must still be suppressed as a catch-all, even when
	// /install is probed (default or --setup-path).
	shell := `<!doctype html><html><body><a href="/install">Install</a><form method="post" action="/newsletter"><input name="email"><button type="submit">Join</button></form></body></html>`
	_, sess := testSession(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		io.WriteString(w, shell)
	}))
	res, err := Check(context.Background(), sess, []string{"/install"}, nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Hits) != 0 {
		t.Fatalf("static catch-all referencing /install was not suppressed: %+v", res.Hits)
	}
}

func TestCheckInconclusiveControlStopsProbing(t *testing.T) {
	// If the catch-all control gets a 500 or 429 (any Inconclusive outcome),
	// Check must stop instead of turning off SPA suppression and reporting
	// false positives, and must skip the sessionC pass.
	tu := mustTarget(t, "http://127.0.0.1:3000/")
	cfg := egress.Config{Target: tu, Addrs: []netip.Addr{netip.MustParseAddr("127.0.0.1")}, ReadOnly: true, Version: "test"}
	calls := 0
	sess := egress.NewSession(cfg, egress.Hooks{
		Send: func(_ context.Context, _ egress.Config, _, path string, _ http.Header, _ []byte, _ int64) (*egress.Answer, error) {
			calls++
			if strings.HasPrefix(path, "/siegekit-not-found-") {
				return &egress.Answer{Status: 500}, nil
			}
			return &egress.Answer{
				Status: 200,
				Header: http.Header{"Content-Type": {"text/html"}},
				Body:   []byte(`<html><body><form method="post" action="/newsletter"><input name="email"></form></body></html>`),
			}, nil
		},
	})
	res, err := Check(context.Background(), sess, nil, http.Header{"Authorization": {"Bearer carol"}}, 0)
	if err != nil {
		t.Fatal(err)
	}
	if calls != 1 || len(res.Hits) != 0 || len(res.Gaps()) != len(DefaultPaths) {
		t.Fatalf("inconclusive control: calls=%d hits=%+v gaps=%d", calls, res.Hits, len(res.Gaps()))
	}
	if !strings.Contains(res.Gaps()[0].Detail, "control request") {
		t.Errorf("gap detail = %q, want mention of control request", res.Gaps()[0].Detail)
	}
}
