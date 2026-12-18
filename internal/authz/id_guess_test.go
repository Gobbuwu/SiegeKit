package authz

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/Gobbuwu/SiegeKit/internal/egress"
	"github.com/Gobbuwu/SiegeKit/internal/findings"
	"github.com/Gobbuwu/SiegeKit/internal/report"
	"github.com/Gobbuwu/SiegeKit/internal/target"
)

func TestGuessCandidatesExtractionAndExclusions(t *testing.T) {
	reqs := []Request{
		{Method: http.MethodGet, Path: "/api/rooms/room-102"},
		{Method: http.MethodGet, Path: "/api/invoices/0007"},
		{Method: http.MethodGet, Path: "/api/items?item_id=42&page=2&limit=50&offset=10&ts=1732250000&v=2"},
		// Exclusions: UUID, 16+ hex, /login2, /v1, timestamp, action path, prefetch, static.
		{Method: http.MethodGet, Path: "/ws/11111111-2222-4333-8444-555555555555"},
		{Method: http.MethodGet, Path: "/api/objects/0123456789abcdef01234567"},
		{Method: http.MethodGet, Path: "/login2"},
		{Method: http.MethodGet, Path: "/v1/status"},
		{Method: http.MethodGet, Path: "/api/events/1732250000"},
		{Method: http.MethodGet, Path: "/api/rooms/room-102/delete"},
		{Method: http.MethodGet, Path: "/api/rooms/room-105", Header: http.Header{"Next-Router-Prefetch": {"1"}}},
		{Method: http.MethodGet, Path: "/assets/app-12.js"},
		// Already present in recording: must not be re-guessed.
		{Method: http.MethodGet, Path: "/api/rooms/room-103"},
	}

	cands := idGuessCandidates(reqs, nil, nil, "")
	var paths []string
	for _, c := range cands {
		paths = append(paths, c.Path)
	}
	// room-102 neighbors: room-101, room-103 (already recorded -> skipped), room-100, room-104, room-1.
	for _, want := range []string{
		"/api/rooms/room-101",
		"/api/rooms/room-100",
		"/api/rooms/room-104",
		"/api/rooms/room-1",
		"/api/invoices/0006",
		"/api/invoices/0008",
		"/api/invoices/0001",
		"/api/items?item_id=41&page=2&limit=50&offset=10&ts=1732250000&v=2",
		"/api/items?item_id=43&page=2&limit=50&offset=10&ts=1732250000&v=2",
	} {
		if !slices.Contains(paths, want) {
			t.Errorf("missing expected guess %q in %v", want, paths)
		}
	}
	for _, forbidden := range []string{
		"/api/rooms/room-103",
		"/login1",
		"/v2/status",
		"/api/rooms/room-104/delete",
		"/api/rooms/room-106",
		"/assets/app-11.js",
		"/api/events/1732249999",
		"/api/items?item_id=42&page=1&limit=50&offset=10&ts=1732250000&v=2",
		"/api/items?item_id=42&page=2&limit=49&offset=10&ts=1732250000&v=2",
	} {
		if slices.Contains(paths, forbidden) {
			t.Errorf("unexpected excluded guess %q in %v", forbidden, paths)
		}
	}
	for _, p := range paths {
		if strings.HasPrefix(p, "/ws/") || strings.HasPrefix(p, "/api/objects/") {
			t.Errorf("UUID/hex path must not be guessed: %q", p)
		}
	}
}

func TestCheckIDGuessesOutsiderFindsUnrecordedRoomAndZeroFP(t *testing.T) {
	var guessingPhase atomic.Bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		who := map[string]string{
			"Bearer a": "alice",
			"Bearer b": "bob",
			"Bearer c": "carol",
		}[r.Header.Get("Authorization")]
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/api/rooms/room-102":
			// Shared private room: alice and bob only, carol refused.
			if who == "" {
				w.WriteHeader(http.StatusUnauthorized)
				fmt.Fprint(w, `{"error":"login"}`)
				return
			}
			if who == "carol" {
				w.WriteHeader(http.StatusForbidden)
				fmt.Fprint(w, `{"error":"forbidden"}`)
				return
			}
			fmt.Fprint(w, `{"id":"room-102","name":"ab-private","messages":["hello"]}`)
		case "/api/rooms/room-101":
			// Planted outsider leak on predictable neighbor ID: requires login, forgets membership check.
			if who == "" {
				w.WriteHeader(http.StatusUnauthorized)
				fmt.Fprint(w, `{"error":"login"}`)
				return
			}
			fmt.Fprint(w, `{"id":"room-101","name":"ops-private","messages":["launch plan"]}`)
		case "/api/own/10":
			// Properly owner-scoped: 10 belongs to alice, 9 belongs to carol!
			if who == "" {
				w.WriteHeader(http.StatusUnauthorized)
				fmt.Fprint(w, `{"error":"login"}`)
				return
			}
			if who != "alice" {
				w.WriteHeader(http.StatusForbidden)
				fmt.Fprint(w, `{"error":"forbidden"}`)
				return
			}
			fmt.Fprint(w, `{"id":10,"owner":"alice","secret":"a-order"}`)
		case "/api/own/9":
			// Carol's own private order: carol gets 200, alice gets 403 -> must NOT report!
			if who == "" {
				w.WriteHeader(http.StatusUnauthorized)
				fmt.Fprint(w, `{"error":"login"}`)
				return
			}
			if who != "carol" {
				w.WriteHeader(http.StatusForbidden)
				fmt.Fprint(w, `{"error":"forbidden"}`)
				return
			}
			fmt.Fprint(w, `{"id":9,"owner":"carol","secret":"c-order"}`)
		case "/api/public/5", "/api/public/4":
			// Public neighbor: no-login gets exact same 200 JSON without secrets -> must NOT report!
			fmt.Fprintf(w, `{"id":%q,"title":"public announcement"}`, strings.TrimPrefix(r.URL.Path, "/api/public/"))
		case "/api/already-leaked/20":
			// Already leaked on A's recorded ID -> CheckIDGuesses must NOT probe neighbors!
			if who == "" {
				w.WriteHeader(http.StatusUnauthorized)
				fmt.Fprint(w, `{"error":"login"}`)
				return
			}
			fmt.Fprint(w, `{"id":20,"note":"already leaked"}`)
		default:
			if guessingPhase.Load() && strings.HasPrefix(r.URL.Path, "/api/already-leaked/") {
				t.Errorf("already-leaked template should not be probed: %s", r.URL.Path)
			}
			// SPA 200 catch-all on /spa/room-*: returns identical shell for every ID including control.
			if strings.HasPrefix(r.URL.Path, "/spa/") {
				if who == "" {
					w.WriteHeader(http.StatusUnauthorized)
					fmt.Fprint(w, `{"error":"login"}`)
					return
				}
				w.Header().Set("Content-Type", "text/html")
				fmt.Fprint(w, `<html><body><div id="root">App Shell</div></body></html>`)
				return
			}
			w.WriteHeader(http.StatusNotFound)
			fmt.Fprint(w, `{"error":"not found"}`)
		}
	}))
	defer srv.Close()

	tu := mustTarget(t, srv.URL+"/")
	hdrA := http.Header{"Authorization": {"Bearer a"}}
	reqs := []Request{
		{Method: http.MethodGet, Path: "/api/rooms/room-102", Header: hdrA},
		{Method: http.MethodGet, Path: "/api/own/10", Header: hdrA},
		{Method: http.MethodGet, Path: "/api/public/5", Header: hdrA},
		{Method: http.MethodGet, Path: "/api/already-leaked/20", Header: hdrA},
		{Method: http.MethodGet, Path: "/spa/12", Header: hdrA},
	}
	acc := Accounts{B: http.Header{"Authorization": {"Bearer b"}}, C: http.Header{"Authorization": {"Bearer c"}}}
	cfg := egress.Config{Local: true, ReadOnly: true, Target: tu, Addrs: []netip.Addr{netip.MustParseAddr("127.0.0.1")}, Version: "test"}

	baseSess := egress.NewSession(cfg, egress.Hooks{})
	baseRes, err := Check(context.Background(), baseSess, reqs, acc, 100)
	if err != nil {
		t.Fatal(err)
	}

	guessingPhase.Store(true)
	guessSess := egress.NewSession(cfg, egress.Hooks{})
	gRes, err := CheckIDGuesses(context.Background(), guessSess, reqs, baseRes, acc, "alice", 100, target.Local)
	if err != nil {
		t.Fatal(err)
	}
	if gRes.Requests > MaxIDGuessRequests {
		t.Fatalf("exceeded MaxIDGuessRequests: got %d", gRes.Requests)
	}
	if !(Result{CTested: true, CWorkedElsewhere: gRes.CWorks()}).CWorks() {
		t.Fatalf("expected CWorks() to propagate via CWorkedElsewhere")
	}
	fs := IDGuessFindings(srv.URL, gRes, "alice")
	if len(fs) != 1 {
		b, _ := json.MarshalIndent(fs, "", "  ")
		t.Fatalf("want exactly 1 finding (/api/rooms/room-101), got %d:\n%s", len(fs), b)
	}
	f := fs[0]
	if f.RuleID != "cross-account-read" || f.Severity != findings.High || f.Verdict != findings.Confirmed ||
		f.Location.URI != srv.URL+"/api/rooms/room-101" || !slices.Contains(f.CWEs, "CWE-639") {
		t.Fatalf("unexpected finding: %+v", f)
	}
	if !strings.Contains(f.Message, SessionEnvC) || !strings.Contains(f.Message, "/api/rooms/room-102") {
		t.Errorf("message should name SIEGEKIT_SESSION_C and source path /api/rooms/room-102: %q", f.Message)
	}
	if len(f.Answers) == 0 {
		t.Errorf("finding Answers must be populated for host-block filtering")
	}

	// SPA 200 catch-all must produce an inconclusive NoControl candidate, not a finding.
	fin := report.NewFinish(ID, Family, "siegekit", "test")
	RecordIDGuessCandidates(fin, srv.URL, gRes, "alice")
	fin.Ran(len(fs))
	inc := fin.Done().Inconclusive()
	hasSPACand := false
	for _, c := range inc {
		if strings.HasPrefix(c.Path, "/spa/") && c.Cause == string(findings.NoControl) {
			hasSPACand = true
			break
		}
	}
	if !hasSPACand {
		t.Errorf("expected NoControl inconclusive candidate for SPA 200 shell, got %+v", inc)
	}
}

func TestCheckIDGuessesCapAndMatrixSanitization(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusNotFound)
		fmt.Fprint(w, `{"error":"not found"}`)
	}))
	defer srv.Close()

	tu := mustTarget(t, srv.URL+"/")
	hdrA := http.Header{"Authorization": {"Bearer a"}}
	var reqs []Request
	for i := 1; i <= 20; i++ {
		reqs = append(reqs, Request{
			Method: http.MethodGet,
			Path:   fmt.Sprintf("/api/r%d/room-10;jsessionid=s3cr3t?tok=abc", i),
			Header: hdrA,
		})
	}
	acc := Accounts{C: http.Header{"Authorization": {"Bearer c"}}}
	cfg := egress.Config{Local: true, ReadOnly: true, Target: tu, Addrs: []netip.Addr{netip.MustParseAddr("127.0.0.1")}, Version: "test"}
	sess := egress.NewSession(cfg, egress.Hooks{})
	gRes, err := CheckIDGuesses(context.Background(), sess, reqs, Result{}, acc, "alice", 1000, target.Local)
	if err != nil {
		t.Fatal(err)
	}
	if gRes.Requests != MaxIDGuessRequests || int(hits.Load()) != MaxIDGuessRequests {
		t.Fatalf("cap mismatch: gRes.Requests=%d hits=%d want=%d", gRes.Requests, hits.Load(), MaxIDGuessRequests)
	}
	if gRes.OverLimit == 0 || len(gRes.Gaps) != gRes.OverLimit {
		t.Fatalf("expected OverLimit gaps, got over=%d gaps=%d", gRes.OverLimit, len(gRes.Gaps))
	}
	for _, g := range gRes.Gaps {
		if g.Cause != report.GapOverLimit || !strings.HasPrefix(g.Detail, "GET ") {
			t.Errorf("bad gap: %+v", g)
		}
		if strings.Contains(g.Path, "jsessionid") || strings.Contains(g.Path, "s3cr3t") ||
			strings.Contains(g.Detail, "jsessionid") || strings.Contains(g.Detail, "s3cr3t") {
			t.Errorf("gap leaked matrix param: %+v", g)
		}
	}
}

func TestCheckIDGuessesRefusesDeployedAndNonReadOnly(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		fmt.Fprint(w, `{"ok":true}`)
	}))
	defer srv.Close()

	tu := mustTarget(t, srv.URL+"/")
	reqs := []Request{{Method: http.MethodGet, Path: "/api/rooms/room-102", Header: http.Header{"Authorization": {"Bearer a"}}}}
	acc := Accounts{C: http.Header{"Authorization": {"Bearer c"}}}

	for _, tc := range []struct {
		name string
		cfg  egress.Config
		mode target.Mode
	}{
		{"deployed mode", egress.Config{Local: true, ReadOnly: true, Target: tu, Addrs: []netip.Addr{netip.MustParseAddr("127.0.0.1")}, Version: "test"}, target.Deployed},
		{"non-local cfg", egress.Config{Local: false, ReadOnly: true, Target: tu, Addrs: []netip.Addr{netip.MustParseAddr("127.0.0.1")}, Version: "test"}, target.Local},
		{"verifyTLS cfg", egress.Config{Local: true, ReadOnly: true, VerifyTLS: true, Target: tu, Addrs: []netip.Addr{netip.MustParseAddr("127.0.0.1")}, Version: "test"}, target.Local},
		{"non-readonly cfg", egress.Config{Local: true, ReadOnly: false, Target: tu, Addrs: []netip.Addr{netip.MustParseAddr("127.0.0.1")}, Version: "test"}, target.Local},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sess := egress.NewSession(tc.cfg, egress.Hooks{})
			if _, err := CheckIDGuesses(context.Background(), sess, reqs, Result{}, acc, "alice", 100, tc.mode); err == nil {
				t.Fatalf("%s: expected refusal error", tc.name)
			}
		})
	}
	if hits.Load() != 0 {
		t.Fatalf("refused guards sent %d requests", hits.Load())
	}
}

func TestCheckIDGuessesNoLoginSecretAndZeroGuessesSummaryParity(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/api/profiles/2":
			fmt.Fprint(w, `{"id":2,"name":"visitor"}`)
		case "/api/profiles/1":
			fmt.Fprint(w, `{"id":1,"name":"admin","apiKey":"demo-key-value-123456"}`) // gitleaks:allow (fake test value)
		default:
			w.WriteHeader(http.StatusNotFound)
			fmt.Fprint(w, `{"error":"none"}`)
		}
	}))
	defer srv.Close()

	tu := mustTarget(t, srv.URL+"/")
	reqs := []Request{{Method: http.MethodGet, Path: "/api/profiles/2"}}
	cfg := egress.Config{Local: true, ReadOnly: true, Target: tu, Addrs: []netip.Addr{netip.MustParseAddr("127.0.0.1")}, Version: "test"}
	baseRes, err := Check(context.Background(), egress.NewSession(cfg, egress.Hooks{}), reqs, Accounts{}, 100)
	if err != nil {
		t.Fatal(err)
	}
	gRes, err := CheckIDGuesses(context.Background(), egress.NewSession(cfg, egress.Hooks{}), reqs, baseRes, Accounts{}, "alice", 100, target.Local)
	if err != nil {
		t.Fatal(err)
	}
	fs := IDGuessFindings(srv.URL, gRes, "alice")
	if len(fs) != 1 || fs[0].RuleID != "no-login-secret" || fs[0].Location.URI != srv.URL+"/api/profiles/1" || fs[0].Verdict != findings.CheckByHand {
		t.Fatalf("expected 1 no-login-secret on /api/profiles/1, got %+v", fs)
	}

	// Zero-guess summary must be byte-identical to base.Summary.
	h := &HAR{Requests: reqs}
	baseSum := baseRes.Summary(h, "alice", Count(baseRes, "alice"))
	if got := SummaryWithIDGuesses(baseRes, h, "alice", Count(baseRes, "alice"), IDGuessResult{}); got != baseSum {
		t.Errorf("zero-guess summary changed:\n got: %q\nwant: %q", got, baseSum)
	}
	if got := SummaryWithIDGuesses(baseRes, h, "alice", Count(baseRes, "alice"), gRes); !strings.Contains(got, "guessed neighbor ID(s)") {
		t.Errorf("non-zero guess summary missing note: %q", got)
	}
}

func TestCheckIDGuessesBoundaryMatrixAndSweptExclusion(t *testing.T) {
	// 1. 9-digit boundary must never overflow into 10-digit IDs.
	cands := idGuessCandidates([]Request{
		{Method: http.MethodGet, Path: "/api/rooms/room-999999999"},
		// 2. Swept route (Route != "") must be skipped to prevent token leakage and cap starvation.
		{Method: http.MethodGet, Path: "/api/harvestedTok123/items/42", Route: "/api/{token}/items/{id}"},
		// 3. Encoded matrix parameters must remain raw/escaped (no raw '/' or spaces).
		{Method: http.MethodGet, Path: "/api/rooms/room-102;x=%2F..%2Fadmin;a=b%20c"},
		// 4. Already-swept neighbor present in baseReplays must not be re-guessed.
		{Method: http.MethodGet, Path: "/api/swept/room-102"},
	}, []Replay{{
		Request: Request{Method: http.MethodGet, Path: "/api/swept/room-101", Route: "/api/swept/{id}"},
		A:       Answer{Status: 200, Body: []byte(`{"id":"room-101"}`)},
		C:       Answer{Status: 403},
		None:    Answer{Status: 401},
		CTested: true,
	}}, nil, "")
	for _, c := range cands {
		if strings.Contains(c.Path, "1000000000") || strings.Contains(c.Path, "1000000001") {
			t.Errorf("9-digit boundary overflowed into 10-digit guess: %q", c.Path)
		}
		if strings.Contains(c.Path, "harvestedTok123") {
			t.Errorf("swept route was guessed: %q", c.Path)
		}
		if c.Path == "/api/swept/room-101" {
			t.Errorf("already-tested swept URL in baseReplays was re-guessed: %q", c.Path)
		}
		if strings.Contains(c.Path, "room-101") && !strings.HasPrefix(c.Path, "/api/swept/") && c.Path != "/api/rooms/room-101;x=%2F..%2Fadmin;a=b%20c" {
			t.Errorf("encoded matrix params were corrupted: %q", c.Path)
		}
	}

	// 4. controlGuessSwap must preserve matrix parameters so a SPA requiring ;view=app
	// returns the same SPA shell on control (NoControl, 0 findings).
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		who := map[string]string{"Bearer a": "alice", "Bearer c": "carol"}[r.Header.Get("Authorization")]
		if who == "" {
			w.WriteHeader(http.StatusUnauthorized)
			fmt.Fprint(w, `{"error":"login"}`)
			return
		}
		// Require ;view=app matrix param; without it return 404 (so dropping it would false-positive!).
		if !strings.Contains(r.URL.Path, ";view=app") {
			w.WriteHeader(http.StatusNotFound)
			fmt.Fprint(w, `{"error":"missing view"}`)
			return
		}
		if r.URL.Path == "/spa/room-12;view=app" && who == "carol" {
			w.WriteHeader(http.StatusForbidden)
			fmt.Fprint(w, `{"error":"forbidden"}`)
			return
		}
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprint(w, `<html><body><div id="app">Static Shell</div></body></html>`)
	}))
	defer srv.Close()

	tu := mustTarget(t, srv.URL+"/")
	reqs := []Request{{Method: http.MethodGet, Path: "/spa/room-12;view=app", Header: http.Header{"Authorization": {"Bearer a"}}}}
	acc := Accounts{C: http.Header{"Authorization": {"Bearer c"}}}
	cfg := egress.Config{Local: true, ReadOnly: true, Target: tu, Addrs: []netip.Addr{netip.MustParseAddr("127.0.0.1")}, Version: "test"}
	baseRes, err := Check(context.Background(), egress.NewSession(cfg, egress.Hooks{}), reqs, acc, 100)
	if err != nil {
		t.Fatal(err)
	}
	gRes, err := CheckIDGuesses(context.Background(), egress.NewSession(cfg, egress.Hooks{}), reqs, baseRes, acc, "alice", 100, target.Local)
	if err != nil {
		t.Fatal(err)
	}
	if fs := IDGuessFindings(srv.URL, gRes, "alice"); len(fs) != 0 {
		t.Fatalf("SPA with matrix param false-positived (controlGuessSwap dropped ;view=app): %+v", fs)
	}
}

func TestCheckIDGuessesRate429MidConfirmCapAndBAndNoLogin(t *testing.T) {
	// 1. HTTP 429 accounting + summary note.
	srv429 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusTooManyRequests)
		fmt.Fprint(w, `{"error":"slow down"}`)
	}))
	defer srv429.Close()
	tu429 := mustTarget(t, srv429.URL+"/")
	reqs429 := []Request{{Method: http.MethodGet, Path: "/api/rooms/room-10", Header: http.Header{"Authorization": {"Bearer a"}}}}
	accC := Accounts{C: http.Header{"Authorization": {"Bearer c"}}}
	cfg429 := egress.Config{Local: true, ReadOnly: true, Target: tu429, Addrs: []netip.Addr{netip.MustParseAddr("127.0.0.1")}, Version: "test"}
	g429, err := CheckIDGuesses(context.Background(), egress.NewSession(cfg429, egress.Hooks{}), reqs429, Result{}, accC, "alice", 1000, target.Local)
	if err != nil {
		t.Fatal(err)
	}
	if g429.Rate429 != 5 {
		t.Fatalf("Rate429 = %d, want 5", g429.Rate429)
	}
	if s := SummaryWithIDGuesses(Result{}, &HAR{}, "alice", Counts{}, g429); !strings.Contains(s, "429") {
		t.Errorf("summary missing 429 note: %q", s)
	}

	// 2. Mid-confirmation cap exhaustion: 49 404s, 50th request returns 200 -> cannot send None;
	// must emit "not confirmed" gap without double-counting OverLimit ("not tried").
	var n50 atomic.Int32
	srvCap := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if n50.Add(1) == MaxIDGuessRequests {
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprint(w, `{"id":"hit","secret":"val"}`)
			return
		}
		w.WriteHeader(http.StatusNotFound)
		fmt.Fprint(w, `{"error":"none"}`)
	}))
	defer srvCap.Close()
	tuCap := mustTarget(t, srvCap.URL+"/")
	var reqsCap []Request
	for i := 1; i <= 10; i++ {
		reqsCap = append(reqsCap, Request{Method: http.MethodGet, Path: fmt.Sprintf("/api/c%d/room-10", i), Header: http.Header{"Authorization": {"Bearer a"}}})
	}
	cfgCap := egress.Config{Local: true, ReadOnly: true, Target: tuCap, Addrs: []netip.Addr{netip.MustParseAddr("127.0.0.1")}, Version: "test"}
	gCap, err := CheckIDGuesses(context.Background(), egress.NewSession(cfgCap, egress.Hooks{}), reqsCap, Result{}, accC, "alice", 1000, target.Local)
	if err != nil {
		t.Fatal(err)
	}
	if gCap.Requests != MaxIDGuessRequests || gCap.Tried != MaxIDGuessRequests || gCap.OverLimit != 0 {
		t.Fatalf("mid-confirm cap: reqs=%d tried=%d over=%d gaps=%+v", gCap.Requests, gCap.Tried, gCap.OverLimit, gCap.Gaps)
	}
	if len(gCap.Gaps) != 1 || !strings.Contains(gCap.Gaps[0].Detail, "not confirmed") {
		t.Fatalf("expected 1 'not confirmed' gap, got %+v", gCap.Gaps)
	}

	// 3. B-only probing (when C unset and B refused on recorded ID) + B's own record refusal + no-login-read.
	srvB := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		who := map[string]string{"Bearer a": "alice", "Bearer b": "bob"}[r.Header.Get("Authorization")]
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/api/b-rooms/room-102":
			if who != "alice" {
				w.WriteHeader(http.StatusForbidden)
				fmt.Fprint(w, `{"error":"forbidden"}`)
				return
			}
			fmt.Fprint(w, `{"id":"room-102","owner":"alice"}`)
		case "/api/b-rooms/room-101":
			if who == "" {
				w.WriteHeader(http.StatusUnauthorized)
				fmt.Fprint(w, `{"error":"login"}`)
				return
			}
			fmt.Fprint(w, `{"id":"room-101","note":"leaked to B"}`)
		case "/api/b-own/10":
			if who != "alice" {
				w.WriteHeader(http.StatusForbidden)
				fmt.Fprint(w, `{"error":"forbidden"}`)
				return
			}
			fmt.Fprint(w, `{"id":10,"owner":"alice"}`)
		case "/api/b-own/9":
			if who != "bob" {
				w.WriteHeader(http.StatusForbidden)
				fmt.Fprint(w, `{"error":"forbidden"}`)
				return
			}
			fmt.Fprint(w, `{"id":9,"owner":"bob"}`)
		case "/api/notes/2":
			fmt.Fprint(w, `{"id":2,"text":"public"}`)
		case "/api/notes/1":
			fmt.Fprint(w, `{"id":1,"author":"alice","text":"private draft"}`)
		default:
			w.WriteHeader(http.StatusNotFound)
			fmt.Fprint(w, `{"error":"not found"}`)
		}
	}))
	defer srvB.Close()
	tuB := mustTarget(t, srvB.URL+"/")
	hdrA := http.Header{"Authorization": {"Bearer a"}}
	cfgB := egress.Config{Local: true, ReadOnly: true, Target: tuB, Addrs: []netip.Addr{netip.MustParseAddr("127.0.0.1")}, Version: "test"}

	reqsB := []Request{
		{Method: http.MethodGet, Path: "/api/b-rooms/room-102", Header: hdrA},
		{Method: http.MethodGet, Path: "/api/b-own/10", Header: hdrA},
	}
	accB := Accounts{B: http.Header{"Authorization": {"Bearer b"}}}
	baseB, err := Check(context.Background(), egress.NewSession(cfgB, egress.Hooks{}), reqsB, accB, 100)
	if err != nil {
		t.Fatal(err)
	}
	gB, err := CheckIDGuesses(context.Background(), egress.NewSession(cfgB, egress.Hooks{}), reqsB, baseB, accB, "alice", 100, target.Local)
	if err != nil {
		t.Fatal(err)
	}
	fsB := IDGuessFindings(srvB.URL, gB, "alice")
	if len(fsB) != 1 || fsB[0].RuleID != "cross-account-read" || fsB[0].Location.URI != srvB.URL+"/api/b-rooms/room-101" {
		t.Fatalf("B-only probing: want 1 cross-account-read on /api/b-rooms/room-101, got %+v", fsB)
	}

	// No-login-read confirmation when neither B nor C is set.
	reqsNone := []Request{{Method: http.MethodGet, Path: "/api/notes/2", Header: hdrA}}
	baseNone, err := Check(context.Background(), egress.NewSession(cfgB, egress.Hooks{}), reqsNone, Accounts{}, 100)
	if err != nil {
		t.Fatal(err)
	}
	gNone, err := CheckIDGuesses(context.Background(), egress.NewSession(cfgB, egress.Hooks{}), reqsNone, baseNone, Accounts{}, "alice", 100, target.Local)
	if err != nil {
		t.Fatal(err)
	}
	fsNone := IDGuessFindings(srvB.URL, gNone, "alice")
	if len(fsNone) != 1 || fsNone[0].RuleID != "no-login-read" || fsNone[0].Location.URI != srvB.URL+"/api/notes/1" || !slices.Contains(fsNone[0].CWEs, "CWE-306") {
		t.Fatalf("no-login-read probing: want 1 no-login-read on /api/notes/1, got %+v", fsNone)
	}
}
