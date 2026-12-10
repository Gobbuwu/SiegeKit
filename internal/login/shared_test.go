package login

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Gobbuwu/SiegeKit/internal/egress"
	"github.com/Gobbuwu/SiegeKit/internal/errkind"
	"github.com/Gobbuwu/SiegeKit/internal/findings"
)

func sharedHookSession(cfg egress.Config, fn func(cfg egress.Config, method, path string, body []byte) (*egress.Answer, error)) *egress.Session {
	nowTime := time.Unix(1000, 0)
	return egress.NewSession(cfg, egress.Hooks{
		Now:   func() time.Time { return nowTime },
		Sleep: func(context.Context, time.Duration) error { return nil },
		Send: func(_ context.Context, c egress.Config, method, path string, _ http.Header, body []byte, _ int64) (*egress.Answer, error) {
			return fn(c, method, path, body)
		},
	})
}

// TestSpraySharedLimit_FormRedirect mimics Next.js + Supabase Auth: --login-page
// answers 303 to /error?code=invalid_credentials for a normal wrong login, then
// 303 to /error?code=over_request_rate_limit once limited, including from 127.0.0.2.
func TestSpraySharedLimit_FormRedirect(t *testing.T) {
	tu := mustTarget(t, "http://127.0.0.1:3100/")
	l, err := ParsePage("http://127.0.0.1:3100/login", "tester@shop.test", "email={user}&password={password}", tu)
	if err != nil {
		t.Fatal(err)
	}
	cfg := egress.Config{Target: tu, Addrs: []netip.Addr{netip.MustParseAddr("127.0.0.1")}, Version: "test"}

	var mu sync.Mutex
	var posts []struct {
		local string
		email string
	}
	wrongCount := 0
	s := sharedHookSession(cfg, func(c egress.Config, method, path string, body []byte) (*egress.Answer, error) {
		mu.Lock()
		defer mu.Unlock()
		if method == http.MethodGet && path == "/login" {
			return &egress.Answer{
				Status: 200,
				Header: http.Header{},
				Body:   []byte(`<form><input name=email type=email><input name=password type=password><button name="$ACTION_ID_1" formAction="" formEncType="multipart/form-data" formMethod="POST">Log in</button></form>`),
			}, nil
		}
		if method == http.MethodGet {
			return &egress.Answer{Status: 200, Header: http.Header{}, Body: []byte("<p>error</p>")}, nil
		}
		b := string(body)
		local := "default"
		if c.LocalAddr.IsValid() {
			local = c.LocalAddr.String()
		}
		var email string
		for _, cand := range []string{"tester@shop.test", "siegekit-nobody-1@example.com", "siegekit-nobody-2@example.com"} {
			if strings.Contains(b, cand) {
				email = cand
				break
			}
		}
		posts = append(posts, struct {
			local string
			email string
		}{local: local, email: email})

		if strings.Contains(b, right) {
			return &egress.Answer{Status: 303, Header: http.Header{"Location": {"/"}}}, nil
		}
		wrongCount++
		if wrongCount >= 3 {
			return &egress.Answer{Status: 303, Header: http.Header{"Location": {"/error?code=over_request_rate_limit"}}}, nil
		}
		return &egress.Answer{Status: 303, Header: http.Header{"Location": {"/error?code=invalid_credentials"}}}, nil
	})

	cr, err := Check(context.Background(), s, l, 10, right)
	if err != nil || !cr.Limited {
		t.Fatalf("Check: %+v, %v", cr, err)
	}
	sr, err := Spray(context.Background(), s, l, 10, cr)
	if err != nil {
		t.Fatalf("Spray: %v", err)
	}
	if !sr.Limited || sr.Attempts != 1 || !sr.SharedLimit || sr.SharedAddr != "127.0.0.2" {
		t.Fatalf("Spray result: %+v", sr)
	}
	if !strings.Contains(sr.Signal, "a login from 127.0.0.2 for another invented name got the same limited answer") {
		t.Errorf("Signal = %q", sr.Signal)
	}
	if len(posts) != 6 || posts[4].local != "default" || posts[4].email != "siegekit-nobody-1@example.com" ||
		posts[5].local != "127.0.0.2" || posts[5].email != "siegekit-nobody-2@example.com" {
		t.Fatalf("posts = %+v", posts)
	}

	// Emits shared-login-limit even when planned < DefaultAttempts.
	fs := SprayFindings(l, sr, 10)
	if len(fs) != 1 {
		t.Fatalf("SprayFindings count = %d, want 1 (%+v)", len(fs), fs)
	}
	f := fs[0]
	if f.RuleID != "shared-login-limit" || f.Severity != findings.Medium ||
		len(f.CWEs) != 1 || f.CWEs[0] != "CWE-770" ||
		f.Verdict != findings.CheckByHand || f.Blocker != findings.OutcomeUnseen ||
		f.Step == "" || f.VerdictErr() != nil ||
		len(f.Sources) != 1 || f.Sources[0].Plugin != SprayID || f.Sources[0].RuleID != "shared-login-limit" ||
		f.Location.URI != "http://127.0.0.1:3100/login" || f.Fingerprint == "" {
		t.Errorf("unexpected finding: %+v", f)
	}
	if !strings.Contains(f.Step, "NAT") || !strings.Contains(f.Step, "reverse proxy") || !strings.Contains(f.Step, "shared") {
		t.Errorf("Step missing proxy/shared guidance: %q", f.Step)
	}
	// Fingerprint must differ from spray-not-limited and rate-not-limited at the same URL.
	unlim := SprayFindings(l, Result{Attempts: DefaultAttempts, Baseline: 303, Redirect: "/error?code=invalid_credentials", URL: f.Location.URI}, DefaultAttempts)
	if len(unlim) != 1 || unlim[0].Fingerprint == f.Fingerprint {
		t.Errorf("fingerprint collision with spray-not-limited: shared=%s unlim=%+v", f.Fingerprint, unlim)
	}
	rateF := findings.Finding{RuleID: "rate-not-limited", CWEs: []string{"CWE-770"}, Location: f.Location, Family: Family}
	rateF.ComputeFingerprint()
	if rateF.Fingerprint == f.Fingerprint {
		t.Errorf("fingerprint collision with rate-not-limited on CWE-770 at %s: %s", f.Location.URI, f.Fingerprint)
	}
}

func TestSpraySharedLimit_429Status(t *testing.T) {
	l, cfg := testLogin(t)
	n := 0
	s := sharedHookSession(cfg, func(c egress.Config, _ string, _ string, body []byte) (*egress.Answer, error) {
		if strings.Contains(string(body), right) {
			return answer(200, "ok"), nil
		}
		n++
		if n >= 3 {
			return answer(429, "slow down"), nil
		}
		return answer(401, "bad"), nil
	})
	cr, err := Check(context.Background(), s, l, DefaultAttempts, right)
	if err != nil || !cr.Limited {
		t.Fatalf("Check: %+v %v", cr, err)
	}
	sr, err := Spray(context.Background(), s, l, DefaultAttempts, cr)
	if err != nil || !sr.Limited || !sr.SharedLimit || sr.SharedAddr != "127.0.0.2" {
		t.Fatalf("Spray: %+v %v", sr, err)
	}
	fs := SprayFindings(l, sr, DefaultAttempts)
	if len(fs) != 1 || fs[0].RuleID != "shared-login-limit" {
		t.Fatalf("SprayFindings: %+v", fs)
	}
}

func TestSpraySharedLimit_PerClientIP(t *testing.T) {
	l, cfg := testLogin(t)
	n := 0
	s := sharedHookSession(cfg, func(c egress.Config, _ string, _ string, body []byte) (*egress.Answer, error) {
		if strings.Contains(string(body), right) {
			return answer(200, "ok"), nil
		}
		if c.LocalAddr.IsValid() {
			return answer(401, "bad"), nil
		}
		n++
		if n >= 3 {
			return answer(429, "slow down"), nil
		}
		return answer(401, "bad"), nil
	})
	cr, err := Check(context.Background(), s, l, DefaultAttempts, right)
	if err != nil || !cr.Limited {
		t.Fatalf("Check: %+v %v", cr, err)
	}
	sr, err := Spray(context.Background(), s, l, DefaultAttempts, cr)
	if err != nil {
		t.Fatalf("Spray: %v", err)
	}
	if !sr.Limited || sr.SharedLimit || sr.Attempts != 1 || !strings.Contains(sr.Signal, "127.0.0.2 was not limited") {
		t.Fatalf("Spray: %+v", sr)
	}
	if fs := SprayFindings(l, sr, DefaultAttempts); len(fs) != 0 {
		t.Fatalf("unexpected findings for per-IP limit: %+v", fs)
	}
}

func TestSpraySharedLimit_PerAccountNoProbe(t *testing.T) {
	l, cfg := testLogin(t)
	var probed bool
	n := 0
	s := sharedHookSession(cfg, func(c egress.Config, _ string, _ string, body []byte) (*egress.Answer, error) {
		if c.LocalAddr.IsValid() {
			probed = true
		}
		if strings.Contains(string(body), right) {
			return answer(200, "ok"), nil
		}
		if strings.Contains(string(body), `"user":"tester"`) {
			n++
			if n >= 3 {
				return answer(429, "locked"), nil
			}
		}
		return answer(401, "bad"), nil
	})
	cr, err := Check(context.Background(), s, l, DefaultAttempts, right)
	if err != nil || !cr.Limited {
		t.Fatalf("Check: %+v %v", cr, err)
	}
	sr, err := Spray(context.Background(), s, l, DefaultAttempts, cr)
	if err != nil || sr.Limited || sr.SharedLimit || probed {
		t.Fatalf("Spray: %+v err=%v probed=%v", sr, err, probed)
	}
}

func TestSpraySharedLimit_BindFailureGraceful(t *testing.T) {
	l, cfg := testLogin(t)
	n := 0
	s := sharedHookSession(cfg, func(c egress.Config, _ string, _ string, body []byte) (*egress.Answer, error) {
		if c.LocalAddr.IsValid() {
			return nil, fmt.Errorf("bind %s: %w", c.LocalAddr, errkind.ErrNotSent)
		}
		if strings.Contains(string(body), right) {
			return answer(200, "ok"), nil
		}
		n++
		if n >= 3 {
			return answer(429, "slow down"), nil
		}
		return answer(401, "bad"), nil
	})
	cr, err := Check(context.Background(), s, l, DefaultAttempts, right)
	if err != nil || !cr.Limited {
		t.Fatalf("Check: %+v %v", cr, err)
	}
	sr, err := Spray(context.Background(), s, l, DefaultAttempts, cr)
	if err != nil {
		t.Fatalf("Spray should degrade gracefully on bind failure, got err=%v", err)
	}
	if !sr.Limited || sr.SharedLimit || sr.Attempts != 1 {
		t.Fatalf("Spray: %+v", sr)
	}
	if fs := SprayFindings(l, sr, DefaultAttempts); len(fs) != 0 {
		t.Fatalf("unexpected findings on bind failure: %+v", fs)
	}
}

func TestSpraySharedLimit_NonLoopbackNoProbe(t *testing.T) {
	for _, addrStr := range []string{"192.168.1.50", "::1"} {
		t.Run(addrStr, func(t *testing.T) {
			l, cfg := testLogin(t)
			cfg.Addrs = []netip.Addr{netip.MustParseAddr(addrStr)}
			var probed bool
			n := 0
			s := sharedHookSession(cfg, func(c egress.Config, _ string, _ string, body []byte) (*egress.Answer, error) {
				if c.LocalAddr.IsValid() {
					probed = true
				}
				if strings.Contains(string(body), right) {
					return answer(200, "ok"), nil
				}
				n++
				if n >= 3 {
					return answer(429, "slow down"), nil
				}
				return answer(401, "bad"), nil
			})
			cr, err := Check(context.Background(), s, l, DefaultAttempts, right)
			if err != nil || !cr.Limited {
				t.Fatalf("Check: %+v %v", cr, err)
			}
			sr, err := Spray(context.Background(), s, l, DefaultAttempts, cr)
			if err != nil || !sr.Limited || sr.SharedLimit || probed {
				t.Fatalf("Spray(%s): %+v err=%v probed=%v", addrStr, sr, err, probed)
			}
		})
	}
}

func TestSpraySharedLimit_Page429(t *testing.T) {
	tu := mustTarget(t, "http://127.0.0.1:3100/")
	l, err := ParsePage("http://127.0.0.1:3100/login", "tester@shop.test", "email={user}&password={password}", tu)
	if err != nil {
		t.Fatal(err)
	}
	cfg := egress.Config{Target: tu, Addrs: []netip.Addr{netip.MustParseAddr("127.0.0.1")}, Version: "test"}
	wrongPosts := 0
	s := sharedHookSession(cfg, func(c egress.Config, method, path string, body []byte) (*egress.Answer, error) {
		if method == http.MethodGet && path == "/login" {
			if wrongPosts >= 3 {
				return answer(429, "too many requests"), nil
			}
			return &egress.Answer{
				Status: 200,
				Header: http.Header{},
				Body:   []byte(`<form><input name=email><input name=password type=password><button name="$ACTION_ID_1" formAction="" formEncType="multipart/form-data" formMethod="POST">Log in</button></form>`),
			}, nil
		}
		if strings.Contains(string(body), right) {
			return &egress.Answer{Status: 303, Header: http.Header{"Location": {"/"}}}, nil
		}
		wrongPosts++
		return &egress.Answer{Status: 303, Header: http.Header{"Location": {"/error?code=invalid_credentials"}}}, nil
	})
	cr, err := Check(context.Background(), s, l, 10, right)
	if err != nil || !cr.Limited {
		t.Fatalf("Check: %+v %v", cr, err)
	}
	sr, err := Spray(context.Background(), s, l, 10, cr)
	if err != nil || !sr.Limited || !sr.SharedLimit || sr.SharedAddr != "127.0.0.2" {
		t.Fatalf("Spray: %+v %v", sr, err)
	}
	if fs := SprayFindings(l, sr, 10); len(fs) != 1 || fs[0].RuleID != "shared-login-limit" {
		t.Fatalf("SprayFindings: %+v", fs)
	}
}

func TestSpraySharedLimit_Target127002Uses127003(t *testing.T) {
	l, cfg := testLogin(t)
	cfg.Addrs = []netip.Addr{netip.MustParseAddr("127.0.0.2")}
	n := 0
	var gotLocal netip.Addr
	s := sharedHookSession(cfg, func(c egress.Config, _ string, _ string, body []byte) (*egress.Answer, error) {
		if c.LocalAddr.IsValid() {
			gotLocal = c.LocalAddr
		}
		if strings.Contains(string(body), right) {
			return answer(200, "ok"), nil
		}
		n++
		if n >= 3 {
			return answer(429, "slow down"), nil
		}
		return answer(401, "bad"), nil
	})
	cr, err := Check(context.Background(), s, l, DefaultAttempts, right)
	if err != nil || !cr.Limited {
		t.Fatalf("Check: %+v %v", cr, err)
	}
	sr, err := Spray(context.Background(), s, l, DefaultAttempts, cr)
	if err != nil || !sr.Limited || !sr.SharedLimit || gotLocal != netip.MustParseAddr("127.0.0.3") || sr.SharedAddr != "127.0.0.3" {
		t.Fatalf("Spray: %+v err=%v gotLocal=%v", sr, err, gotLocal)
	}
}

func TestSpraySharedLimit_RealLoopback(t *testing.T) {
	if runtime.GOOS == "darwin" {
		t.Skip("macOS lo0 has only 127.0.0.1 by default")
	}
	for _, tc := range []struct {
		name      string
		perIP     bool
		wantFound bool
	}{
		{name: "shared", perIP: false, wantFound: true},
		{name: "per-ip", perIP: true, wantFound: false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var mu sync.Mutex
			total := 0
			byIP := map[string]int{}
			var seenPeers []string
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				b, _ := io.ReadAll(r.Body)
				if strings.Contains(string(b), right) {
					w.WriteHeader(http.StatusOK)
					return
				}
				ip, _, _ := net.SplitHostPort(r.RemoteAddr)
				mu.Lock()
				seenPeers = append(seenPeers, ip)
				var cnt int
				if tc.perIP {
					byIP[ip]++
					cnt = byIP[ip]
				} else {
					total++
					cnt = total
				}
				mu.Unlock()
				if cnt >= 3 {
					w.WriteHeader(http.StatusTooManyRequests)
					return
				}
				w.WriteHeader(http.StatusUnauthorized)
			}))
			defer srv.Close()
			tu := mustTarget(t, srv.URL+"/")
			l, err := Parse(srv.URL+"/login", "tester", `{"user":"{user}","password":"{password}"}`, tu)
			if err != nil {
				t.Fatal(err)
			}
			cfg := egress.Config{Target: tu, Addrs: []netip.Addr{netip.MustParseAddr("127.0.0.1")}, Version: "test"}
			s := egress.NewSession(cfg, egress.Hooks{
				Sleep: func(context.Context, time.Duration) error { return nil },
			})
			cr, err := Check(context.Background(), s, l, DefaultAttempts, right)
			if err != nil || !cr.Limited {
				t.Fatalf("Check: %+v %v", cr, err)
			}
			sr, err := Spray(context.Background(), s, l, DefaultAttempts, cr)
			if err != nil {
				t.Fatalf("Spray: %v", err)
			}
			mu.Lock()
			peersCopy := append([]string(nil), seenPeers...)
			mu.Unlock()
			sawProbe := false
			for _, p := range peersCopy {
				if p == "127.0.0.2" {
					sawProbe = true
				}
			}
			if !sawProbe {
				t.Fatalf("server never saw 127.0.0.2 probe, saw %v", peersCopy)
			}
			fs := SprayFindings(l, sr, DefaultAttempts)
			if tc.wantFound {
				if !sr.SharedLimit || len(fs) != 1 || fs[0].RuleID != "shared-login-limit" {
					t.Fatalf("expected shared-login-limit, got sr=%+v fs=%+v", sr, fs)
				}
			} else {
				if sr.SharedLimit || len(fs) != 0 {
					t.Fatalf("expected 0 findings for per-IP limit, got sr=%+v fs=%+v", sr, fs)
				}
			}
		})
	}
}

func TestSpraySharedLimit_FlashAlreadyLimited(t *testing.T) {
	// Reproduces a flash/redirect login already limited on Check's first
	// wrong-password login (attempt 1 sets limit words on the redirected page).
	tu := mustTarget(t, "http://127.0.0.1:3100/")
	l, err := ParsePage("http://127.0.0.1:3100/session/new", "tester@shop.test", "email_address={user}&password={password}", tu)
	if err != nil {
		t.Fatal(err)
	}
	cfg := egress.Config{Target: tu, Addrs: []netip.Addr{netip.MustParseAddr("127.0.0.1")}, Version: "test"}

	var cookieVal string
	var posts int
	s := sharedHookSession(cfg, func(_ egress.Config, method, path string, body []byte) (*egress.Answer, error) {
		switch {
		case method == http.MethodGet && path == "/session/new":
			msg := ""
			if cookieVal != "" {
				msg = map[string]string{"limit": "Too many attempts, try again later."}[cookieVal]
				cookieVal = ""
			}
			body := fmt.Sprintf(`<p>%s</p><form action="/session" method="post"><input name="email_address"><input type="password" name="password"><input type="submit" value="Sign in"></form>`, msg)
			return &egress.Answer{Status: 200, Header: http.Header{}, Body: []byte(body)}, nil
		case method == http.MethodPost && path == "/session":
			posts++
			if posts == 1 && strings.Contains(string(body), right) {
				return &egress.Answer{Status: 302, Header: http.Header{"Location": {"/"}}}, nil
			}
			// Every wrong-password attempt from attempt 1 onward triggers flash=limit.
			cookieVal = "limit"
			return &egress.Answer{
				Status: 302,
				Header: http.Header{
					"Location":   {tu.Origin() + "/session/new"},
					"Set-Cookie": {"flash=limit; Path=/"},
				},
			}, nil
		default:
			return answer(404, ""), nil
		}
	})

	cr, err := Check(context.Background(), s, l, 8, right)
	if err != nil || !cr.Limited || cr.Attempts != 1 {
		t.Fatalf("Check: %+v %v", cr, err)
	}
	sr, err := Spray(context.Background(), s, l, 8, cr)
	if err != nil {
		t.Fatalf("Spray: %v", err)
	}
	if !sr.Limited || !sr.SharedLimit || sr.SharedAddr != "127.0.0.2" {
		t.Fatalf("expected SharedLimit=true for already-limited flash redirect, got %+v", sr)
	}
	if fs := SprayFindings(l, sr, 8); len(fs) != 1 || fs[0].RuleID != "shared-login-limit" {
		t.Fatalf("SprayFindings: %+v", fs)
	}
}
