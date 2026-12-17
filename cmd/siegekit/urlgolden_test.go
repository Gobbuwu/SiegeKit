package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/Gobbuwu/SiegeKit/internal/authz"
	"github.com/Gobbuwu/SiegeKit/internal/backend"
	"github.com/Gobbuwu/SiegeKit/internal/egress"
	"github.com/Gobbuwu/SiegeKit/internal/login"
	"github.com/Gobbuwu/SiegeKit/internal/mailcatcher"
	"github.com/Gobbuwu/SiegeKit/internal/ratelimit"
	"github.com/Gobbuwu/SiegeKit/internal/served"
	"github.com/Gobbuwu/SiegeKit/internal/target"
)

var updateGolden = flag.Bool("update-golden", false, "rewrite testdata/golden/urlcheck from this build")

// goldenEnv is what a golden scan's setup can change.
type goldenEnv struct {
	f    *fakeActive
	h    *hostPage
	repo string // a repository for --source, with a migration and a spec
}

// goldenScan is one whole URL scan whose output is pinned.
type goldenScan struct {
	name  string
	tty   bool
	input string
	env   map[string]string
	// set replaces the checks and returns the scan's arguments, the target
	// last.
	set func(t *testing.T, g *goldenEnv) []string
}

// TestURLChecksGolden pins what SiegeKit's own URL checks print, report
// and log, for every check and the exit paths a fake reaches: unavailable
// by each cause, ran, failed, host blocked before and during, and every
// confirmation prompt answered, answered wrong, and with no terminal.
// The files were recorded on main before the checks moved out of the CLI
// (plan 02, ADR 0078), so any change in them is a change in behaviour.
// An interrupt is pinned by TestURLCheckExits.
func TestURLChecksGolden(t *testing.T) {
	old := resolver
	resolver = fakeResolver{"localhost": "127.0.0.1", "abcdefghijklmnop.supabase.co": "104.18.38.10"}
	t.Cleanup(func() { resolver = old })
	t.Cleanup(func() { stdinIsTerminal = func() bool { return false } })

	const site = "http://localhost:3000/"
	wd, err := os.Getwd() // the tests below change directory
	if err != nil {
		t.Fatal(err)
	}
	only := func(ids string, args ...string) []string {
		return append(append(args, "--only", ids), site)
	}
	broke := errors.New("connection reset by peer")
	limited := login.Result{Attempts: 5, Limited: true, Signal: "429 Too Many Requests", Baseline: 401, Right: "200", URL: "http://localhost:3000/rest/user/login"}
	open := login.Result{Attempts: 20, Baseline: 401, Right: "200", URL: "http://localhost:3000/rest/user/login"}
	rateOK := ratelimit.Result{Requests: 20, Baseline: 200}
	rateLimited := ratelimit.Result{Requests: 6, Limited: true, Signal: "429", Baseline: 200, Limit: 5}
	pageRes := ratelimit.Result{Requests: 20, Baseline: 200, Accepted: 20}
	authzRes := authz.Result{ATried: 1, BTested: true, Replays: []authz.Replay{{
		Request: authz.Request{Method: "GET", Path: "/rest/basket/1"},
		A:       authz.Answer{Status: 200, Body: []byte(`{"data":{"id":1}}`)},
		B:       authz.Answer{Status: 200, Body: []byte(`{"data":{"id":1}}`)},
		None:    authz.Answer{Status: 401}, BTested: true,
		Control: authz.Answer{Status: 404, Body: []byte(`{"error":"not found"}`)},
		Again:   authz.Answer{Status: 200, Body: []byte(`{"data":{"id":1}}`)},
	}}}
	script := `const s=createClient("` + hostedBackend + `","` + anonJWT() + `");s.from("profiles").select();s.storage.from("avatars").upload("public/"+id+".png",f)`
	backendFiles := func(g *goldenEnv) {
		g.f.collected = served.Result{Files: []served.File{{Name: "001-page.html", URL: "http://localhost:3000/", Kind: served.Page}, {Name: "002-main.js", URL: "http://localhost:3000/main.js", Kind: served.Script}}}
		g.f.content = map[string]string{"002-main.js": script}
	}
	sessions := map[string]string{authz.SessionEnv: "Authorization: Bearer B", authz.SessionEnvC: "Authorization: Bearer C"}

	scans := []goldenScan{
		// login-throttle and login-spray.
		{name: "login-no-input", set: func(t *testing.T, g *goldenEnv) []string { return only("login-throttle,login-spray") }},
		{name: "login-no-password", tty: true, input: "yes\n", set: func(t *testing.T, g *goldenEnv) []string {
			return only("login-throttle,login-spray", loginArgs...)
		}},
		{name: "login-ran-limited-spray-ran", tty: true, input: "yes\n", env: map[string]string{login.PasswordEnv: "right-password"}, set: func(t *testing.T, g *goldenEnv) []string {
			useLogin(t, limited, 7, nil)
			useSpray(t, login.Result{Attempts: 20, Baseline: 401}, 20)
			return only("login-throttle,login-spray", loginArgs...)
		}},
		{name: "login-ran-open-spray-skipped", tty: true, input: "yes\n", env: map[string]string{login.PasswordEnv: "right-password"}, set: func(t *testing.T, g *goldenEnv) []string {
			useLogin(t, open, 21, nil)
			useSpray(t, login.Result{}, 0)
			return only("login-throttle,login-spray", loginArgs...)
		}},
		{name: "login-failed", tty: true, input: "yes\n", env: map[string]string{login.PasswordEnv: "right-password"}, set: func(t *testing.T, g *goldenEnv) []string {
			useLogin(t, login.Result{}, 2, broke)
			useSpray(t, login.Result{}, 0)
			return only("login-throttle,login-spray", loginArgs...)
		}},
		{name: "login-not-confirmed", tty: true, input: "no\n", env: map[string]string{login.PasswordEnv: "right-password"}, set: func(t *testing.T, g *goldenEnv) []string {
			useLogin(t, limited, 7, nil)
			return only("login-throttle,login-spray", loginArgs...)
		}},
		{name: "login-no-terminal", env: map[string]string{login.PasswordEnv: "right-password"}, set: func(t *testing.T, g *goldenEnv) []string {
			useLogin(t, limited, 7, nil)
			return only("login-throttle,login-spray", loginArgs...)
		}},
		{name: "login-authorized-host", env: map[string]string{login.PasswordEnv: "right-password"}, set: func(t *testing.T, g *goldenEnv) []string {
			useLogin(t, limited, 7, nil)
			useSpray(t, login.Result{Attempts: 20, Baseline: 401}, 20)
			return only("login-throttle,login-spray", append([]string{"--authorized-host", "localhost"}, loginArgs...)...)
		}},
		{name: "spray-blocked-before", tty: true, input: "yes\n", env: map[string]string{login.PasswordEnv: "right-password"}, set: func(t *testing.T, g *goldenEnv) []string {
			useLogin(t, limited, 7, nil)
			loginCheck = func(_ context.Context, sess *egress.Session, _ *login.Login, _ int, _ string) (login.Result, error) {
				g.h.blocked.Store(true)
				sendOn(sess, 7)
				return limited, nil
			}
			useSpray(t, login.Result{Attempts: 20, Baseline: 401}, 20)
			return only("login-throttle,login-spray", loginArgs...)
		}},
		{name: "login-profile-quick", env: map[string]string{login.PasswordEnv: "right-password"}, set: func(t *testing.T, g *goldenEnv) []string {
			return only("dast", append([]string{"--profile", "quick", "--skip", "zap,zap-active,nuclei,nuclei-intrusive,nuclei-default-login,ffuf,schemathesis,served-secrets,public-maps,setup-page"}, loginArgs...)...)
		}},

		// rate-limit.
		{name: "rate-no-input", set: func(t *testing.T, g *goldenEnv) []string { return only("rate-limit") }},
		{name: "rate-ran", tty: true, input: "yes\n", set: func(t *testing.T, g *goldenEnv) []string {
			useRateLimit(t, rateOK, nil)
			return only("rate-limit", rateArgs...)
		}},
		{name: "rate-ran-limited-post", tty: true, input: "yes\n", set: func(t *testing.T, g *goldenEnv) []string {
			useRateLimit(t, rateLimited, nil)
			return only("rate-limit", "--rate-limit-url", "http://localhost:3000/api/search", "--rate-limit-body", `{"q":"x"}`)
		}},
		{name: "rate-post-not-confirmed", set: func(t *testing.T, g *goldenEnv) []string {
			useRateLimit(t, rateLimited, nil)
			return only("rate-limit", "--rate-limit-url", "http://localhost:3000/api/search", "--rate-limit-body", `{"q":"x"}`)
		}},
		{name: "rate-failed", set: func(t *testing.T, g *goldenEnv) []string {
			useRateLimit(t, ratelimit.Result{Requests: 3}, broke)
			return only("rate-limit", rateArgs...)
		}},
		{name: "rate-blocked-before", tty: true, input: "yes\n", env: map[string]string{login.PasswordEnv: "right-password"}, set: func(t *testing.T, g *goldenEnv) []string {
			useLogin(t, open, 21, nil)
			loginCheck = func(_ context.Context, sess *egress.Session, _ *login.Login, _ int, _ string) (login.Result, error) {
				g.h.blocked.Store(true)
				sendOn(sess, 21)
				return open, nil
			}
			useRateLimit(t, rateOK, nil)
			return only("login-throttle,rate-limit", append(slices.Clone(loginArgs), rateArgs...)...)
		}},

		// reset-limit, signup-limit and code-limit.
		{name: "pages-no-input", set: func(t *testing.T, g *goldenEnv) []string { return only("reset-limit,signup-limit,code-limit") }},
		{name: "pages-ran", tty: true, input: "yes\n", set: func(t *testing.T, g *goldenEnv) []string {
			useRateLimit(t, pageRes, nil)
			return append(pageArgs, site)
		}},
		{name: "pages-failed", tty: true, input: "yes\n", set: func(t *testing.T, g *goldenEnv) []string {
			useRateLimit(t, ratelimit.Result{Requests: 2, Accepted: 2}, broke)
			return append(pageArgs, site)
		}},
		{name: "pages-catcher-down", tty: true, input: "yes\n", set: func(t *testing.T, g *goldenEnv) []string {
			useRateLimit(t, pageRes, nil)
			oldOpen := openCatcher
			openCatcher = func(context.Context, target.Resolver, *target.URL, string) (*mailcatcher.Catcher, error) {
				return nil, errors.New("the mail catcher http://localhost:8025 did not answer: connection refused")
			}
			t.Cleanup(func() { openCatcher = oldOpen })
			return append(append([]string{"--mail-catcher", "http://localhost:8025"}, pageArgs...), site)
		}},
		{name: "pages-catcher-down-mail-only", tty: true, input: "yes\n", set: func(t *testing.T, g *goldenEnv) []string {
			useRateLimit(t, pageRes, nil)
			oldOpen := openCatcher
			openCatcher = func(context.Context, target.Resolver, *target.URL, string) (*mailcatcher.Catcher, error) {
				return nil, errors.New("the mail catcher http://localhost:8025 did not answer: connection refused")
			}
			t.Cleanup(func() { openCatcher = oldOpen })
			return only("reset-limit,signup-limit", append([]string{"--mail-catcher", "http://localhost:8025"}, pageArgs...)...)
		}},
		{name: "pages-blocked-before", tty: true, input: "yes\n", set: func(t *testing.T, g *goldenEnv) []string {
			useRateLimit(t, pageRes, nil)
			stub := rateLimitCheck
			rateLimitCheck = func(ctx context.Context, sess *egress.Session, e *ratelimit.Endpoint, n int) (ratelimit.Result, error) {
				g.h.blocked.Store(true) // after the reset page, before the others
				return stub(ctx, sess, e, n)
			}
			return append(pageArgs, site)
		}},

		// served-secrets and public-maps.
		{name: "served-maps-ran", set: func(t *testing.T, g *goldenEnv) []string { return only("served-secrets,public-maps") }},
		{name: "served-maps-blocked-during-fetch", set: func(t *testing.T, g *goldenEnv) []string {
			oldCollect := servedCollect
			servedCollect = func(ctx context.Context, sess *egress.Session, rate float64, dir string, named []string) (served.Result, error) {
				g.h.blocked.Store(true)
				return oldCollect(ctx, sess, rate, dir, named)
			}
			t.Cleanup(func() { servedCollect = oldCollect })
			return only("served-secrets,public-maps")
		}},
		{name: "served-maps-fetch-failed", set: func(t *testing.T, g *goldenEnv) []string {
			oldCollect := servedCollect
			servedCollect = func(_ context.Context, sess *egress.Session, _ float64, _ string, _ []string) (served.Result, error) {
				sendOn(sess, 1)
				return served.Result{}, broke
			}
			t.Cleanup(func() { servedCollect = oldCollect })
			return only("served-secrets,public-maps")
		}},
		{name: "maps-blocked-during-probe", set: func(t *testing.T, g *goldenEnv) []string {
			oldSend := specSend
			specSend = func(ctx context.Context, cfg egress.Config, method, p string, h http.Header, body []byte, max int64) (*egress.Answer, error) {
				g.h.blocked.Store(true)
				return oldSend(ctx, cfg, method, p, h, body, max)
			}
			t.Cleanup(func() { specSend = oldSend })
			return only("public-maps")
		}},
		{name: "maps-alone-charged", set: func(t *testing.T, g *goldenEnv) []string { return only("public-maps") }},

		// backend-live and storage-write.
		{name: "backend-no-input", set: func(t *testing.T, g *goldenEnv) []string { return only("backend-live,storage-write") }},
		{name: "backend-remote-typed", tty: true, input: "abcdefghijklmnop.supabase.co\n", set: func(t *testing.T, g *goldenEnv) []string {
			backendFiles(g)
			useBackend(t, backend.Result{Tested: 2, Empty: 1, Denied: 1, Requests: 2})
			return only("backend-live", "--backend-url", hostedBackend, "--source", g.repo)
		}},
		{name: "backend-remote-wrong-host", tty: true, input: "other.example\n", set: func(t *testing.T, g *goldenEnv) []string {
			backendFiles(g)
			useBackend(t, backend.Result{})
			return only("backend-live", "--backend-url", hostedBackend)
		}},
		{name: "backend-remote-no-terminal", set: func(t *testing.T, g *goldenEnv) []string {
			backendFiles(g)
			useBackend(t, backend.Result{})
			return only("backend-live", "--backend-url", hostedBackend)
		}},
		{name: "backend-local-with-served", set: func(t *testing.T, g *goldenEnv) []string {
			backendFiles(g)
			useBackend(t, backend.Result{Tested: 1, Empty: 1, Requests: 1})
			return only("backend-live,served-secrets", "--backend-url", "http://127.0.0.1:54321")
		}},
		{name: "backend-blocked-during-fetch", set: func(t *testing.T, g *goldenEnv) []string {
			backendFiles(g)
			useBackend(t, backend.Result{})
			oldCollect := servedCollect
			servedCollect = func(ctx context.Context, sess *egress.Session, rate float64, dir string, named []string) (served.Result, error) {
				g.h.blocked.Store(true)
				return oldCollect(ctx, sess, rate, dir, named)
			}
			t.Cleanup(func() { servedCollect = oldCollect })
			return only("backend-live,storage-write", "--backend-url", "http://127.0.0.1:54321", "--storage-url", "http://127.0.0.1:54321")
		}},
		{name: "storage-host-asked-twice", tty: true, input: "abcdefghijklmnop.supabase.co\nabcdefghijklmnop.supabase.co\nwrite test files\n", set: func(t *testing.T, g *goldenEnv) []string {
			backendFiles(g)
			useBackend(t, backend.Result{Tested: 1, Empty: 1, Requests: 1})
			useStorage(t, "public")
			return only("backend-live,storage-write", "--backend-url", hostedBackend, "--storage-url", hostedBackend, "--source", g.repo)
		}},
		{name: "storage-ran-remote", tty: true, input: "abcdefghijklmnop.supabase.co\nwrite test files\n", set: func(t *testing.T, g *goldenEnv) []string {
			backendFiles(g)
			useBackend(t, backend.Result{Tested: 1, Empty: 1, Requests: 1})
			useStorage(t, "public")
			return only("backend-live,storage-write", "--backend-url", hostedBackend, "--storage-url", hostedBackend, "--source", g.repo)
		}},
		{name: "storage-remote-alone", tty: true, input: "abcdefghijklmnop.supabase.co\nwrite test files\n", set: func(t *testing.T, g *goldenEnv) []string {
			backendFiles(g)
			useStorage(t)
			return only("storage-write", "--storage-url", hostedBackend)
		}},
		{name: "storage-local-not-confirmed", tty: true, input: "no\n", set: func(t *testing.T, g *goldenEnv) []string {
			backendFiles(g)
			useStorage(t)
			return only("storage-write", "--storage-url", "http://127.0.0.1:54321")
		}},
		{name: "storage-no-terminal", set: func(t *testing.T, g *goldenEnv) []string {
			backendFiles(g)
			useStorage(t)
			return only("storage-write", "--storage-url", "http://127.0.0.1:54321")
		}},
		{name: "storage-profile-quick", set: func(t *testing.T, g *goldenEnv) []string {
			return only("storage-write", "--profile", "quick", "--storage-url", "http://127.0.0.1:54321")
		}},

		// access-control and access-control-write.
		{name: "authz-no-input", set: func(t *testing.T, g *goldenEnv) []string { return only("access-control,access-control-write") }},
		{name: "authz-zap-declined", tty: true, input: "test accounts\n", env: sessions, set: func(t *testing.T, g *goldenEnv) []string {
			useAuthz(t, authzRes, 3, nil)
			return only("access-control,zap-active", "--har", writeHAR(t, "http://localhost:3000/rest/basket/1"), "--har-user", "alice", "--source", g.repo)
		}},
		{name: "authz-ran", tty: true, input: "yes\ntest accounts\n", env: sessions, set: func(t *testing.T, g *goldenEnv) []string {
			useAuthz(t, authzRes, 3, nil)
			return only("access-control,zap-active", "--har", writeHAR(t, "http://localhost:3000/rest/basket/1"), "--har-user", "alice", "--source", g.repo)
		}},
		{name: "authz-no-sessions", tty: true, input: "test accounts\n", set: func(t *testing.T, g *goldenEnv) []string {
			useAuthz(t, authz.Result{ATried: 1}, 2, nil)
			return only("access-control", "--har", writeHAR(t, "http://localhost:3000/rest/basket/1"))
		}},
		{name: "authz-wrong-phrase", tty: true, input: "yes\n", env: sessions, set: func(t *testing.T, g *goldenEnv) []string {
			useAuthz(t, authzRes, 3, nil)
			return only("access-control,zap-active", "--har", writeHAR(t, "http://localhost:3000/rest/basket/1"))
		}},
		{name: "authz-no-terminal", env: sessions, set: func(t *testing.T, g *goldenEnv) []string {
			useAuthz(t, authzRes, 3, nil)
			return only("access-control,access-control-write", "--har", writesHAR(t), "--replay-writes")
		}},
		{name: "authz-failed", tty: true, input: "test accounts\n", env: sessions, set: func(t *testing.T, g *goldenEnv) []string {
			useAuthz(t, authz.Result{}, 2, broke)
			return only("access-control", "--har", writeHAR(t, "http://localhost:3000/rest/basket/1"))
		}},
		{name: "authz-blocked-before", tty: true, input: "test accounts\n", env: sessions, set: func(t *testing.T, g *goldenEnv) []string {
			useAuthz(t, authzRes, 3, nil)
			oldCollect := servedCollect
			servedCollect = func(ctx context.Context, sess *egress.Session, rate float64, dir string, named []string) (served.Result, error) {
				g.h.blocked.Store(true)
				return oldCollect(ctx, sess, rate, dir, named)
			}
			t.Cleanup(func() { servedCollect = oldCollect })
			return only("served-secrets,access-control", "--har", writeHAR(t, "http://localhost:3000/rest/basket/1"))
		}},
		{name: "authz-blocked-during", tty: true, input: "test accounts\n", env: sessions, set: func(t *testing.T, g *goldenEnv) []string {
			useAuthz(t, authzRes, 3, nil)
			stub := authzCheck
			authzCheck = func(ctx context.Context, sess *egress.Session, reqs []authz.Request, acc authz.Accounts, rate float64) (authz.Result, error) {
				res, _ := stub(ctx, sess, reqs, acc, rate)
				g.h.blocked.Store(true)
				return res, broke
			}
			return only("access-control", "--har", writeHAR(t, "http://localhost:3000/rest/basket/1"))
		}},
		{name: "write-ran", tty: true, input: "test accounts\nchange test data\n", env: sessions, set: func(t *testing.T, g *goldenEnv) []string {
			useAuthz(t, authz.Result{ATried: 1}, 2, nil)
			useWriteCheck(t, authz.WriteResult{}, 6)
			return only("access-control,access-control-write", "--har", writesHAR(t), "--replay-writes")
		}},
		{name: "write-not-confirmed", tty: true, input: "test accounts\nno\n", env: sessions, set: func(t *testing.T, g *goldenEnv) []string {
			useAuthz(t, authz.Result{ATried: 1}, 2, nil)
			useWriteCheck(t, authz.WriteResult{}, 6)
			return only("access-control,access-control-write", "--har", writesHAR(t), "--replay-writes")
		}},
		{name: "write-no-replay-flag", tty: true, input: "test accounts\n", set: func(t *testing.T, g *goldenEnv) []string {
			useAuthz(t, authz.Result{ATried: 1}, 2, nil)
			return only("access-control,access-control-write", "--har", writesHAR(t))
		}},
		{name: "write-blocked-before", tty: true, input: "test accounts\nchange test data\n", env: sessions, set: func(t *testing.T, g *goldenEnv) []string {
			useAuthz(t, authz.Result{ATried: 1}, 2, nil)
			useWriteCheck(t, authz.WriteResult{}, 6)
			stub := authzCheck
			authzCheck = func(ctx context.Context, sess *egress.Session, reqs []authz.Request, acc authz.Accounts, rate float64) (authz.Result, error) {
				g.h.blocked.Store(true)
				return stub(ctx, sess, reqs, acc, rate)
			}
			return only("access-control,access-control-write", "--har", writesHAR(t), "--replay-writes")
		}},

		// Every check at once: both orders, the grouped prompts and the
		// not-tested list.
		{name: "all-checks", tty: true, input: "yes\nabcdefghijklmnop.supabase.co\ntest accounts\nchange test data\nwrite test files\n",
			env: map[string]string{login.PasswordEnv: "right-password", authz.SessionEnv: "Authorization: Bearer B", authz.SessionEnvC: "Authorization: Bearer C"},
			set: func(t *testing.T, g *goldenEnv) []string {
				backendFiles(g)
				useLogin(t, limited, 7, nil)
				useSpray(t, login.Result{Attempts: 20, Baseline: 401}, 20)
				useRateLimit(t, rateOK, nil)
				useBackend(t, backend.Result{Tested: 1, Empty: 1, Requests: 1})
				useStorage(t)
				useAuthz(t, authzRes, 3, nil)
				useWriteCheck(t, authz.WriteResult{}, 6)
				args := []string{"--backend-url", hostedBackend, "--storage-url", "http://127.0.0.1:54321", "--source", g.repo,
					"--har", writesHAR(t), "--har-user", "alice", "--replay-writes"}
				args = append(append(append(args, loginArgs...), rateArgs...), pageArgs[:len(pageArgs)-2]...)
				return append(args, "--skip", "zap,nuclei,nuclei-intrusive,nuclei-default-login,ffuf,schemathesis", site)
			}},
		{name: "all-checks-profile-quick", env: map[string]string{login.PasswordEnv: "right-password"},
			set: func(t *testing.T, g *goldenEnv) []string {
				args := []string{"--profile", "quick", "--storage-url", "http://127.0.0.1:54321", "--har", writesHAR(t), "--replay-writes"}
				args = append(append(append(args, loginArgs...), rateArgs...), pageArgs[:len(pageArgs)-2]...)
				return append(args, "--skip", "zap,nuclei,ffuf,served-secrets,public-maps,setup-page,access-control", site)
			}},
		{name: "only-names-quick-skipped", set: func(t *testing.T, g *goldenEnv) []string {
			return only("access-control-write,storage-write,login-throttle", "--profile", "quick")
		}},
	}

	for _, sc := range scans {
		t.Run(sc.name, func(t *testing.T) {
			g := &goldenEnv{f: useActive(t)}
			data := useData(t)
			g.h = useHostPage(t, g.f)
			g.repo = goldenRepo(t)
			for k, v := range sc.env {
				t.Setenv(k, v)
			}
			args := append([]string{"scan", "--no-save"}, sc.set(t, g)...)
			stdinIsTerminal = func() bool { return sc.tty }
			stdin = strings.NewReader(sc.input)
			tmp := filepath.Join(data, "tmp") // inside HOME so darwin MkdirTemp uses it; every temp file must be gone at end
			if err := os.MkdirAll(tmp, 0o700); err != nil {
				t.Fatal(err)
			}
			t.Setenv("TMPDIR", tmp)
			var out, errb bytes.Buffer
			code := run(args, &out, &errb)
			if left, err := os.ReadDir(tmp); err != nil || len(left) > 0 {
				t.Errorf("temporary files left after the scan: %v %v", left, err)
			}
			got := goldenText(t, code, out.String(), errb.String(), data, sc.name == "all-checks")
			file := filepath.Join(wd, "testdata", "golden", "urlcheck", sc.name+".golden")
			if *updateGolden {
				if err := os.MkdirAll(filepath.Dir(file), 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(file, []byte(got), 0o644); err != nil {
					t.Fatal(err)
				}
				return
			}
			want, err := os.ReadFile(file)
			if err != nil {
				t.Fatalf("%v (record with -update-golden)", err)
			}
			if got != string(want) {
				t.Errorf("output differs from %s:\n%s", file, lineDiff(string(want), got))
			}
		})
	}
}

// goldenRepo is a repository for --source with one Supabase table, one
// storage folder and a spec.
func goldenRepo(t *testing.T) string {
	t.Helper()
	repo := t.TempDir()
	if err := os.MkdirAll(filepath.Join(repo, "supabase", "migrations"), 0o755); err != nil {
		t.Fatal(err)
	}
	for name, body := range map[string]string{
		filepath.Join("supabase", "migrations", "1.sql"): "create table private_notes (id int);",
		"openapi.json": testSpec,
	} {
		if err := os.WriteFile(filepath.Join(repo, name), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return repo
}

var (
	reTempDir  = regexp.MustCompile(regexp.QuoteMeta(filepath.Clean(os.TempDir())) + `/[^/\s"]+/\d+`) // Clean: macOS's TMPDIR ends in a slash
	reHostPort = regexp.MustCompile(`(localhost|127\.0\.0\.1):(\d{5})`)
	reEnvLine  = regexp.MustCompile(`(?m)^Environment: .*$`)
	reTestFile = regexp.MustCompile(`siegekit-write-test-[0-9a-f]{16}`) // storage-write's random names
)

// normalize removes what changes between runs: temporary directories,
// the host page's port, the environment line and storage-write's random
// file names.
func normalize(s string) string {
	s = reTestFile.ReplaceAllString(s, "siegekit-write-test-<random>")
	s = reTempDir.ReplaceAllString(s, "<tmp>")
	s = reHostPort.ReplaceAllString(s, "$1:<port>")
	return reEnvLine.ReplaceAllString(s, "Environment: <env>")
}

// goldenText is a scan's exit code, output, report.json (times and the
// environment left out), audit log, and with notTested the report's
// not-tested list.
func goldenText(t *testing.T, code int, stdout, stderr, data string, notTested bool) string {
	t.Helper()
	var b strings.Builder
	b.WriteString("exit: " + strconv.Itoa(code) + "\n--- stdout\n" + stdout + "--- stderr\n" + stderr)
	if raw, err := os.ReadFile(filepath.Join("siegekit-report", "report.json")); err == nil {
		var r map[string]any
		if err := json.Unmarshal(raw, &r); err != nil {
			t.Fatal(err)
		}
		if nt, ok := r["notTested"].([]any); !ok || len(nt) == 0 {
			t.Fatalf("report.json missing non-empty notTested: %v", r["notTested"])
		}
		delete(r, "started")
		delete(r, "finished")
		delete(r, "environment")
		if !notTested {
			delete(r, "notTested")
		}
		j, err := json.MarshalIndent(r, "", "  ")
		if err != nil {
			t.Fatal(err)
		}
		b.WriteString("--- report.json\n" + string(j) + "\n")
	}
	if raw, err := os.ReadFile(filepath.Join(data, "siegekit", "audit.log")); err == nil {
		b.WriteString("--- audit.log\n")
		for _, l := range strings.Split(strings.TrimSpace(string(raw)), "\n") {
			var e map[string]any
			if err := json.Unmarshal([]byte(l), &e); err != nil {
				t.Fatal(err)
			}
			delete(e, "time")
			delete(e, "environment")
			j, err := json.Marshal(e)
			if err != nil {
				t.Fatal(err)
			}
			b.WriteString(string(j) + "\n")
		}
	}
	if notTested {
		raw, err := os.ReadFile(filepath.Join("siegekit-report", "report.html"))
		if err != nil {
			t.Fatal(err)
		}
		h := string(raw)
		i := strings.Index(h, "<ul><li>The running application")
		j := strings.Index(h[max(i, 0):], "</ul>")
		if i < 0 || j < 0 {
			t.Fatal("no not-tested list in report.html")
		}
		b.WriteString("--- report.html not tested\n" + h[i:i+j+len("</ul>")] + "\n")
	}
	return normalize(b.String())
}

// lineDiff shows the first lines where want and got differ.
func lineDiff(want, got string) string {
	w, g := strings.Split(want, "\n"), strings.Split(got, "\n")
	var b strings.Builder
	n := 0
	for i := 0; i < max(len(w), len(g)) && n < 20; i++ {
		var wl, gl string
		if i < len(w) {
			wl = w[i]
		}
		if i < len(g) {
			gl = g[i]
		}
		if wl != gl {
			b.WriteString("line " + strconv.Itoa(i+1) + ":\n- " + wl + "\n+ " + gl + "\n")
			n++
		}
	}
	return b.String()
}

// TestScanHelpGolden pins the scan command's help, whose --profile entry
// lists the checks --profile quick leaves out (plan 02, Q18).
func TestScanHelpGolden(t *testing.T) {
	var out, errb bytes.Buffer
	code := run([]string{"scan", "--help"}, &out, &errb)
	got := "exit: " + strconv.Itoa(code) + "\n--- stdout\n" + out.String() + "--- stderr\n" + errb.String()
	file := filepath.Join("testdata", "golden", "scan-help.golden")
	if *updateGolden {
		if err := os.WriteFile(file, []byte(got), 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	want, err := os.ReadFile(file)
	if err != nil {
		t.Fatalf("%v (record with -update-golden)", err)
	}
	if got != string(want) {
		t.Errorf("help differs from %s:\n%s", file, lineDiff(string(want), got))
	}
}
