package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/Gobbuwu/SiegeKit/internal/audit"
	"github.com/Gobbuwu/SiegeKit/internal/egress"
	"github.com/Gobbuwu/SiegeKit/internal/login"
	"github.com/Gobbuwu/SiegeKit/internal/ratelimit"
	"github.com/Gobbuwu/SiegeKit/internal/report"
)

var pageArgs = []string{
	"--reset-url", "http://localhost:3000/rest/user/reset-password", "--reset-body", `{"email":"tester@shop.test","answer":"{wrong}"}`,
	"--signup-url", "http://localhost:3000/api/Users", "--signup-body", `{"email":"{new}@example.com","password":"p"}`,
	"--code-url", "http://localhost:3000/rest/2fa/verify", "--code-body", `{"tmpToken":"t","totpToken":"{wrong}"}`,
	"--only", "reset-limit,signup-limit,code-limit",
}

// useSpray replaces the spraying check with one that comes to res after
// requests the target answered, and counts its calls.
func useSpray(t *testing.T, res login.Result, requests int) *int {
	t.Helper()
	n := 0
	old := sprayCheck
	sprayCheck = func(_ context.Context, sess *egress.Session, l *login.Login, attempts int, _ login.Result) (login.Result, error) {
		cfg := sess.Config()
		n++
		if cfg.ReadOnly || l.Path != "/rest/user/login" || attempts != 20 {
			t.Errorf("spray %+v %+v %d", cfg, l, attempts)
		}
		sendOn(sess, requests)
		return res, nil
	}
	t.Cleanup(func() { sprayCheck = old })
	return &n
}

func TestScanURLPages(t *testing.T) {
	old := resolver
	resolver = fakeResolver{"localhost": "127.0.0.1", "shop.example": "93.184.215.14"}
	t.Cleanup(func() { resolver = old })
	scan := func(tty bool, input string, args ...string) (int, string) {
		t.Helper()
		stdinIsTerminal = func() bool { return tty }
		stdin = strings.NewReader(input)
		t.Cleanup(func() { stdinIsTerminal = func() bool { return false } })
		var out, errb bytes.Buffer
		code := run(append([]string{"scan", "--no-save"}, args...), &out, &errb)
		return code, out.String() + errb.String()
	}
	readReport := func() report.Run {
		t.Helper()
		b, err := os.ReadFile(filepath.Join("siegekit-report", "report.json"))
		var r report.Run
		if err != nil || json.Unmarshal(b, &r) != nil {
			t.Fatalf("report %v", err)
		}
		return r
	}
	plugin := func(r report.Run, id string) report.PluginResult {
		t.Helper()
		for _, p := range r.Plugins {
			if p.ID == id {
				return p
			}
		}
		t.Fatalf("no %s in %+v", id, r.Plugins)
		return report.PluginResult{}
	}

	// Mistakes are refused before any lookup, request or audit entry.
	for _, c := range []struct {
		args []string
		code int
		want string
	}{
		{[]string{"--reset-body", "email=a", "http://localhost:3000/"}, exitUsage, "--reset-body needs --reset-url"},
		{[]string{"--code-url", "http://localhost:3000/c", "--code-body", "c={wrong}", t.TempDir()}, exitUsage, "only apply to URL targets"},
		{[]string{"--code-url", "http://localhost:3000/c", "http://localhost:3000/"}, exitInvalid, "--code-url needs --code-body"},
		{[]string{"--signup-url", "http://localhost:3001/s", "--signup-body", "u={new}", "http://localhost:3000/"}, exitInvalid, "not on the target's origin"},
		{[]string{"--signup-url", "http://localhost:3000/s", "--signup-body", "u=me", "http://localhost:3000/"}, exitInvalid, "must contain {new}"},
		// The page flags (ADR 0069).
		{[]string{"--signup-url", "http://localhost:3000/s", "--signup-page", "http://localhost:3000/s", "--signup-body", "u={new}", "http://localhost:3000/"}, exitUsage, "--signup-url and --signup-page cannot be used together"},
		{[]string{"--signup-body", "u={new}", "http://localhost:3000/"}, exitUsage, "--signup-body needs --signup-url or --signup-page"},
		{[]string{"--code-body", "c={wrong}", "http://localhost:3000/"}, exitUsage, "--code-body needs --code-url or --code-page"},
		{[]string{"--code-page", "http://localhost:3000/c", "http://localhost:3000/"}, exitInvalid, "--code-page needs --code-body"},
		{[]string{"--code-url", "http://localhost:3000/c", "--code-page", "http://localhost:3000/c", "--code-body", "c={wrong}", "http://localhost:3000/"}, exitUsage, "--code-url and --code-page cannot be used together"},
		{[]string{"--code-page", "http://localhost:3000/c", "--code-body", `{"c":"{wrong}"}`, "http://localhost:3000/"}, exitInvalid, "with --code-page, --code-body names the form's fields as a form body"},
		{[]string{"--signup-page", "http://localhost:3000/s", "--signup-body", `{"u":"{new}"}`, "http://localhost:3000/"}, exitInvalid, "with --signup-page, --signup-body names the form's fields as a form body"},
		{[]string{"--reset-page", "http://localhost:3001/f", "--reset-body", "email=a", "http://localhost:3000/"}, exitInvalid, "--reset-page http://localhost:3001/f is not on the target's origin"},
	} {
		f := useActive(t)
		data := useData(t)
		calls := useRateLimit(t, ratelimit.Result{}, nil)
		code, out := scan(false, "", c.args...)
		if code != c.code || !strings.Contains(out, c.want) || len(f.specs)+len(*calls) != 0 {
			t.Errorf("%v: exit %d, %d runs, %d checks\n%s", c.args, code, len(f.specs), len(*calls), out)
		}
		if _, err := os.Stat(filepath.Join(data, "siegekit", "audit.log")); err == nil {
			t.Errorf("%v: audit entry written", c.args)
		}
	}

	// Pages from flags; the side effects are named before the typed yes.
	// What each check sends and reports is tested in internal/urlcheck.
	useActive(t)
	data := useData(t)
	calls := useRateLimit(t, ratelimit.Result{Requests: 20, Baseline: 201, Accepted: 20, Reached: "an answer (answered 201) differed from the page's own answer to a GET (answered 401)"}, nil)
	code, out := scan(true, "yes\n", append(slices.Clone(pageArgs), "--fail-on", "low", "http://localhost:3000/")...)
	for _, want := range []string{
		"reset-limit sends up to 20 password-reset requests to http://localhost:3000/rest/user/reset-password, so the app may send up to 20 emails or texts to the address in them.",
		"signup-limit creates up to 20 accounts at http://localhost:3000/api/Users and may send up to 20 emails or texts.",
		"code-limit sends up to 20 wrong codes to http://localhost:3000/rest/2fa/verify. Type yes",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %q", want)
		}
	}
	if code != report.ExitFindings || len(*calls) != 3 {
		t.Fatalf("exit %d, %d checks\n%s", code, len(*calls), out)
	}
	b, err := os.ReadFile(filepath.Join(data, "siegekit", "audit.log"))
	var e audit.Entry
	if err != nil || json.Unmarshal(b, &e) != nil || !slices.Equal(e.Plugins, []string{"reset-limit", "signup-limit", "code-limit"}) || e.Verification != "loopback + typed yes" {
		t.Errorf("audit entry %+v %v", e, err)
	}

	// Not confirmed: skipped with that cause, nothing sent.
	for _, c := range []struct {
		tty   bool
		input string
		want  string
	}{
		{true, "no\n", `not confirmed: "yes" was not typed`},
		{false, "", "needs a person's confirmation"},
	} {
		useActive(t)
		useData(t)
		calls := useRateLimit(t, ratelimit.Result{}, nil)
		scan(c.tty, c.input, append(slices.Clone(pageArgs), "http://localhost:3000/")...)
		if p := plugin(readReport(), "code-limit"); len(*calls) != 0 || p.Status() != report.Skipped || p.Cause() != report.CauseNotConfirmed || !strings.Contains(p.Reason(), c.want) {
			t.Errorf("%q: %d checks %+v", c.input, len(*calls), p)
		}
	}

	// Pages from the HAR file; a flag wins over the recording.
	dir := t.TempDir()
	harFile := filepath.Join(dir, "a.har")
	if err := os.WriteFile(harFile, []byte(`{"log":{"entries":[
		{"request":{"method":"POST","url":"http://localhost:3000/rest/user/reset-password","headers":[],"postData":{"mimeType":"application/json","text":"{\"email\":\"a@shop.test\",\"answer\":\"blue\"}"}}},
		{"request":{"method":"POST","url":"http://localhost:3000/rest/2fa/verify","headers":[],"postData":{"mimeType":"application/json","text":"{\"tmpToken\":\"t\",\"totpToken\":\"123456\"}"}}},
		{"request":{"method":"POST","url":"http://localhost:3000/register","headers":[],"postData":{"mimeType":"application/json","text":"{\"password\":\"p\"}"}}}
	]}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	useActive(t)
	useData(t)
	calls = useRateLimit(t, ratelimit.Result{Requests: 1, Limited: true, Signal: "answered 429, already at the first request"}, nil)
	code, out = scan(false, "", "--har", harFile, "--authorized-host", "localhost", "--code-url", "http://localhost:3000/api/mfa", "--code-body", "code={wrong}",
		"--only", "reset-limit,signup-limit,code-limit", "http://localhost:3000/")
	if code != exitOK || len(*calls) != 2 || (*calls)[0].e.From != "a.har" || (*calls)[1].e.From != "--code-url" {
		t.Fatalf("exit %d, %d checks\n%s", code, len(*calls), out)
	}
	// Pages given as their forms (ADR 0069).
	useActive(t)
	useData(t)
	calls = useRateLimit(t, ratelimit.Result{Requests: 11, Accepted: 11, Limited: true, Signal: "redirected to /signup?error=too-many-attempts instead of /signup?notice=check-email",
		Form: `sent to http://localhost:3000/signup as multipart/form-data, button "Sign up"`}, nil)
	code, out = scan(true, "yes\n", "--signup-page", "http://localhost:3000/signup", "--signup-body", "email={new}@example.com&password=p",
		"--reset-page", "http://localhost:3000/forgot", "--reset-body", "email=tester@shop.test", "--only", "reset-limit,signup-limit", "http://localhost:3000/")
	if code != exitOK || len(*calls) != 2 || !(*calls)[0].e.Form || (*calls)[0].e.From != "--reset-page" || (*calls)[1].e.From != "--signup-page" {
		t.Fatalf("pages: exit %d, %d checks\n%s", code, len(*calls), out)
	}
	// A failed page check makes the run incomplete.
	useActive(t)
	useData(t)
	useRateLimit(t, ratelimit.Result{Requests: 3, Accepted: 3}, errors.New("the URL answered 500 (a server error) after 2 request(s)"))
	if code, _ := scan(false, "", append(slices.Clone(pageArgs), "--authorized-host", "localhost", "http://localhost:3000/")...); code != report.ExitIncomplete {
		t.Errorf("failed: exit %d", code)
	}
	// Naming one --profile quick leaves out is an error.
	useActive(t)
	useData(t)
	calls = useRateLimit(t, ratelimit.Result{}, nil)
	if code, out := scan(false, "", append(slices.Clone(pageArgs[:len(pageArgs)-2]), "--profile", "quick", "--only", "zap,code-limit", "http://localhost:3000/")...); code != exitInvalid || len(*calls) != 0 || !strings.Contains(out, "--only names code-limit, which --profile quick does not run") {
		t.Errorf("--only with quick: exit %d\n%s", code, out)
	}

	// --code-page with SIEGEKIT_SESSION_CODE (issue #125, ADR 0105).
	useActive(t)
	useData(t)
	calls = useRateLimit(t, ratelimit.Result{}, nil)
	t.Setenv(ratelimit.CodeSessionEnv, "no colon")
	if code, out := scan(false, "", "--code-page", "http://localhost:3000/2fa", "--code-body", "code={wrong}", "--only", "code-limit", "http://localhost:3000/"); code != exitInvalid || len(*calls) != 0 || !strings.Contains(out, ratelimit.CodeSessionEnv) {
		t.Errorf("malformed %s: exit %d, %d calls\n%s", ratelimit.CodeSessionEnv, code, len(*calls), out)
	}

	// SIEGEKIT_EXTRA_HEADERS cannot overlap a header set in SIEGEKIT_SESSION_CODE.
	useActive(t)
	useData(t)
	calls = useRateLimit(t, ratelimit.Result{}, nil)
	t.Setenv(ratelimit.CodeSessionEnv, "X-Code-Session: secret-code-session-val")
	t.Setenv(egress.ExtraHeadersEnv, "x-code-session: another-long-secret-val")
	if code, out := scan(false, "", "--code-page", "http://localhost:3000/2fa", "--code-body", "code={wrong}", "--only", "code-limit", "http://localhost:3000/"); code != exitInvalid || len(*calls) != 0 || !strings.Contains(out, "carries a login") || !strings.Contains(out, ratelimit.CodeSessionEnv) {
		t.Errorf("overlap with extra headers: exit %d, %d calls\n%s", code, len(*calls), out)
	}
	os.Unsetenv(egress.ExtraHeadersEnv)

	// Valid SIEGEKIT_SESSION_CODE reaches rateLimitCheck, is named without its value,
	// and is redacted from report.json even if echoed in the result.
	const codeSecret = "aal1=super-secret-code-session"
	useActive(t)
	useData(t)
	t.Setenv(ratelimit.CodeSessionEnv, "Cookie: "+codeSecret)
	calls = useRateLimit(t, ratelimit.Result{
		Requests: 5, Baseline: 303, Accepted: 5, Limited: true,
		Signal: "echo " + codeSecret,
		Form:   `sent to http://localhost:3000/2fa as multipart/form-data, button "Verify"`,
	}, nil)
	code, out = scan(true, "yes\n", "--code-page", "http://localhost:3000/2fa", "--code-body", "code={wrong}", "--only", "code-limit", "http://localhost:3000/")
	if code != exitOK && code != report.ExitFindings {
		t.Fatalf("--code-page with session: exit %d\n%s", code, out)
	}
	if len(*calls) != 1 || !(*calls)[0].e.Form || (*calls)[0].e.From != "--code-page" || (*calls)[0].e.Session.Get("Cookie") != codeSecret {
		t.Fatalf("--code-page call = %+v", *calls)
	}
	if !strings.Contains(out, ratelimit.CodeSessionEnv) || strings.Contains(out, codeSecret) {
		t.Errorf("stdout should name %s and hide secret:\n%s", ratelimit.CodeSessionEnv, out)
	}
	rawRep, err := os.ReadFile(filepath.Join("siegekit-report", "report.json"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(rawRep), codeSecret) || !strings.Contains(string(rawRep), "[hidden: "+ratelimit.CodeSessionEnv+" value]") {
		t.Errorf("report.json did not redact %s value:\n%s", ratelimit.CodeSessionEnv, rawRep)
	}

	// Short SIEGEKIT_SESSION_CODE header values (< MinExtraValue) must not corrupt
	// unrelated report fields such as Target, Status, or numeric ports.
	useActive(t)
	useData(t)
	t.Setenv(ratelimit.CodeSessionEnv, "X-MFA: 1")
	calls = useRateLimit(t, ratelimit.Result{
		Requests: 5, Baseline: 303, Accepted: 5, Limited: true, Signal: "answered 429",
		Form: `sent to http://localhost:3000/2fa as multipart/form-data, button "Verify"`,
	}, nil)
	code, out = scan(true, "yes\n", "--code-page", "http://localhost:3000/2fa", "--code-body", "code={wrong}", "--only", "code-limit", "http://localhost:3000/")
	if code != exitOK {
		t.Fatalf("short %s value: exit %d\n%s", ratelimit.CodeSessionEnv, code, out)
	}
	if p := plugin(readReport(), "code-limit"); p.Status() != report.Ran || strings.Contains(p.Input(), "[hidden:") {
		t.Errorf("short %s value corrupted report: %+v", ratelimit.CodeSessionEnv, p)
	}
}
