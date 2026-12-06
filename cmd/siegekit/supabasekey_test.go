package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Gobbuwu/SiegeKit/internal/audit"
	"github.com/Gobbuwu/SiegeKit/internal/backend"
	"github.com/Gobbuwu/SiegeKit/internal/egress"
	"github.com/Gobbuwu/SiegeKit/internal/errkind"
	"github.com/Gobbuwu/SiegeKit/internal/report"
	"github.com/Gobbuwu/SiegeKit/internal/served"
)

type keyCall struct {
	cfg egress.Config
	key string
}

// useKeyCheck replaces the one GET that shows a project accepts the key,
// answering with err.
func useKeyCheck(t *testing.T, err error) *[]keyCall {
	t.Helper()
	return useKeyOutcome(t, errkind.Answered, err)
}

// useKeyOutcome is useKeyCheck with the request's outcome o.
func useKeyOutcome(t *testing.T, o errkind.Outcome, err error) *[]keyCall {
	t.Helper()
	var calls []keyCall
	old := keyCheck
	keyCheck = func(_ context.Context, sess *egress.Session, key string) error {
		cfg := sess.Config()
		calls = append(calls, keyCall{cfg, key})
		if o == errkind.Answered {
			sendOn(sess, 1)
		} else {
			sendOn(sess, 0, o)
		}
		return err
	}
	t.Cleanup(func() { keyCheck = old })
	return &calls
}

// TestScanURLSupabaseKey: an app that calls Supabase only from its server
// serves no key and does not name its backend (ADR 0061).
func TestScanURLSupabaseKey(t *testing.T) {
	old := resolver
	resolver = fakeResolver{"localhost": "127.0.0.1", "abcdefghijklmnop.supabase.co": "104.18.38.10", "db.lan.test": "192.168.1.20"}
	t.Cleanup(func() { resolver = old })
	const pub = "sb_publishable_AbC123_xyz-987654"
	enc := base64.RawURLEncoding.EncodeToString
	jwt := func(payload string) string {
		return enc([]byte(`{"alg":"HS256"}`)) + "." + enc([]byte(payload)) + "." + enc([]byte("not-a-real-signature"))
	}
	repo := t.TempDir()
	for name, data := range map[string]string{
		"supabase/config.toml":      `project_id = "app"`,
		"supabase/migrations/1.sql": `create table notes (id int); create table profiles (id int); insert into storage.buckets (id, name) values ('files', 'files');`,
	} {
		p := filepath.Join(repo, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(data), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	serverOnly := `document.querySelector("form");fetch("/api/notes")` // no Supabase URL, key or name
	scan := func(tty bool, input, envKey string, f *fakeActive, args ...string) (int, string) {
		t.Helper()
		stdinIsTerminal = func() bool { return tty }
		stdin = strings.NewReader(input)
		t.Cleanup(func() { stdinIsTerminal = func() bool { return false } })
		if envKey != "" {
			t.Setenv(backend.KeyEnv, envKey)
		} else {
			t.Setenv(backend.KeyEnv, "unset")
			os.Unsetenv(backend.KeyEnv)
		}
		f.collected = served.Result{Files: []served.File{{Name: "001-page.html", URL: "http://localhost:3000/", Kind: served.Page}, {Name: "002-main.js", URL: "http://localhost:3000/main.js", Kind: served.Script}}}
		if f.content == nil {
			f.content = map[string]string{"002-main.js": serverOnly}
		}
		var out, errb bytes.Buffer
		code := run(append([]string{"scan", "--no-save"}, args...), &out, &errb)
		return code, out.String() + errb.String()
	}
	reportFiles := func() string {
		t.Helper()
		var all string
		for _, n := range []string{"report.json", "report.sarif", "report.html"} {
			b, err := os.ReadFile(filepath.Join("siegekit-report", n))
			if err != nil {
				t.Fatal(err)
			}
			all += string(b)
		}
		return all
	}
	plugin := func(id string) report.PluginResult {
		t.Helper()
		b, err := os.ReadFile(filepath.Join("siegekit-report", "report.json"))
		var r report.Run
		if err != nil || json.Unmarshal(b, &r) != nil {
			t.Fatalf("report %v", err)
		}
		for _, p := range r.Plugins {
			if p.ID == id {
				return p
			}
		}
		t.Fatalf("no %s in %+v", id, r.Plugins)
		return report.PluginResult{}
	}
	auditLog := func(data string) string {
		b, _ := os.ReadFile(filepath.Join(data, "siegekit", "audit.log"))
		return string(b)
	}

	// Keys that are not public, and keys that are not keys, are refused
	// before any lookup, fetch, request or audit entry; the message never
	// holds the key.
	for _, c := range []struct{ key, want string }{
		{"sb_secret_AbC123_xyz-987654", "holds a secret key (sb_secret_)"},
		{jwt(`{"role":"service_role","ref":"abcdefghijklmnop"}`), "holds a service_role key"},
		{jwt(`{"role":"authenticated"}`), `role is "authenticated"`},
		{"not-a-key", "is not a Supabase anon key"},
	} {
		for _, flag := range []string{"--backend-url", "--storage-url"} {
			f := useActive(t)
			data := useData(t)
			calls, keys, stores := useBackend(t, backend.Result{}), useKeyCheck(t, nil), useStorage(t)
			code, out := scan(true, "abcdefghijklmnop.supabase.co\nwrite test files\n", c.key, f, flag, hostedBackend, "http://localhost:3000/")
			if code != exitInvalid || !strings.Contains(out, c.want) || strings.Contains(out, c.key) || len(*calls)+len(*keys)+len(*stores)+len(f.servedCfg) != 0 || auditLog(data) != "" {
				t.Errorf("%s %s: exit %d\n%s", flag, c.want, code, out)
			}
		}
	}

	// A hosted backend the scripts do not name: the host typed, then the
	// key checked and used (tested in internal/urlcheck). The key is in no
	// report, output or audit entry.
	f := useActive(t)
	data := useData(t)
	calls, keys := useBackend(t, backend.Result{Kind: backend.Supabase, Tested: 2, Requests: 2, Empty: 1, Readable: []backend.Readable{{Name: "notes", Columns: []string{"id"}}}}), useKeyCheck(t, nil)
	code, out := scan(true, "abcdefghijklmnop.supabase.co\n", pub, f, "--backend-url", hostedBackend, "--source", repo, "--only", "backend-live", "http://localhost:3000/")
	if code != report.ExitFindings || len(*keys) != 1 || len(*calls) != 1 || !strings.Contains(out, "Type its host name (abcdefghijklmnop.supabase.co)") {
		t.Fatalf("hosted, not named: exit %d %d %d\n%s", code, len(*keys), len(*calls), out)
	}
	if strings.Contains(out+reportFiles()+auditLog(data), pub) {
		t.Error("the key was written to the output, a report or the audit log")
	}
	var e audit.Entry
	if lines := strings.Split(strings.TrimSpace(auditLog(data)), "\n"); len(lines) != 2 || json.Unmarshal([]byte(lines[1]), &e) != nil || e.Verification != "typed backend host" {
		t.Errorf("audit %s", auditLog(data))
	}

	// Not typed (no terminal): nothing is sent to the backend, not even the
	// key check.
	for _, c := range []struct {
		tty  bool
		key  string
		want string
	}{
		{false, pub, "No flag skips this"},
	} {
		f := useActive(t)
		useData(t)
		calls, keys := useBackend(t, backend.Result{}), useKeyCheck(t, nil)
		_, out := scan(c.tty, "abcdefghijklmnop.supabase.co\n", c.key, f, "--backend-url", hostedBackend, "--only", "backend-live", "http://localhost:3000/")
		if p := plugin(backend.ID); len(*calls)+len(*keys) != 0 || !strings.Contains(out+p.Reason(), c.want) {
			t.Errorf("%+v: %d %d %+v", c, len(*calls), len(*keys), p)
		}
	}

	// storage-write: a hosted project the scripts do not name. The host and
	// the phrase are typed; the key is in no report, output or audit entry.
	f = useActive(t)
	data = useData(t)
	stores, keys := useStorage(t), useKeyCheck(t, nil)
	code, out = scan(true, "abcdefghijklmnop.supabase.co\nwrite test files\n", pub, f, "--storage-url", hostedBackend, "--source", repo, "--only", "storage-write", "http://localhost:3000/")
	if code != report.ExitFindings || len(*keys) != 1 || len(*stores) != 1 {
		t.Fatalf("storage: exit %d %d %+v\n%s", code, len(*keys), *stores, out)
	}
	if strings.Contains(out+reportFiles()+auditLog(data), pub) {
		t.Error("the key was written to the output, a report or the audit log")
	}
}
