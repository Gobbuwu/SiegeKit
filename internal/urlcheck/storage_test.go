package urlcheck

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/Gobbuwu/SiegeKit/internal/audit"
	"github.com/Gobbuwu/SiegeKit/internal/backend"
	"github.com/Gobbuwu/SiegeKit/internal/checks"
	"github.com/Gobbuwu/SiegeKit/internal/egress"
	"github.com/Gobbuwu/SiegeKit/internal/errkind"
	"github.com/Gobbuwu/SiegeKit/internal/report"
)

type storageCall struct {
	cfg  egress.Config
	kind backend.StorageKind
	key  string
	locs []backend.Location
}

// storageFake accepts every upload and deletes every file, except in the
// folders left, and records its calls.
func storageFake(calls *[]storageCall, left ...string) func(context.Context, *egress.Session, backend.StorageKind, string, []backend.Location, int) (backend.StorageResult, error) {
	return func(_ context.Context, sess *egress.Session, kind backend.StorageKind, key string, locs []backend.Location, leftOut int) (backend.StorageResult, error) {
		cfg := sess.Config()
		*calls = append(*calls, storageCall{cfg, kind, key, locs})
		sendOn(sess, 4*len(locs))
		r := backend.StorageResult{Kind: kind, LeftOut: leftOut}
		for _, l := range locs {
			o := backend.Outcome{Location: l, Written: true, Readable: true, Deleted: true, Gone: true}
			if slices.Contains(left, l.Folder) {
				o.Deleted, o.Gone, o.Left = false, false, true
			}
			r.Outcomes = append(r.Outcomes, o)
		}
		return r, nil
	}
}

// confirmAs answers storage-write's question as the person did, and
// records what was asked.
func confirmAs(verification, confirmed, reason string, asks *[]StorageAsk) func(StorageAsk, io.Writer) (string, string, string) {
	return func(a StorageAsk, _ io.Writer) (string, string, string) {
		*asks = append(*asks, a)
		return verification, confirmed, reason
	}
}

type keyCall struct {
	cfg egress.Config
	key string
}

// keyFake is a key check whose one request comes to o.
func keyFake(o errkind.Outcome, err error, calls *[]keyCall) func(context.Context, *egress.Session, string) error {
	return func(_ context.Context, sess *egress.Session, key string) error {
		cfg := sess.Config()
		*calls = append(*calls, keyCall{cfg, key})
		if o == errkind.Answered {
			sendOn(sess, 1)
		} else {
			sendOn(sess, 0, o)
		}
		return err
	}
}

func storageInputs(t *testing.T, raw string) Inputs {
	t.Helper()
	st, err := backend.ParseStorage(raw)
	if err != nil {
		t.Fatal(err)
	}
	return Inputs{Storage: st}
}

var storageResolver = fakeResolver{"localhost": "127.0.0.1", "abcdefghijklmnop.supabase.co": "104.18.38.10", "firebasestorage.googleapis.com": "142.250.74.10", "metadata.test": "169.254.169.254", "db.lan.test": "192.168.1.20"}

func auditEntries(t *testing.T, path string) []audit.Entry {
	t.Helper()
	b, _ := os.ReadFile(path)
	var out []audit.Entry
	for _, l := range strings.Split(strings.TrimSpace(string(b)), "\n") {
		var e audit.Entry
		if l != "" && json.Unmarshal([]byte(l), &e) == nil {
			out = append(out, e)
		}
	}
	return out
}

func TestStorageWrite(t *testing.T) {
	repo := t.TempDir()
	if err := os.WriteFile(filepath.Join(repo, "storage.rules"), []byte(`service firebase.storage { match /b/{bucket}/o { match /uploads/{f} { allow write: if true; } } }`), 0o644); err != nil {
		t.Fatal(err)
	}
	supabaseScript := `var h={"X-Client-Info":"supabase-js-web/2.49.4"};const s=createClient("` + hostedBackend + `","` + anonJWT() + `");s.storage.from("avatars").upload("public/"+id+".png",f)`
	firebaseScript := `initializeApp({projectId:"demo-app",storageBucket:"demo-app.appspot.com"});const firebase=1`
	var calls []storageCall
	var asks []StorageAsk
	scan := func(in Inputs, script string, confirm func(StorageAsk, io.Writer) (string, string, string), left ...string) (*Scan, outcome) {
		t.Helper()
		calls, asks = nil, nil
		if confirm == nil {
			confirm = confirmAs("typed storage host + typed phrase", "abcdefghijklmnop.supabase.co", "", &asks)
		}
		s := newScan(t, in, Deps{Resolver: storageResolver, Collect: collect(appFiles, map[string]string{"002-main.js": script}, nil), StorageWrite: storageFake(&calls, left...), ConfirmStorage: confirm}, backend.StorageID)
		return s, run(t, s)
	}

	// Off unless asked for, and left out of --profile quick.
	_, o := scan(Inputs{}, supabaseScript, nil)
	if p := o.get(t, backend.StorageID); len(calls)+len(asks) != 0 || p.Status() != report.Skipped || p.Cause() != report.CauseNoInput || !strings.Contains(p.Reason(), "pass --storage-url") {
		t.Errorf("no flag: %+v", p)
	}
	in := storageInputs(t, "http://127.0.0.1:54321")
	in.Profile = "quick"
	if _, o := scan(in, supabaseScript, nil); len(calls)+len(asks) != 0 || o.get(t, backend.StorageID).Cause() != report.CauseProfile {
		t.Errorf("quick: %+v", o.get(t, backend.StorageID))
	}

	// Hosted Supabase named in the app's scripts: the person is asked
	// with the two files, then one call with the scripts' names; the
	// storage's audit entry; one finding per file.
	in = storageInputs(t, hostedBackend)
	in.Source, in.Repo = repo, readRepo(t, repo)
	s, o := scan(in, supabaseScript, nil)
	if len(asks) != 1 || !asks[0].Remote || asks[0].Kind != backend.SupabaseStorage || len(asks[0].Locs) != 2 || len(calls) != 1 {
		t.Fatalf("hosted supabase: asks %+v, %d calls\n%s", asks, len(calls), o.out)
	}
	c := calls[0]
	if c.cfg.ReadOnly || !c.cfg.VerifyTLS || c.cfg.Target.Host != "abcdefghijklmnop.supabase.co" || c.kind != backend.SupabaseStorage || c.key != anonJWT() || len(c.locs) != 2 ||
		c.locs[0].Bucket != "avatars" || c.locs[0].Folder != "" || c.locs[1].Folder != "public/" {
		t.Errorf("call %+v", c)
	}
	if es := auditEntries(t, s.AuditLog); len(es) != 1 || es[0].Target != "https://abcdefghijklmnop.supabase.co/" || es[0].Verification != "typed storage host + typed phrase" || es[0].Confirmed != "abcdefghijklmnop.supabase.co" ||
		!slices.Equal(es[0].Addresses, []string{"104.18.38.10"}) || !slices.Equal(es[0].Plugins, []string{"storage-write"}) {
		t.Errorf("audit %+v", es)
	}
	if p := o.get(t, backend.StorageID); p.Status() != report.Ran || p.Findings() != 2 || p.Requests() != 10 ||
		p.Input() != "Supabase Storage https://abcdefghijklmnop.supabase.co; 1 bucket(s) and 1 folder(s) from the app's scripts, 0 name(s) from --source; public key from 002-main.js" ||
		p.Result() != "2 location(s) tested: 2 accepted an upload with no login, 2 read back; every test file was deleted" {
		t.Errorf("plugin %+v", p)
	}

	// Not confirmed: nothing is sent and no storage audit entry written.
	s, o = scan(storageInputs(t, hostedBackend), supabaseScript, confirmAs("", "", "the typed host name did not match", &asks))
	if p := o.get(t, backend.StorageID); len(asks) != 1 || len(calls) != 0 || p.Status() != report.Skipped || p.Cause() != report.CauseNotConfirmed || p.Reason() != "the typed host name did not match" || len(auditEntries(t, s.AuditLog)) != 0 {
		t.Errorf("not confirmed: %+v", p)
	}
	// The host typed for backend-live is passed on, so it is not asked
	// again.
	in = storageInputs(t, hostedBackend)
	calls, asks = nil, nil
	s = newScan(t, in, Deps{Resolver: storageResolver, Collect: collect(appFiles, map[string]string{"002-main.js": supabaseScript}, nil), StorageWrite: storageFake(&calls), ConfirmStorage: confirmAs("typed storage host + typed phrase", "x", "", &asks)}, backend.StorageID)
	s.BackendConfirmed = "abcdefghijklmnop.supabase.co"
	run(t, s)
	if len(asks) != 1 || asks[0].BackendConfirmed != "abcdefghijklmnop.supabase.co" {
		t.Errorf("shared host: %+v", asks)
	}

	// Hosted Supabase the app's files do not name fails, with nothing sent.
	_, o = scan(storageInputs(t, hostedBackend), `supabase.storage.from("x")`, nil)
	if p := o.get(t, backend.StorageID); len(calls)+len(asks) != 0 || p.Status() != report.Failed || !strings.Contains(p.Reason(), "does not appear in the app's start page or scripts") {
		t.Errorf("not named: %+v", p)
	}

	// Hosted Firebase Storage: the bucket from the app's config; folders
	// from storage.rules; a refused delete is named.
	in = storageInputs(t, "https://firebasestorage.googleapis.com")
	in.Source, in.Repo = repo, readRepo(t, repo)
	_, o = scan(in, firebaseScript, nil, "uploads/")
	if len(calls) != 1 || len(asks) != 1 || asks[0].Kind != backend.FirebaseStorage || !asks[0].Remote ||
		!strings.Contains(o.out, "storage-write: 1 test file(s) may still be there; delete them:\n  gs://demo-app.appspot.com/uploads/siegekit-write-test-") {
		t.Fatalf("hosted firebase: %d calls %+v\n%s", len(calls), asks, o.out)
	}
	if c := calls[0]; c.kind != backend.FirebaseStorage || c.key != "" || len(c.locs) != 2 || c.locs[1].Folder != "uploads/" {
		t.Errorf("call %+v", c)
	}
	if p := o.get(t, backend.StorageID); !strings.Contains(p.Result(), "1 test file(s) may still be there, delete them: gs://demo-app.appspot.com/uploads/siegekit-write-test-") {
		t.Errorf("plugin %+v", p)
	}

	// A loopback emulator: no TLS to verify, nothing remote to type; no
	// bucket in the scripts fails before the person is asked.
	if _, o = scan(storageInputs(t, "http://127.0.0.1:9199"), firebaseScript, nil); len(calls) != 1 || calls[0].cfg.VerifyTLS || len(asks) != 1 || asks[0].Remote {
		t.Errorf("loopback: %+v %+v\n%s", calls, asks, o.out)
	}
	_, o = scan(storageInputs(t, "http://127.0.0.1:9199"), `const firebase=1`, nil)
	if p := o.get(t, backend.StorageID); len(calls)+len(asks) != 0 || p.Status() != report.Failed || !strings.Contains(p.Reason(), "no bucket name was found") {
		t.Errorf("no bucket: %+v", p)
	}

	// Addresses SiegeKit never tests fail before any request.
	_, o = scan(storageInputs(t, "http://metadata.test"), supabaseScript, nil)
	if p := o.get(t, backend.StorageID); len(calls)+len(asks) != 0 || p.Status() != report.Failed || !strings.Contains(p.Reason(), "never tests") {
		t.Errorf("blocked: %+v", p)
	}

	// What --source could not read is a gap of the check (ADR 0077, plan
	// 01 Q5).
	if err := os.WriteFile(filepath.Join(repo, "big.rules"), bytes.Repeat([]byte("-- x\n"), checks.MaxFileSize/5+1), 0o644); err != nil {
		t.Fatal(err)
	}
	in = storageInputs(t, hostedBackend)
	in.Source, in.Repo = repo, readRepo(t, repo)
	_, o = scan(in, supabaseScript, nil)
	if p := o.get(t, backend.StorageID); p.Status() != report.Ran || p.GapCount() != 1 || p.Gaps()[0].Path != "big.rules" || p.Completeness() != report.WithGaps {
		t.Errorf("source gaps: %+v", p)
	}
}

// TestSupabaseKey: an app that calls Supabase only from its server serves
// no key and does not name its backend; the key the person gives is
// checked, then used (ADR 0061).
func TestSupabaseKey(t *testing.T) {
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
	src := readRepo(t, repo)
	serverOnly := `document.querySelector("form");fetch("/api/notes")` // no Supabase URL, key or name
	envWith := "with the project's public key from " + backend.KeyEnv
	envAnyone := "anyone who has that key (the app does not serve it, but a public key is not a secret)"
	var calls []backendCall
	var keys []keyCall
	var stores []storageCall
	var asks []StorageAsk
	type opts struct {
		ids      []string
		backend  string
		storage  string
		key      string
		source   bool
		script   string
		res      backend.Result
		keyErr   error
		outcome  errkind.Outcome
		typedFor string
	}
	scan := func(o opts) outcome {
		t.Helper()
		calls, keys, stores, asks = nil, nil, nil, nil
		in := Inputs{}
		if o.backend != "" {
			in = backendInputs(t, o.backend)
		}
		if o.storage != "" {
			in.Storage = storageInputs(t, o.storage).Storage
		}
		if o.key != "" {
			k, err := backend.ParseKey(o.key)
			if err != nil {
				t.Fatal(err)
			}
			in.SupabaseKey = k
		}
		if o.source {
			in.Source, in.Repo = repo, src
		}
		if o.script == "" {
			o.script = serverOnly
		}
		s := newScan(t, in, Deps{Resolver: storageResolver, Collect: collect(appFiles, map[string]string{"002-main.js": o.script}, nil),
			BackendCheck: backendFake(o.res, nil, &calls), KeyCheck: keyFake(o.outcome, o.keyErr, &keys), StorageWrite: storageFake(&stores),
			ConfirmStorage: confirmAs("typed storage host + typed phrase", "abcdefghijklmnop.supabase.co", "", &asks)}, o.ids...)
		s.BackendConfirmed = o.typedFor
		return run(t, s)
	}
	messages := func(o outcome) string {
		var all string
		for _, f := range o.fs {
			all += f.Message + "\n"
		}
		return all
	}
	bl := []string{backend.ID}

	// A hosted backend the scripts do not name: one GET shows the project
	// accepts the key, then the reads with it.
	o := scan(opts{ids: bl, backend: hostedBackend, key: pub, source: true, typedFor: "abcdefghijklmnop.supabase.co",
		res: backend.Result{Kind: backend.Supabase, Tested: 2, Requests: 2, Empty: 1, Readable: []backend.Readable{{Name: "notes", Columns: []string{"id"}}}}})
	if len(keys) != 1 || len(calls) != 1 || !strings.Contains(o.out, "with the app's own public key ("+backend.KeyEnv+" when the app's scripts have none);") {
		t.Fatalf("hosted, not named: %d %d\n%s", len(keys), len(calls), o.out)
	}
	if k := keys[0]; !k.cfg.ReadOnly || !k.cfg.VerifyTLS || k.cfg.Target.Host != "abcdefghijklmnop.supabase.co" || k.key != pub {
		t.Errorf("key check %+v", k)
	}
	if c := calls[0]; c.key != pub || c.kind != backend.Supabase || !slices.Equal(c.names, []string{"notes", "profiles"}) {
		t.Errorf("call %+v", c)
	}
	if p := o.get(t, backend.ID); p.Status() != report.Ran || p.Requests() != 5 || p.Findings() != 1 ||
		p.Input() != "Supabase https://abcdefghijklmnop.supabase.co/; 0 name(s) from the app's scripts, 2 from --source; public key from "+backend.KeyEnv {
		t.Errorf("plugin %+v", p)
	}
	if m := messages(o); !strings.Contains(m, "GET /rest/v1/notes?select=*&limit=1 "+envWith+" returned a row, so "+envAnyone+" can read this table.") || strings.Contains(m, "scripts") || strings.Contains(m, "loads the app") {
		t.Errorf("backend-live finding names the wrong key source: %s", m)
	}

	// The project refuses the key: nothing else is sent.
	o = scan(opts{ids: bl, backend: hostedBackend, key: pub, source: true, typedFor: "abcdefghijklmnop.supabase.co", keyErr: errors.New("https://abcdefghijklmnop.supabase.co refused the key")})
	if p := o.get(t, backend.ID); len(keys) != 1 || len(calls) != 0 || p.Status() != report.Failed || p.Reason() != "https://abcdefghijklmnop.supabase.co refused the key" || p.Requests() != 3 {
		t.Errorf("refused: %d calls %+v", len(calls), p)
	}

	// The key check got no usable answer: the check fails and counts the
	// request by its outcome, a 5xx or no answer only (fresh review round
	// 8, PR #102: counting only 5xx passed every test).
	for oc := errkind.Outcome(0); oc < errkind.NumOutcomes; oc++ {
		o := scan(opts{ids: bl, backend: hostedBackend, key: pub, source: true, typedFor: "abcdefghijklmnop.supabase.co", outcome: oc, keyErr: errors.New("the key could not be checked")})
		wf := report.NewFinish(backend.ID, "", "", "")
		var tl errkind.Tally
		tl[oc] = 1
		wf.AddTally(tl)
		want := wf.Done()
		p := o.get(t, backend.ID)
		if len(keys) != 1 || len(calls) != 0 || p.Status() != report.Failed || (p.Failures() == nil) != (want.Failures() == nil) || p.Failures() != nil && *p.Failures() != *want.Failures() {
			t.Errorf("key check outcome %d: %d calls %+v", oc, len(calls), p)
		}
	}

	// An anon key of another project, or no key: nothing is sent to the
	// backend, not even the key check.
	for _, c := range []struct{ key, want string }{
		{jwt(`{"role":"anon","ref":"someotherproject"}`), "the anon key in " + backend.KeyEnv + " is another project's"},
		{"", "does not appear in the app's start page or scripts (2 file(s) fetched), so SiegeKit cannot tell it is this app's backend; nothing was sent to it. For an app that calls Supabase only from its server, set " + backend.KeyEnv},
	} {
		o := scan(opts{ids: bl, backend: hostedBackend, key: c.key, typedFor: "abcdefghijklmnop.supabase.co"})
		if p := o.get(t, backend.ID); len(calls)+len(keys) != 0 || !strings.Contains(o.out+p.Reason(), c.want) {
			t.Errorf("%+v: %d %d %+v", c, len(calls), len(keys), p)
		}
	}

	// A backend on another machine of the network, whose kind only
	// --source tells, is tested the same way.
	o = scan(opts{ids: bl, backend: "http://db.lan.test:8000", key: pub, source: true, typedFor: "db.lan.test", res: backend.Result{Tested: 2, Requests: 2, Empty: 2}})
	if p := o.get(t, backend.ID); len(keys) != 1 || len(calls) != 1 || keys[0].cfg.VerifyTLS || p.Status() != report.Ran || !strings.HasPrefix(p.Input(), "Supabase (from --source) http://db.lan.test:8000/;") {
		t.Errorf("private host: %d %d %+v", len(keys), len(calls), p)
	}

	// On this machine the key is used without the check (a local stack
	// may have no gateway), and the kind comes from --source.
	o = scan(opts{ids: bl, backend: "http://127.0.0.1:54321", key: pub, source: true, res: backend.Result{Tested: 2, Requests: 2, Empty: 2}})
	if p := o.get(t, backend.ID); len(keys) != 0 || len(calls) != 1 || calls[0].key != pub || calls[0].kind != backend.Supabase ||
		p.Input() != "Supabase (from --source) http://127.0.0.1:54321/; 0 name(s) from the app's scripts, 2 from --source; public key from "+backend.KeyEnv || p.Requests() != 4 {
		t.Errorf("loopback: %d %d %+v\n%s", len(keys), len(calls), p, o.out)
	}

	// Without --source the kind stays unknown, and the reason says what
	// --source would tell.
	o = scan(opts{ids: bl, backend: "http://127.0.0.1:54321", key: pub})
	if p := o.get(t, backend.ID); len(calls) != 0 || p.Status() != report.Failed ||
		!strings.Contains(p.Reason(), "the app's scripts name neither; pass --source with the app's repository (a supabase/ directory or firebase.json tells)") {
		t.Errorf("no --source: %+v", p)
	}

	// When the scripts name the backend and have its key, theirs is used.
	o = scan(opts{ids: bl, backend: hostedBackend, key: pub, typedFor: "abcdefghijklmnop.supabase.co", script: `createClient("` + hostedBackend + `","` + anonJWT() + `");s.from("profiles")`,
		res: backend.Result{Kind: backend.Supabase, Tested: 2, Requests: 2, Empty: 1, Readable: []backend.Readable{{Name: "profiles", Columns: []string{"id"}}}}})
	if p := o.get(t, backend.ID); len(keys) != 0 || len(calls) != 1 || calls[0].key != anonJWT() ||
		!strings.HasSuffix(p.Input(), "public key from 002-main.js ("+backend.KeyEnv+" not used: the app's scripts have a key)") {
		t.Errorf("scripts' key: %d %+v", len(keys), p)
	}
	if m := messages(o); !strings.Contains(m, "GET /rest/v1/profiles?select=*&limit=1 with the public key in the app's scripts (002-main.js) returned a row, so anyone who loads the app, which serves that key, can read this table.") || strings.Contains(m, backend.KeyEnv) {
		t.Errorf("backend-live finding names the wrong key source: %s", m)
	}

	// storage-write: a hosted project the scripts do not name. The key is
	// checked with a read-only configuration, then the uploads; buckets
	// from --source.
	sw := []string{backend.StorageID}
	o = scan(opts{ids: sw, storage: hostedBackend, key: pub, source: true})
	if len(keys) != 1 || len(stores) != 1 || !keys[0].cfg.ReadOnly || stores[0].cfg.ReadOnly || stores[0].key != pub ||
		stores[0].kind != backend.SupabaseStorage || len(stores[0].locs) != 1 || stores[0].locs[0].Bucket != "files" {
		t.Fatalf("storage: %d %+v\n%s", len(keys), stores, o.out)
	}
	if p := o.get(t, backend.StorageID); p.Status() != report.Ran || p.Requests() != 7 ||
		p.Input() != "Supabase Storage https://abcdefghijklmnop.supabase.co; 0 bucket(s) and 0 folder(s) from the app's scripts, 1 name(s) from --source; public key from "+backend.KeyEnv {
		t.Errorf("storage plugin %+v", p)
	}
	if m := messages(o); !strings.Contains(m, "to files/siegekit-write-test-") || !strings.Contains(m, ".txt "+envWith+", so "+envAnyone+" can store files here") || strings.Contains(m, "scripts") || strings.Contains(m, "loads the app") {
		t.Errorf("storage-write finding names the wrong key source: %s", m)
	}

	// The project refuses the key: nothing is uploaded.
	o = scan(opts{ids: sw, storage: hostedBackend, key: pub, source: true, keyErr: errors.New("refused the key")})
	if p := o.get(t, backend.StorageID); len(keys) != 1 || len(stores) != 0 || p.Status() != report.Failed || p.Reason() != "nothing was uploaded: refused the key" {
		t.Errorf("storage refused: %+v", p)
	}

	// No key: the storage the scripts do not name is not contacted.
	o = scan(opts{ids: sw, storage: hostedBackend, source: true})
	if p := o.get(t, backend.StorageID); len(keys)+len(stores)+len(asks) != 0 || p.Status() != report.Failed || !strings.Contains(p.Reason(), "cannot tell it is this app's storage; nothing was sent to it. For an app that calls Supabase only from its server, set "+backend.KeyEnv) {
		t.Errorf("storage no key: %+v", p)
	}

	// A local storage whose kind only --source tells: no key check.
	o = scan(opts{ids: sw, storage: "http://127.0.0.1:54321", key: pub, source: true})
	if p := o.get(t, backend.StorageID); len(keys) != 0 || len(stores) != 1 || stores[0].key != pub || p.Status() != report.Ran ||
		!strings.HasPrefix(p.Input(), "Supabase Storage (from --source) http://127.0.0.1:54321;") {
		t.Errorf("storage loopback: %+v", p)
	}
}
