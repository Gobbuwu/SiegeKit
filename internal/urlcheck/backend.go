package urlcheck

import (
	"context"
	"fmt"
	"io"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/Gobbuwu/SiegeKit/internal/audit"
	"github.com/Gobbuwu/SiegeKit/internal/backend"
	"github.com/Gobbuwu/SiegeKit/internal/checks"
	"github.com/Gobbuwu/SiegeKit/internal/egress"
	"github.com/Gobbuwu/SiegeKit/internal/findings"
	"github.com/Gobbuwu/SiegeKit/internal/report"
	"github.com/Gobbuwu/SiegeKit/internal/runner"
	"github.com/Gobbuwu/SiegeKit/internal/target"
)

// The checks of the app's backend: backend-live reads its data with the
// app's public key (ADR 0037), and storage-write uploads to its storage
// (ADR 0058). Both read the app's scripts from the start-page fetch.

// lookupTimeout bounds a lookup or a first request made while the plan is
// built.
const lookupTimeout = 15 * time.Second

// hostPlan is a backend or storage host that passed the address rules.
type hostPlan struct {
	addrs          []netip.Addr
	remote, public bool
}

// planHost resolves a host other than the target once and applies the
// address rules (ADR 0037 item 3): a host on this machine follows the
// local target rules; any other needs its name typed (asked later) and
// named in the app's scripts. It returns the reason the check cannot run,
// if any. what is "backend" or "storage", for messages.
func (s *Scan) planHost(ctx context.Context, u *target.URL, label, what string) (*hostPlan, string) {
	ctx, cancel := context.WithTimeout(ctx, lookupTimeout)
	defer cancel()
	addrs, err := target.Resolve(ctx, s.Resolver, u)
	if err != nil {
		return nil, fmt.Sprintf("the %s %s could not be looked up: %v", what, label, err)
	}
	by := map[target.Class][]string{}
	for _, a := range addrs {
		c := target.Classify(a)
		by[c] = append(by[c], a.String())
	}
	p := &hostPlan{addrs: addrs}
	switch {
	case len(by[target.Blocked]) > 0:
		return nil, fmt.Sprintf("the %s %s resolves to %s, a range SiegeKit never tests", what, label, strings.Join(by[target.Blocked], ", "))
	case len(by[target.Public]) > 0 && len(by[target.Public]) < len(addrs):
		return nil, fmt.Sprintf("the %s %s resolves to both public and non-public addresses (%s); SiegeKit refuses names like that", what, label, strings.Join(addrStrings(addrs), ", "))
	case len(by[target.Public]) > 0:
		p.remote, p.public = true, true
	case s.Mode == target.Deployed:
		return nil, fmt.Sprintf("the %s %s is not a public address; with a deployed target only a hosted %s is tested", what, label, what)
	case len(by[target.Private]) > 0:
		p.remote = true
	}
	return p, ""
}

var backendCheck = &Check{
	ID: backend.ID, Name: backend.Name, Family: backend.Family, Watch: StartPage,
	unavailable: func(ctx context.Context, s *Scan) (report.Unavailable, bool) {
		if s.Backend == nil {
			return report.Skip(report.CauseNoInput, "no backend URL was given: pass --backend-url (the Supabase or Firebase Realtime Database URL the app reads from the browser) to test whether its data can be read with the app's public key"), true
		}
		if u, ok := s.platform(); ok {
			return u, true
		}
		p, reason := s.planHost(ctx, s.Backend.URL, s.Backend.String(), "backend")
		s.backendPlan = p
		if reason != "" {
			return report.Fail("", reason), true
		}
		return report.Unavailable{}, false
	},
	plan: func(s *Scan, w io.Writer) {
		from := "table or path names from the app's scripts"
		if s.Repo != nil {
			from += " and " + s.Source
		}
		sbKey := "the app's own public key"
		if s.SupabaseKey != "" {
			sbKey += " (" + backend.KeyEnv + " when the app's scripts have none)"
		}
		how := "with " + sbKey + " for Supabase, with no login for Firebase"
		switch s.Backend.Kind {
		case backend.Supabase:
			how = "with " + sbKey
		case backend.Firebase:
			how = "with no login"
		}
		fmt.Fprintf(w, "  %-20s siegekit %s: one GET (at most one row) per table or path at %s (%s), %s; %s\n",
			backend.ID, s.Version, s.Backend, joinList(s.backendPlan.addrs), how, from)
	},
	// A backend that is not on this machine is someone's hosted service: the
	// person types its host name, and no flag skips that (answer 2a).
	needs: func(s *Scan) []Need {
		if !s.backendPlan.remote {
			return nil
		}
		return []Need{{
			Kind: RemoteHost, Host: s.Backend.URL,
			Text:       fmt.Sprintf("%s reads data from %s, which is not on this machine. Type its host name (%s) to confirm it is this app's backend and you may test it: ", backend.ID, s.Backend, s.Backend.URL.Host),
			NoTerminal: fmt.Sprintf("the backend %s is not on this machine, so a person must type its host name in a terminal; run this command yourself (an AI assistant should ask you to). No flag skips this", s.Backend.URL.Host),
		}}
	},
	// The backend is another host, so it gets its own audit entry (ADR 0037).
	other: func(s *Scan) *OtherHost {
		return &OtherHost{ID: backend.ID, Origin: s.Backend.URL.Origin(), Target: s.Backend.String(), Addrs: s.backendPlan.addrs, AuditFirst: true}
	},
	run: func(ctx context.Context, s *Scan, f *report.Finish, w io.Writer) (*report.Finish, []findings.Finding, error) {
		col, err := s.startPage(ctx)
		if err != nil {
			return nil, nil, err
		}
		// Fetches made only for this check count as its requests.
		extra := s.chargeStartPage()
		if col.block != nil {
			// Its input, the app's scripts, may be the host's page
			// (ADR 0071): the backend is not contacted.
			runner.HostBlocked(f, col.block, nil)
			f.AddRequests(extra)
			return f, nil, nil
		}
		fmt.Fprintf(w, "%s: reading %s.\n", backend.ID, s.Backend)
		fs := s.runBackend(ctx, col, extra, f)
		if ctx.Err() != nil {
			return nil, nil, ErrInterrupted
		}
		return f, fs, nil
	},
}

// runBackend reads the backend's kind, public key and table names from the
// fetched files, adds the names from --source, and sends one GET per name
// (ADR 0037). Nothing is sent to the backend when its host is not on this
// machine and neither the app's files name it nor the project accepts the
// key from SIEGEKIT_SUPABASE_KEY (ADR 0061).
func (s *Scan) runBackend(ctx context.Context, c *collected, extraRequests int, pr *report.Finish) []findings.Finding {
	failed := func(format string, a ...any) []findings.Finding {
		pr.Fail("", fmt.Sprintf(format, a...))
		return nil
	}
	p, src, envKey := s.backendPlan, s.Repo, s.SupabaseKey
	pr.AddRequests(extraRequests)
	pr.SetInput(s.Backend.String())
	pr.AddGaps(SourceGaps(src)...)
	if c.err != nil {
		return failed("the app's start page and scripts could not be fetched: %v", c.err)
	}
	files, err := s.appFiles()
	if err != nil {
		return failed("%v", err)
	}
	sc := backend.ReadScripts(s.Backend, files)
	kind, kindFrom := sc.Kind, ""
	if kind == "" {
		if kind = sourceKind(src); kind != "" {
			kindFrom = " (from --source)"
		}
	}
	var key publicKey
	if kind == backend.Supabase {
		key = supabaseKey(sc.Key, sc.KeyFile, !p.remote || sc.HostSeen, envKey)
	}
	if p.remote && !sc.HostSeen && key.from != backend.KeyEnv {
		return failed("%s does not appear in the app's start page or scripts (%d file(s) fetched), so SiegeKit cannot tell it is this app's backend; nothing was sent to it%s", s.Backend.URL.Host, len(files), keyHint(kind))
	}
	if kind == "" {
		return failed("cannot tell whether %s is Supabase or Firebase: the app's scripts name neither%s", s.Backend, sourceHint(src))
	}
	if key.from == backend.KeyEnv && !backend.KeyForHost(key.key, s.Backend.URL.Host) {
		return failed("the anon key in %s is another project's, not %s's; nothing was sent to it", backend.KeyEnv, s.Backend.URL.Host)
	}
	fromScripts, fromSource := sc.Tables, []string(nil)
	if kind == backend.Firebase {
		fromScripts = sc.Paths
	}
	if src != nil {
		fromSource = src.Tables
		if kind == backend.Firebase {
			fromSource = nil
			for _, sp := range src.Paths {
				if fp := backend.FirebasePath(sp); fp != "" {
					fromSource = append(fromSource, fp)
				}
			}
		}
	}
	names, over := backend.Names(fromScripts, fromSource)
	input := fmt.Sprintf("%s%s %s; %d name(s) from the app's scripts", kind, kindFrom, s.Backend, len(fromScripts))
	if src != nil {
		input += fmt.Sprintf(", %d from --source", len(fromSource))
	}
	pr.SetInput(input + key.input(envKey))
	sess := newSession(egress.Config{Target: s.Backend.URL, Addrs: p.addrs, VerifyTLS: p.public, Version: s.Version, ReadOnly: true})
	// A key the person gave is checked first on a host not on this
	// machine: there it is what ties a backend the scripts do not name
	// to the app, and a wrong key would read as every table refused.
	if key.from == backend.KeyEnv && p.remote {
		n, o, err := s.KeyCheck(ctx, sess, key.key)
		pr.AddRequests(n)
		pr.AddFailure(o)
		if err != nil {
			return failed("%v", err)
		}
	}
	res, err := s.BackendCheck(ctx, sess, s.Backend, kind, key.key, names, over)
	pr.AddRequests(res.Requests)
	// Noted before the error is read, so a check that failed because no
	// name got a usable answer keeps its gaps and failures (fresh review
	// round 7, PR #102), as public-maps does.
	res.Note(pr)
	if err != nil {
		return failed("%v", err)
	}
	fs := backend.Findings(s.Backend, res, key.from)
	pr.SetResult(res.Summary())
	pr.Ran(len(fs))
	return fs
}

// The storage write test uploads files: local targets only (the --deployed
// refusal is in the CLI), off unless asked for, and left out of --profile
// quick (ADR 0058 items 1 and 2).
var storageCheck = &Check{
	ID: backend.StorageID, Name: backend.StorageName, Family: backend.StorageFamily, Attack: true, Watch: StartPage,
	unavailable: func(ctx context.Context, s *Scan) (report.Unavailable, bool) {
		switch {
		case runner.ProfileSkip(true, s.Profile) != "":
			return report.Skip(report.CauseProfile, runner.ProfileSkip(true, s.Profile)), true
		case s.Storage == nil:
			return report.Skip(report.CauseNoInput, "off unless asked for, because it uploads files: pass --storage-url (the Supabase project URL, or https://firebasestorage.googleapis.com or a local emulator for Firebase) to test whether anyone can upload to the app's storage buckets"), true
		}
		if u, ok := s.platform(); ok {
			return u, true
		}
		h, reason := s.planHost(ctx, s.Storage.URL, s.Storage.URL.Origin(), "storage")
		if reason != "" {
			return report.Fail("", reason), true
		}
		s.storagePlan = h
		return report.Unavailable{}, false
	},
	plan: func(s *Scan, w io.Writer) {
		fmt.Fprintf(w, "  %-20s siegekit %s: upload one %d-byte text file to the root of each bucket and to folders named in the app's scripts at %s (%s), read it back and delete it, at most %d files; lists them and asks before the first upload\n",
			backend.StorageID, s.Version, len(backend.TestContent), s.Storage.URL.Origin(), joinList(s.storagePlan.addrs), backend.MaxFiles)
	},
	// The storage is another host; its audit entry is written when the
	// person confirmed the uploads (ADR 0058).
	other: func(s *Scan) *OtherHost {
		return &OtherHost{ID: backend.StorageID, Origin: s.Storage.URL.Origin(), Target: s.Storage.URL.String(), Addrs: s.storagePlan.addrs}
	},
	run: func(ctx context.Context, s *Scan, f *report.Finish, w io.Writer) (*report.Finish, []findings.Finding, error) {
		col, err := s.startPage(ctx)
		if err != nil {
			return nil, nil, err
		}
		extra := s.chargeStartPage()
		if col.block != nil {
			// As for backend-live: nothing is written to storage.
			runner.HostBlocked(f, col.block, nil)
			f.AddRequests(extra)
			return f, nil, nil
		}
		fs, interrupted := s.runStorage(ctx, f, col, extra, w)
		if interrupted || ctx.Err() != nil {
			return nil, nil, ErrInterrupted
		}
		return f, fs, nil
	},
}

// runStorage reads the bucket names, folders and public key from the
// app's scripts (and --source), shows the person every file it will
// upload, asks for the typed confirmations, writes the audit entry, and
// then tests each location (ADR 0058). Nothing is sent to the storage
// before the person typed the phrase. It returns interrupted when ctx
// ended during the writes; the leftovers are printed first. Its facts go
// to the check finish pr.
func (s *Scan) runStorage(ctx context.Context, pr *report.Finish, col *collected, extraRequests int, stdout io.Writer) (fs []findings.Finding, interrupted bool) {
	pr.AddRequests(extraRequests)
	pr.AddGaps(SourceGaps(s.Repo)...)
	failed := func(format string, a ...any) ([]findings.Finding, bool) {
		pr.Fail("", fmt.Sprintf(format, a...))
		return nil, false
	}
	st, host, repo := s.Storage, s.storagePlan, s.Repo
	pr.SetInput(st.URL.Origin())
	if col.err != nil {
		return failed("the app's start page and scripts could not be fetched: %v", col.err)
	}
	files, err := s.appFiles()
	if err != nil {
		return failed("%v", err)
	}
	sc := backend.ReadStorageScripts(st, files)
	kindFrom := ""
	if sc.Kind == "" {
		// The repository tells when the scripts do not (ADR 0061); the
		// scripts are read again for that kind's bucket names.
		if k := storageKind(sourceKind(repo)); k != "" {
			c := *st
			c.Kind, kindFrom = k, " (from --source)"
			sc = backend.ReadStorageScripts(&c, files)
		}
	}
	if sc.Kind == "" {
		return failed("cannot tell whether %s is Supabase or Firebase Storage: the app's scripts name neither%s", st.URL.Origin(), sourceHint(repo))
	}
	// A storage host not on this machine must be the app's: hosted Firebase
	// Storage is shared by every project, so there the bucket named in the
	// app's config is what ties it to the app. A Supabase project the
	// scripts do not name is tied by accepting SIEGEKIT_SUPABASE_KEY.
	tied := !host.remote || st.Hosted() || sc.HostSeen
	var key publicKey
	if sc.Kind == backend.SupabaseStorage {
		key = supabaseKey(sc.Key, sc.KeyFile, tied, s.SupabaseKey)
	}
	if !tied && key.from != backend.KeyEnv {
		hint := ""
		if sc.Kind == backend.SupabaseStorage {
			hint = keyHint(backend.Supabase)
		}
		return failed("%s does not appear in the app's start page or scripts (%d file(s) fetched), so SiegeKit cannot tell it is this app's storage; nothing was sent to it%s", st.URL.Host, len(files), hint)
	}
	if key.from == backend.KeyEnv && !backend.KeyForHost(key.key, st.URL.Host) {
		return failed("the anon key in %s is another project's, not %s's; nothing was sent to it", backend.KeyEnv, st.URL.Host)
	}
	buckets, folders := sc.Buckets, sc.Folders
	fromSource := 0
	if repo != nil {
		switch sc.Kind {
		case backend.FirebaseStorage:
			// Buckets come only from the app's own config.
			folders = merge(folders, repo.FirebaseFolders)
			fromSource = len(repo.FirebaseFolders)
		case backend.SupabaseStorage:
			buckets = merge(buckets, repo.SupabaseBuckets)
			folders = merge(folders, repo.SupabaseFolders)
			fromSource = len(repo.SupabaseBuckets) + len(repo.SupabaseFolders)
		}
	}
	input := fmt.Sprintf("%s%s %s; %d bucket(s) and %d folder(s) from the app's scripts", sc.Kind, kindFrom, st.URL.Origin(), len(sc.Buckets), len(sc.Folders))
	if repo != nil {
		input += fmt.Sprintf(", %d name(s) from --source", fromSource)
	}
	pr.SetInput(input)
	if len(buckets) == 0 {
		hint := ""
		if sc.Kind == backend.SupabaseStorage {
			hint = bucketHint(repo)
		}
		return failed("no bucket name was found in the app's scripts (storageBucket in the Firebase config, or .storage.from(\"NAME\") for Supabase)%s; nothing was sent", hint)
	}
	if sc.Kind == backend.SupabaseStorage {
		if key.key == "" {
			return failed("%v; nothing was sent", backend.ErrNoKey)
		}
		pr.SetInput(input + key.input(s.SupabaseKey))
	}
	locs, left, err := backend.PlanFiles(buckets, sc.Pairs, folders)
	if err != nil {
		return failed("%v", err)
	}
	verification, confirmed, reason := s.ConfirmStorage(StorageAsk{Storage: st, Remote: host.remote, Kind: sc.Kind, Locs: locs, Left: left, BackendConfirmed: s.BackendConfirmed}, stdout)
	if reason != "" {
		pr.Skip(report.CauseNotConfirmed, reason)
		fmt.Fprintf(stdout, "  %-20s not run - %s\n", backend.StorageID, reason)
		return nil, false
	}
	// The storage is another host, so it gets its own entry (ADR 0037).
	if err := audit.Append(s.AuditLog, s.auditEntry(st.URL, host.addrs, verification, confirmed, backend.StorageID)); err != nil {
		return failed("nothing was uploaded: %v", err)
	}
	cfg := egress.Config{Target: st.URL, Addrs: host.addrs, VerifyTLS: host.public, Version: s.Version}
	// A key the person gave is checked first on a host not on this machine
	// (ADR 0061), with a read-only configuration: one GET, no upload yet.
	if key.from == backend.KeyEnv && host.remote {
		ro := cfg
		ro.ReadOnly = true
		// storage-write does not count its failed requests yet (ADR 0076
		// item 4).
		n, _, err := s.KeyCheck(ctx, newSession(ro), key.key)
		pr.AddRequests(n)
		if err != nil {
			return failed("nothing was uploaded: %v", err)
		}
	}
	fmt.Fprintf(stdout, "%s: uploading %d test file(s) to %s.\n", backend.StorageID, len(locs), st.URL.Origin())
	res, err := s.StorageWrite(ctx, newSession(cfg), sc.Kind, key.key, locs, left)
	pr.AddRequests(res.Requests)
	if lo := res.Leftovers(); len(lo) > 0 {
		fmt.Fprintf(stdout, "%s: %d test file(s) may still be there; delete them:\n", backend.StorageID, len(lo))
		for _, l := range lo {
			fmt.Fprintf(stdout, "  %s\n", l.Where(sc.Kind))
		}
	}
	if ctx.Err() != nil {
		return nil, true
	}
	if err != nil {
		// What was written before the error is part of why it failed.
		why := err.Error()
		if len(res.Outcomes) > 0 {
			why += "; " + res.Summary()
		}
		return failed("%s", why)
	}
	fs = backend.StorageFindings(st, res, key.from)
	pr.SetResult(res.Summary())
	pr.Ran(len(fs))
	return fs, false
}

// publicKey is the Supabase public key a check uses, and where it came
// from: a served file's name, or SIEGEKIT_SUPABASE_KEY.
type publicKey struct{ key, from string }

// supabaseKey picks the key (ADR 0061): the key in the app's scripts when
// the scripts are tied to this host (it is on this machine, or they name
// it), else the key from SIEGEKIT_SUPABASE_KEY, if any.
func supabaseKey(scriptKey, scriptFile string, tied bool, envKey string) publicKey {
	switch {
	case scriptKey != "" && tied:
		return publicKey{scriptKey, scriptFile}
	case envKey != "":
		return publicKey{envKey, backend.KeyEnv}
	}
	return publicKey{}
}

// input says where the key came from, for the report; never the key.
func (k publicKey) input(envKey string) string {
	switch {
	case k.from == "":
		return ""
	case k.from != backend.KeyEnv && envKey != "":
		return "; public key from " + k.from + " (" + backend.KeyEnv + " not used: the app's scripts have a key)"
	}
	return "; public key from " + k.from
}

// keyHint says how a Supabase backend the scripts do not name can still be
// tested.
func keyHint(kind backend.Kind) string {
	if kind != backend.Supabase {
		return ""
	}
	return fmt.Sprintf(". For an app that calls Supabase only from its server, set %s to the project's anon or publishable key: the project must accept it", backend.KeyEnv)
}

// sourceKind is the backend the repository is set up for (ADR 0061), or ""
// when it shows neither or both.
func sourceKind(src *checks.Source) backend.Kind {
	switch {
	case src == nil || src.Supabase == src.Firebase:
		return ""
	case src.Supabase:
		return backend.Supabase
	}
	return backend.Firebase
}

// sourceHint says what --source would have told.
func sourceHint(src *checks.Source) string {
	switch {
	case src == nil:
		return "; pass --source with the app's repository (a supabase/ directory or firebase.json tells)"
	case src.Supabase && src.Firebase:
		return ", and --source has both a supabase/ directory and Firebase files"
	}
	return ", and --source has neither a supabase/ directory nor Firebase files"
}

// SourceGaps is what --source could not show: files too large and folders
// too deep to read. Each check that reads the source carries them (ADR
// 0077, plan 01 Q5).
func SourceGaps(src *checks.Source) []report.Gap {
	if src == nil {
		return nil
	}
	out := make([]report.Gap, 0, len(src.Gaps))
	for _, g := range src.Gaps {
		g.Detail = strings.TrimSuffix("in --source: "+g.Detail, ": ")
		out = append(out, g)
	}
	return out
}

// storageKind is the storage service of a backend kind.
func storageKind(k backend.Kind) backend.StorageKind {
	switch k {
	case backend.Supabase:
		return backend.SupabaseStorage
	case backend.Firebase:
		return backend.FirebaseStorage
	}
	return ""
}

// bucketHint says where a Supabase bucket name can come from when the
// scripts name none.
func bucketHint(src *checks.Source) string {
	if src == nil {
		return "; pass --source with the app's repository: buckets also come from insert into storage.buckets (id, ...) in its migrations"
	}
	return ", nor in an insert into storage.buckets in --source's migrations"
}

// merge joins two name lists, sorted and without duplicates.
func merge(a, b []string) []string {
	out := slices.Concat(a, b)
	slices.Sort(out)
	return slices.Compact(out)
}
