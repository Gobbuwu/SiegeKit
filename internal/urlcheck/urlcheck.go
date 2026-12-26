// Package urlcheck runs SiegeKit's URL checks: the checks SiegeKit runs
// itself against a URL target, not tool plugins (plan 02, ADR 0078).
//
// Each check is a declaration: when it cannot run, its plan line, the
// confirmations it needs, how the run's watch on the host covers it
// (ADR 0071), its "not tested" sentence and whether --profile quick leaves
// it out. A Scan runs the selected checks in one fixed order and builds the
// inputs they share once. The CLI keeps every question to the person: it
// groups the declared confirmations into its prompts and is the only code
// that reads what the person types.
package urlcheck

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/Gobbuwu/SiegeKit/internal/aiendpoint"
	"github.com/Gobbuwu/SiegeKit/internal/audit"
	"github.com/Gobbuwu/SiegeKit/internal/authz"
	"github.com/Gobbuwu/SiegeKit/internal/backend"
	"github.com/Gobbuwu/SiegeKit/internal/checks"
	"github.com/Gobbuwu/SiegeKit/internal/coderoutes"
	"github.com/Gobbuwu/SiegeKit/internal/egress"
	"github.com/Gobbuwu/SiegeKit/internal/errkind"
	"github.com/Gobbuwu/SiegeKit/internal/findings"
	"github.com/Gobbuwu/SiegeKit/internal/graphql"
	"github.com/Gobbuwu/SiegeKit/internal/login"
	"github.com/Gobbuwu/SiegeKit/internal/mailcatcher"
	"github.com/Gobbuwu/SiegeKit/internal/manifest"
	"github.com/Gobbuwu/SiegeKit/internal/openapi"
	"github.com/Gobbuwu/SiegeKit/internal/publicmaps"
	"github.com/Gobbuwu/SiegeKit/internal/ratelimit"
	"github.com/Gobbuwu/SiegeKit/internal/report"
	"github.com/Gobbuwu/SiegeKit/internal/runner"
	"github.com/Gobbuwu/SiegeKit/internal/served"
	"github.com/Gobbuwu/SiegeKit/internal/setuppage"
	"github.com/Gobbuwu/SiegeKit/internal/target"
	"github.com/Gobbuwu/SiegeKit/internal/websocket"
)

// ErrInterrupted ends a scan that the person interrupted: no report is
// written.
var ErrInterrupted = errors.New("interrupted; no report written")

// Watch is how the run's watch on the host covers a check (ADR 0071).
type Watch int

const (
	// BeforeOnly checks the start page before the check sends anything:
	// the throttle checks, whose own answers are what they judge.
	BeforeOnly Watch = iota + 1
	// StartPage checks read the start page and the files it links, fetched
	// once under one watch for every check that reads them.
	StartPage
	// WholeRun watches every answer of the check and the start page after
	// it: the replays.
	WholeRun
)

// NeedKind is a confirmation a check needs from the person (ADR 0005).
type NeedKind int

const (
	// ChangesData: the check can change data; on a loopback target that no
	// one confirmed, the person types yes.
	ChangesData NeedKind = iota + 1
	// RemoteHost: the check reaches a host that is not on this machine; the
	// person types its name.
	RemoteHost
	// TestAccounts: the check uses account sessions; the person types that
	// they are test accounts.
	TestAccounts
	// WriteList: the check sends the writes listed; the person reads them
	// and types the phrase.
	WriteList
)

// Need is one confirmation a planned check needs. The CLI groups the needs
// of every check into its prompts.
type Need struct {
	Kind NeedKind
	// Text is, for ChangesData, the warning; for TestAccounts, what the
	// check does with the sessions; for RemoteHost and WriteList, what is
	// printed before the person types.
	Text string
	// Host is what the person types for RemoteHost.
	Host *target.URL
	// Phrase is what the person types for WriteList.
	Phrase string
	// NoTerminal is why the check does not run when no one can type
	// (RemoteHost and WriteList).
	NoTerminal string
}

// OtherHost is a host besides the target that a planned check reaches.
type OtherHost struct {
	ID     string // the check
	Origin string // for the plan's "only ... is reachable" line
	Target string // for the audit log
	Addrs  []netip.Addr
	// AuditFirst is set when the host gets its audit entry with the run's
	// own, before any request; otherwise the check writes it when it starts.
	AuditFirst bool
}

// Check is one URL check's declaration.
type Check struct {
	ID, Name, Family string
	// Attack checks are left out by --profile quick.
	Attack bool
	Watch  Watch
	// NotTested is the check's sentence in the report's list of what was
	// not tested, or "".
	NotTested string
	// Tool is the plugin whose image the check runs, or "".
	Tool string

	unavailable func(ctx context.Context, s *Scan) (report.Unavailable, bool)
	plan        func(s *Scan, w io.Writer)
	needs       func(s *Scan) []Need
	other       func(s *Scan) *OtherHost
	finish      func(s *Scan) *report.Finish
	run         func(ctx context.Context, s *Scan, f *report.Finish, w io.Writer) (*report.Finish, []findings.Finding, error)
}

// checkList is every URL check, in the order they run and are reported.
// Each check that sends many requests runs before the others' traffic can
// trip a limit it would report (ADR 0030); spraying runs right after
// login-throttle (ADR 0055 item 6); storage-write after backend-live, so
// a Supabase host typed there is not asked again; and the write replay
// after the read replay (ADR 0049).
var checkList = []*Check{
	loginCheck, sprayCheck, rateCheck, pageChecks[0], pageChecks[1], pageChecks[2],
	servedCheck, backendCheck, storageCheck, mapsCheck, setupCheck, authzCheck, writeCheck,
	graphqlCheck, websocketCheck, aiCheck,
}

// planOrder is the order of the plan's lines and of the warnings before
// "Type yes".
var planOrder = []string{
	login.ID, ratelimit.ID, login.SprayID, ratelimit.ResetID, ratelimit.SignUpID, ratelimit.CodeID,
	served.ID, publicmaps.ID, setuppage.ID, backend.ID, backend.StorageID, authz.ID, authz.WriteID,
	graphql.ID, websocket.ID, aiendpoint.ID,
}

// Checks returns the URL checks in run order.
func Checks() []Check {
	out := make([]Check, len(checkList))
	for i, c := range checkList {
		out[i] = *c
	}
	return out
}

// Selectable lists the checks for runner.Select.
func Selectable() []checks.Check {
	out := make([]checks.Check, 0, len(checkList))
	for _, c := range checkList {
		out = append(out, checks.Check{ID: c.ID, Name: c.Name, Family: c.Family, Targets: []string{"url"}})
	}
	return out
}

// QuickLeavesOut lists the checks --profile quick leaves out, in run order.
func QuickLeavesOut() []string {
	var out []string
	for _, c := range checkList {
		if c.Attack {
			out = append(out, c.ID)
		}
	}
	return out
}

// NotTested lists the checks' sentences for the report's list of what was
// not tested, in run order.
func NotTested() []string {
	var out []string
	for _, c := range checkList {
		if c.NotTested != "" {
			out = append(out, c.NotTested)
		}
	}
	return out
}

// Inputs are what the CLI read and checked before any request.
type Inputs struct {
	Target   *target.URL
	Addrs    []netip.Addr
	Mode     target.Mode
	Profile  string
	HostOS   string // runtime.GOOS
	Version  string
	Limits   runner.Limits
	Header   http.Header // SIEGEKIT_EXTRA_HEADERS (ADR 0070)
	AuditLog string

	Login          *login.Login
	LoginAttempts  int
	LoginPassword  string // SIEGEKIT_LOGIN_PASSWORD (ADR 0062)
	RateEndpoint   *ratelimit.Endpoint
	RateRequests   int
	Pages          map[ratelimit.Page]*ratelimit.Endpoint
	HARPages       ratelimit.HARPages
	CodeSession    http.Header // SIEGEKIT_SESSION_CODE (issue #125, ADR 0105)
	SetupPaths     []string    // --setup-path (issue #132, ADR 0105)
	CatcherURL     *target.URL
	Backend        *backend.Backend
	Storage        *backend.Storage
	SupabaseKey    string // SIEGEKIT_SUPABASE_KEY (ADR 0061)
	Source         string // --source
	Repo           *checks.Source
	Code           *coderoutes.Result
	CodeErr        error
	HAR, HARUser   string // --har and --har-user
	HARRequests    *authz.HAR
	SessionB       http.Header
	SessionC       http.Header
	ReplayWrites   bool
	PendingOpenAPI bool
	Writes         *authz.Writes
	GraphQLURL     string            // --graphql-url (DoD 1.13, ADR 0112)
	GraphQLHAR     *authz.GraphQLHAR // GraphQL endpoints and read queries from --har
	WebSocketURL   string            // --ws-url (DoD 1.14, ADR 0113)
	WebSocketHAR   *authz.WebSocketHAR
	AIEndpoint     *aiendpoint.Endpoint // --ai-url + --ai-body (DoD 3, ADR 0118)
	Gitleaks       *manifest.Manifest   // served-secrets' tool, when selected
}

// Deps are the functions a scan calls to reach the target and the person;
// the CLI passes its own, which tests replace.
type Deps struct {
	Resolver       target.Resolver
	LoginCheck     func(context.Context, *egress.Session, *login.Login, int, string) (login.Result, error)
	SprayCheck     func(context.Context, *egress.Session, *login.Login, int, login.Result) (login.Result, error)
	RateLimitCheck func(context.Context, *egress.Session, *ratelimit.Endpoint, int) (ratelimit.Result, error)
	OpenCatcher    func(context.Context, target.Resolver, *target.URL, string) (*mailcatcher.Catcher, error)
	Collect        func(context.Context, *egress.Session, float64, string, []string) (served.Result, error)
	// SpecSend is the spec probe's transport (nil: egress.SendHeader).
	SpecSend egress.Sender
	// Send is the transport of the checks' own sessions and the start
	// page's (nil: egress.SendHeader).
	Send           egress.Sender
	BackendCheck   func(context.Context, *egress.Session, *backend.Backend, backend.Kind, string, []string, int) (backend.Result, error)
	KeyCheck       func(context.Context, *egress.Session, string) error
	StorageWrite   func(context.Context, *egress.Session, backend.StorageKind, string, []backend.Location, int) (backend.StorageResult, error)
	AuthzCheck     func(context.Context, *egress.Session, []authz.Request, authz.Accounts, float64) (authz.Result, error)
	IDGuessCheck   func(context.Context, *egress.Session, []authz.Request, authz.Result, authz.Accounts, string, float64, target.Mode) (authz.IDGuessResult, error)
	WriteCheck     func(context.Context, *egress.Session, []authz.Write, authz.Accounts, string, float64, target.Mode) (authz.WriteResult, error)
	POSTReadCheck  func(context.Context, *egress.Session, []authz.POSTRead, authz.Accounts, float64, target.Mode) (authz.POSTReadResult, error)
	FlowCheck      func(context.Context, *egress.Session, []authz.Flow, float64, target.Mode) (authz.FlowResult, error)
	SetupCheck     func(context.Context, *egress.Session, []string, http.Header, float64) (setuppage.Result, error)
	GraphQLCheck   func(context.Context, *egress.Session, graphql.Options) (graphql.Result, error)
	WebSocketCheck func(context.Context, *egress.Session, websocket.Options) (websocket.Result, error)
	AICheck        func(context.Context, *egress.Session, *aiendpoint.Endpoint, aiendpoint.Options) (aiendpoint.Result, error)
	// ConfirmStorage asks the person before storage-write's first upload
	// and returns the audit entry's values, or why it does not run.
	ConfirmStorage func(StorageAsk, io.Writer) (verification, confirmed, reason string)
}

// StorageAsk is what storage-write shows the person before it uploads.
type StorageAsk struct {
	Storage *backend.Storage
	Remote  bool
	Kind    backend.StorageKind
	Locs    []backend.Location
	Left    int
	// BackendConfirmed is the host typed for backend-live in this run.
	BackendConfirmed string
}

// Scan is one run of the selected URL checks.
type Scan struct {
	Inputs
	Deps
	// Set by the CLI after the plan: the executor and environment of the
	// run, the run's watch on the host, what findSpec came to, and the
	// backend host the person typed.
	Executor         runner.Executor
	Env              string
	FilesRoot        string
	Watch            *egress.Watch
	Spec             *openapi.Spec
	SpecNote         string       // the spec result's note for access-control's input
	SpecGaps         []report.Gap // what --source could not show findSpec
	BackendConfirmed string
	// WantSeedURLs asks Run to extract same-origin GET URLs from the start
	// page and its scripts (reusing the start-page fetch if already done,
	// or fetching once if no start-page check ran) for ZAP plugins (ADR 0104).
	WantSeedURLs bool

	selected    map[string]bool
	unavailable map[string]report.Unavailable
	results     map[string]report.PluginResult
	catcher     *mailcatcher.Catcher
	loginRes    login.Result // login-throttle's, for spraying
	idGuesses   []authz.IDGuessReplay
	backendPlan *hostPlan
	storagePlan *hostPlan
	// The shared inputs, each built once.
	col        *collected
	charged    bool // the start-page fetch's requests were counted
	seedURLs   []string
	seedGaps   []report.Gap
	probe      *publicmaps.Probe
	probeErr   error
	probeBlock *egress.Block
	probeTally errkind.Tally
	files      map[string][]byte
	filesErr   error
	filesRead  bool
	// cur is the running check, used the watch variant it used, and
	// sessions the target sessions it made (newSession).
	cur      *Check
	used     Watch
	sessions []*egress.Session
}

// New returns a scan of the checks selected names.
func New(in Inputs, d Deps, selected func(id string) bool) *Scan {
	s := &Scan{Inputs: in, Deps: d, selected: map[string]bool{}, unavailable: map[string]report.Unavailable{}, results: map[string]report.PluginResult{}}
	for _, c := range checkList {
		s.selected[c.ID] = selected(c.ID)
	}
	return s
}

// QuickSkipped returns the first selected check, in run order, that
// --profile quick leaves out and that only names, or "".
func (s *Scan) QuickSkipped(only []string) string {
	for _, c := range checkList {
		if c.Attack && s.selected[c.ID] && runner.ProfileSkip(true, s.Profile) != "" && slices.Contains(only, c.ID) {
			return c.ID
		}
	}
	return ""
}

// Tools returns the plugin each selected check runs, by check, on hosts
// where the checks can run.
func (s *Scan) Tools() map[string]*manifest.Manifest {
	out := map[string]*manifest.Manifest{}
	if s.HostOS != "linux" && s.HostOS != "darwin" {
		return out
	}
	for _, c := range checkList {
		if c.Tool != "" && s.selected[c.ID] {
			out[c.ID] = s.Gitleaks
		}
	}
	return out
}

// Prepare decides which selected checks cannot run, and why. tools holds
// the checks whose tool image is not available. It looks up the backend
// and storage hosts, and opens the mail catcher when a check will use it.
func (s *Scan) Prepare(ctx context.Context, tools map[string]report.Unavailable) {
	for _, id := range planOrder {
		if s.selected[id] {
			if u, ok := tools[id]; ok {
				s.unavailable[id] = u
			} else if u, ok := byID(id).unavailable(ctx, s); ok {
				s.unavailable[id] = u
			}
		}
		// After the page checks, whether code-limit is selected or not:
		// openCatcher itself decides from reset-limit and signup-limit.
		if id == ratelimit.CodeID {
			s.openCatcher(ctx)
		}
	}
}

// Plan prints the plan line of each selected check and returns those that
// will run, in plan order.
func (s *Scan) Plan(w io.Writer) []string {
	var planned []string
	for _, id := range planOrder {
		if !s.selected[id] {
			continue
		}
		if u, ok := s.unavailable[id]; ok {
			fmt.Fprintf(w, "  %-20s not run - %s\n", id, u.Reason())
			continue
		}
		planned = append(planned, id)
		byID(id).plan(s, w)
	}
	return planned
}

// Planned returns the selected checks that will run, in plan order.
func (s *Scan) Planned() []string {
	var out []string
	for _, id := range planOrder {
		if _, off := s.unavailable[id]; s.selected[id] && !off {
			out = append(out, id)
		}
	}
	return out
}

// Needs returns the confirmations the planned check id needs.
func (s *Scan) Needs(id string) []Need {
	c := byID(id)
	if c.needs == nil || !slices.Contains(s.Planned(), id) {
		return nil
	}
	return c.needs(s)
}

// OtherHosts returns the hosts besides the target that planned checks
// reach, in plan order.
func (s *Scan) OtherHosts() []OtherHost {
	var out []OtherHost
	for _, id := range s.Planned() {
		if c := byID(id); c.other != nil {
			out = append(out, *c.other(s))
		}
	}
	return out
}

// Refuse stops the check id: the person did not confirm it.
func (s *Scan) Refuse(id, reason string) {
	s.unavailable[id] = report.Skip(report.CauseNotConfirmed, reason)
}

// SkipNoInput marks the check id skipped for lack of usable inputs resolved after planning.
func (s *Scan) SkipNoInput(id, reason string) {
	s.unavailable[id] = report.Skip(report.CauseNoInput, reason)
}

// FailSpec marks the check id failed (or host-blocked) when a remote --openapi
// URL failed to yield a usable spec after target authorization.
func (s *Scan) FailSpec(id, reason string, blocked bool) {
	if blocked {
		s.unavailable[id] = report.BlockedBefore(reason)
		return
	}
	s.unavailable[id] = report.Fail("", reason)
}

// Run runs the selected checks in order and returns their results and
// findings. It returns ErrInterrupted when the person interrupted the run.
func (s *Scan) Run(ctx context.Context, w io.Writer) ([]report.PluginResult, []findings.Finding, error) {
	// s.col is set during the run: read it when Run returns, not now.
	// Release any cached served-file bytes once Run ends so host RAM is not
	// held across container plugins.
	defer func() {
		s.files = nil
		s.col.cleanup()
	}()
	var results []report.PluginResult
	var all []findings.Finding
	for _, c := range checkList {
		if !s.selected[c.ID] {
			continue
		}
		f := report.NewFinish(c.ID, c.Family, "siegekit", s.Version)
		if c.finish != nil {
			f = c.finish(s)
		}
		var fs []findings.Finding
		if u, ok := s.unavailable[c.ID]; ok {
			f.Unavailable(u)
		} else {
			s.cur, s.used, s.sessions = c, 0, nil
			var err error
			if f, fs, err = c.run(ctx, s, f, w); err != nil {
				return nil, nil, err
			}
			// Every request of the check's own sessions counts in its row,
			// whichever way it ended (plan 03b).
			for _, sess := range s.sessions {
				f.AddTally(sess.Tally())
			}
			if s.used != 0 && s.used != c.Watch {
				// Each check's declared variant is how the run watches it
				// (ADR 0078); a check that used another is a bug.
				f.Fail("", fmt.Sprintf("SiegeKit bug: %s declares host-watch variant %d and used %d", c.ID, c.Watch, s.used))
			}
		}
		r := f.Done()
		s.results[c.ID] = r
		results = append(results, r)
		all = append(all, fs...)
	}
	if s.WantSeedURLs {
		if err := s.buildSeedURLs(ctx); err != nil {
			return nil, nil, err
		}
	}
	return results, all, nil
}

func byID(id string) *Check {
	for _, c := range checkList {
		if c.ID == id {
			return c
		}
	}
	panic("urlcheck: no check " + id) // the lists above name only declared checks (TestOrders)
}

// newSession is a target session (ADR 0082) for cfg, on the real clock,
// whose requests count in the running check's row.
func (s *Scan) newSession(cfg egress.Config) *egress.Session {
	sess := s.sharedSession(cfg)
	s.sessions = append(s.sessions, sess)
	return sess
}

// sharedSession is a target session for an input that several checks
// read; its caller decides which row counts it.
func (s *Scan) sharedSession(cfg egress.Config) *egress.Session {
	return egress.NewSession(cfg, egress.Hooks{Send: s.Send})
}

// config is the egress configuration for a request to the target.
func (s *Scan) config() egress.Config {
	return egress.Config{Target: s.Target, Addrs: s.Addrs, Header: s.Header, VerifyTLS: s.deployed(), Version: s.Version}
}

func (s *Scan) deployed() bool { return s.Mode == target.Deployed }

// before is the BeforeOnly variant: the start page is fetched before the
// check, and a host that stopped serving the app stops it. It reports
// whether the check was stopped.
func (s *Scan) before(ctx context.Context, f *report.Finish) bool {
	s.used = BeforeOnly
	if b := s.Watch.Begin(ctx).Block(); b != nil {
		runner.HostBlocked(f, b, nil)
		return true
	}
	return false
}

// begin starts the WholeRun variant; end finishes it, dropping the
// findings read from a block page.
func (s *Scan) begin(ctx context.Context) *egress.Unit {
	s.used = WholeRun
	return s.Watch.Begin(ctx)
}

func (s *Scan) end(ctx context.Context, u *egress.Unit, f *report.Finish, fs []findings.Finding) []findings.Finding {
	if b := u.End(ctx); b != nil {
		return runner.HostBlocked(f, b, fs)
	}
	return fs
}

// platform is the reason every active check gives on a host other than
// Linux or macOS.
func (s *Scan) platform() (report.Unavailable, bool) {
	if s.HostOS != "linux" && s.HostOS != "darwin" {
		return report.Fail(report.CausePlatform, "active tests run only on Linux and macOS (ADR 0119)"), true
	}
	return report.Unavailable{}, false
}

func joinList[T fmt.Stringer](xs []T) string {
	s := make([]string, len(xs))
	for i, x := range xs {
		s[i] = x.String()
	}
	return strings.Join(s, ", ")
}

func addrStrings(addrs []netip.Addr) []string {
	s := make([]string, len(addrs))
	for i, a := range addrs {
		s[i] = a.String()
	}
	return s
}

// auditEntry is the audit log entry of another host a check reaches.
func (s *Scan) auditEntry(u *target.URL, addrs []netip.Addr, verification, confirmed, id string) audit.Entry {
	return audit.Entry{Time: time.Now().UTC(), Version: s.Version, Target: u.String(), Addresses: addrStrings(addrs), Mode: string(s.Mode), Verification: verification, Confirmed: confirmed, Plugins: []string{id}, Environment: s.Env}
}
