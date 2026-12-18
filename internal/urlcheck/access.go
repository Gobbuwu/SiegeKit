package urlcheck

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/Gobbuwu/SiegeKit/internal/authz"
	"github.com/Gobbuwu/SiegeKit/internal/checks"
	"github.com/Gobbuwu/SiegeKit/internal/coderoutes"
	"github.com/Gobbuwu/SiegeKit/internal/egress"
	"github.com/Gobbuwu/SiegeKit/internal/findings"
	"github.com/Gobbuwu/SiegeKit/internal/openapi"
	"github.com/Gobbuwu/SiegeKit/internal/report"
	"github.com/Gobbuwu/SiegeKit/internal/runner"
)

// The access checks replay a recording made as test account A: the read
// replay as other accounts and with no login (ADR 0035), and the write
// replay, which changes data (ADR 0049).

// ChangeTestData is what a person types before access-control-write
// changes data (ADR 0049 item 3).
const ChangeTestData = "change test data"

var authzCheck = &Check{
	ID: authz.ID, Name: authz.Name, Family: authz.Family, Watch: WholeRun,
	NotTested: "Access control: whether every request checks that this user may access this record. The access-control check (URL scans with --har) replays only the GET and HEAD requests of a browser recording made as one test account, plus OpenAPI routes without path parameters, as a second account and with no login; it reports an answer only when the second account gets exactly the first account's answer while a request with no login is refused, or when a request with no login gets the first account's answer with its login name in it, or a JSON answer with a field named like a password, hash, secret, key or token that holds a value. It does not test pages the recording did not reach, other IDs beyond the capped neighbor-ID guesses tried on local targets, changes (POST, PUT, PATCH, DELETE), answers that differ on every request, secrets given only to logged-in accounts, or data readable with no login that neither names the first account nor has a field named like a secret. Without --har, access control is not tested.",
	unavailable: func(_ context.Context, s *Scan) (report.Unavailable, bool) {
		switch {
		case s.HARRequests == nil:
			return report.Skip(report.CauseNoInput, "no HAR file was given: pass --har (a browser recording made as test account A) and set "+authz.SessionEnv+" and "+authz.SessionEnvC+" to accounts B's and C's session headers to test access between accounts"), true
		case len(s.HARRequests.Requests) == 0:
			if len(s.HARRequests.Recorded) == 0 {
				return report.Skip(report.CauseNoInput, fmt.Sprintf("%s has no HTTP request to replay", filepath.Base(s.HAR))), true
			}
			return report.Skip(report.CauseNoInput, fmt.Sprintf("%s has no GET or HEAD request to replay (%d naming an action left out, ADR 0048); its %d request(s) go to zap-active (ADR 0047)", filepath.Base(s.HAR), s.HARRequests.Action, len(s.HARRequests.Recorded))), true
		}
		return s.platform()
	},
	plan: func(s *Scan, w io.Writer) {
		who := "as account A, " + s.otherAccounts() + "with no login"
		if s.otherAccounts() == "" {
			who = "as account A and with no login"
		}
		if note := s.accountsNotTested(); note != "" {
			who += " (" + note + ")"
		}
		fmt.Fprintf(w, "  %-20s siegekit %s: replay %d GET and HEAD request(s) from %s %s\n",
			authz.ID, s.Version, len(s.HARRequests.Requests), filepath.Base(s.HAR), who)
		if !s.deployed() {
			fmt.Fprintf(w, "  %-20s and every GET route of the OpenAPI spec, if one is given or found, filled with IDs from %s (at most %d, ADR 0052)\n",
				"", filepath.Base(s.HAR), authz.MaxSweep)
			if routes := s.codeRoutes(); len(routes) > 0 {
				fmt.Fprintf(w, "  %-20s and the %d GET route(s) found in the server code in %s, filled the same way (ADR 0053)\n",
					"", len(routes), s.Source)
			}
		}
	},
	// The replay uses account sessions: a person types that they are test
	// accounts (owner Q5, 2026-11-21, ADR 0035).
	needs: func(*Scan) []Need {
		return []Need{{Kind: TestAccounts, Text: authz.ID + " replays requests"}}
	},
	run: func(ctx context.Context, s *Scan, f *report.Finish, w io.Writer) (*report.Finish, []findings.Finding, error) {
		h := s.HARRequests
		h.Sessions = []http.Header{s.SessionB, s.SessionC}
		inSpec := addSpecRequests(h, s.Spec, s.codeRoutes(), s.deployed())
		input := fmt.Sprintf("%s, %d request(s) recorded as account A", filepath.Base(s.HAR), len(h.Requests)-h.FromSpec-h.FromSweep)
		if h.FromSpec > 0 {
			input += fmt.Sprintf("; %d route(s) from the OpenAPI spec %s", h.FromSpec, s.Spec.Source)
		}
		if n := h.FromSweep - h.FromCodeSweep; n > 0 {
			input += fmt.Sprintf("; %d route(s) swept from the OpenAPI spec %s with IDs from the HAR file", n, s.Spec.Source)
		}
		input += s.SpecNote
		input += s.codeInput(inSpec)
		input += s.accountsInput()
		f.SetInput(input)
		f.AddGaps(s.SpecGaps...)
		// What the caps left out (ADR 0087): requests over the replay's
		// and the sweep's limits, and the server code not read.
		f.AddGaps(h.Gaps...)
		if s.Code != nil && s.CodeErr == nil {
			f.AddGaps(s.Code.Gaps...)
		}
		if s.probeBlock != nil {
			// The spec's routes could not be read (ADR 0071).
			runner.HostBlocked(f, s.probeBlock, nil)
			return f, nil, nil
		}
		u := s.begin(ctx)
		if b := u.Block(); b != nil {
			runner.HostBlocked(f, b, nil)
			return f, nil, nil
		}
		fmt.Fprintf(w, "%s: replaying %d request(s).\n", authz.ID, len(h.Requests))
		cfg := s.config()
		cfg.Local, cfg.ReadOnly, cfg.Watch = !s.deployed(), true, u
		sess := s.newSession(cfg)
		acc := authz.Accounts{B: s.SessionB, C: s.SessionC}
		res, err := s.AuthzCheck(ctx, sess, h.Requests, acc, s.Limits.Rate)
		if ctx.Err() != nil {
			return nil, nil, ErrInterrupted
		}
		f.AddGaps(res.Gaps()...)
		var idRes authz.IDGuessResult
		var idErr error
		if err == nil && !s.deployed() && s.IDGuessCheck != nil {
			recEnd := max(0, len(h.Requests)-h.FromSpec-h.FromSweep)
			idRes, idErr = s.IDGuessCheck(ctx, sess, h.Requests[:recEnd], res, acc, s.HARUser, s.Limits.Rate, s.Mode)
			if ctx.Err() != nil {
				return nil, nil, ErrInterrupted
			}
			f.AddGaps(idRes.AllGaps()...)
			s.idGuesses = idRes.Replays
			if idRes.CWorks() {
				res.CWorkedElsewhere = true
			}
		}
		var fs []findings.Finding
		// A block ends the replay early; end reports it and drops what was
		// read from the block page (ADR 0071).
		if err != nil && !egress.IsBlocked(err) {
			f.Fail("", err.Error())
		} else if idErr != nil && !egress.IsBlocked(idErr) {
			f.Fail("", idErr.Error())
		} else {
			fs = authz.Findings(s.Target.Origin(), res, s.HARUser)
			fs = append(fs, authz.IDGuessFindings(s.Target.Origin(), idRes, s.HARUser)...)
			f.SetResult(authz.SummaryWithIDGuesses(res, h, s.HARUser, authz.Count(res, s.HARUser), idRes))
			authz.RecordCandidates(f, s.Target.Origin(), res, s.HARUser)
			authz.RecordIDGuessCandidates(f, s.Target.Origin(), idRes, s.HARUser)
			f.Ran(len(fs))
		}
		return f, s.end(ctx, u, f, fs), nil
	},
}

// Write replay changes data: local only, off unless asked for, and left
// out of --profile quick (ADR 0049 items 1 and 2).
var writeCheck = &Check{
	ID: authz.WriteID, Name: authz.WriteName, Family: authz.Family, Attack: true, Watch: WholeRun,
	unavailable: func(_ context.Context, s *Scan) (report.Unavailable, bool) {
		switch {
		case s.deployed():
			return report.Skip(report.CauseTargetMode, "changes data, so it runs only on local targets"), true
		case runner.ProfileSkip(true, s.Profile) != "":
			return report.Skip(report.CauseProfile, runner.ProfileSkip(true, s.Profile)), true
		case !s.ReplayWrites:
			return report.Skip(report.CauseNoInput, "off unless asked for, because it changes data: pass --replay-writes with --har (recorded as test account A) to replay its POST, PUT, PATCH and DELETE requests as account B and with no login"), true
		case len(s.Writes.Writes) == 0 && len(s.Writes.POSTReads) == 0 && len(s.Writes.Flows) == 0 && !s.PendingOpenAPI:
			return report.Skip(report.CauseNoInput, fmt.Sprintf("%s has no POST, PUT, PATCH or DELETE request to replay (%d could log in, log out or lock an account out and are never replayed)", filepath.Base(s.HAR), s.Writes.Lockout)), true
		}
		return s.platform()
	},
	plan: func(s *Scan, w io.Writer) {
		who := s.writeSenders()
		if note := s.accountsNotTested(); note != "" {
			who += " (" + note + ")"
		}
		recorded, tried, fromSpec := s.Writes.Counts()
		postReads := len(s.Writes.POSTReads)
		flows := len(s.Writes.Flows)
		readWho := "as account A, " + s.otherAccounts() + "with no login"
		if s.otherAccounts() == "" {
			readWho = "as account A and with no login"
		}
		if note := s.accountsNotTested(); note != "" {
			readWho += " (" + note + ")"
		}
		if len(s.Writes.Writes) == 0 && postReads > 0 && flows == 0 {
			fmt.Fprintf(w, "  %-20s siegekit %s: replay %d read-named method call(s) sent as POST from %s %s; a method named like a read can still change data\n",
				authz.WriteID, s.Version, postReads, filepath.Base(s.HAR), readWho)
			return
		}
		fmt.Fprintf(w, "  %-20s siegekit %s: replay %d POST, PUT, PATCH and DELETE request(s) from %s, and try %d PUT, PATCH or DELETE request(s) it did not make on account A's objects, %s, each on a copy of account A's object where the recording shows how A made it; this changes data\n",
			authz.WriteID, s.Version, recorded, filepath.Base(s.HAR), tried, who)
		if fromSpec > 0 {
			fmt.Fprintf(w, "  %-20s and try %d unrecorded write request(s) from the OpenAPI spec with account A's read-back %s\n",
				"", fromSpec, who)
		}
		if postReads > 0 {
			fmt.Fprintf(w, "  %-20s and replay %d read-named method call(s) sent as POST from %s %s\n",
				"", postReads, filepath.Base(s.HAR), readWho)
		}
		if flows > 0 {
			fmt.Fprintf(w, "  %-20s and test %d multi-step workflow(s) as account A with prerequisite steps skipped (CWE-841)\n",
				"", flows)
		}
	},
	// After "test accounts", the person reads the writes and types a second
	// phrase (ADR 0049 item 3). No flag or environment variable skips it; a
	// program that drives a pseudo-terminal can type it (ADR 0044).
	needs: func(s *Scan) []Need {
		total := len(s.Writes.Writes) + len(s.Writes.POSTReads) + len(s.Writes.Flows)
		if total == 0 && s.PendingOpenAPI {
			return []Need{{Kind: TestAccounts, Text: authz.WriteID + " replays writes"}}
		}
		var b strings.Builder
		fmt.Fprintf(&b, "%s will send these %d request(s) to %s:\n", authz.WriteID, total, s.Target)
		for _, w := range s.Writes.Writes {
			note := ""
			if w.FromSpec {
				note = " (from the OpenAPI spec)"
			} else if w.Tried {
				note = " (not in the recording)"
			}
			if len(w.Steps) > 0 {
				note += fmt.Sprintf(" (account A first sends %d of its earlier writes again)", len(w.Steps))
			}
			fmt.Fprintf(&b, "  %s%s\n", w.Label(), note)
		}
		for _, pr := range s.Writes.POSTReads {
			fmt.Fprintf(&b, "  %s (read-named method call)\n", pr.Label())
		}
		for _, fl := range s.Writes.Flows {
			fmt.Fprintf(&b, "  %s (workflow step-skip check as account A)\n", fl.Label())
		}
		fmt.Fprintf(&b, "Each is sent %s; where the recording shows how account A made the object, SiegeKit first makes a copy with A's request. Only what the recording did is tested, plus PUT, PATCH and DELETE on A's objects: record every kind of change the app has (create, edit and delete each kind of object, send each form, finish a purchase). This changes data in the app: use a throwaway database or a snapshot. Type %q to run them: ", s.writeSenders(), ChangeTestData)
		return []Need{
			{Kind: TestAccounts, Text: authz.WriteID + " replays writes"},
			{Kind: WriteList, Text: b.String(), Phrase: ChangeTestData,
				NoTerminal: fmt.Sprintf("it changes data in the app, so a person must type %q in a terminal; run this command yourself (an AI assistant should ask you to). No flag skips this", ChangeTestData)},
		}
	},
	run: func(ctx context.Context, s *Scan, f *report.Finish, w io.Writer) (*report.Finish, []findings.Finding, error) {
		recorded, tried, fromSpec := s.Writes.Counts()
		postReads := len(s.Writes.POSTReads)
		flows := len(s.Writes.Flows)
		input := fmt.Sprintf("%s, %d write(s) recorded as account A, %d tried on A's objects", filepath.Base(s.HAR), recorded, tried)
		if fromSpec > 0 {
			input += fmt.Sprintf(", %d from the OpenAPI spec", fromSpec)
		}
		if postReads > 0 {
			input += fmt.Sprintf(", %d read-named method call(s) sent as POST", postReads)
		}
		if flows > 0 {
			input += fmt.Sprintf(", %d workflow step-skip check(s)", flows)
		}
		if s.PendingOpenAPI {
			input += s.SpecNote
		}
		f.SetInput(input + s.accountsInput())
		f.AddGaps(s.Writes.Gaps...)
		u := s.begin(ctx)
		if b := u.Block(); b != nil {
			runner.HostBlocked(f, b, nil)
			return f, nil, nil
		}
		switch {
		case len(s.Writes.Writes) == 0 && postReads == 0 && flows > 0:
			fmt.Fprintf(w, "%s: testing %d multi-step workflow(s).\n", authz.WriteID, flows)
		case postReads == 0:
			fmt.Fprintf(w, "%s: replaying %d write(s).\n", authz.WriteID, len(s.Writes.Writes))
		case len(s.Writes.Writes) == 0:
			fmt.Fprintf(w, "%s: replaying %d read-named method call(s).\n", authz.WriteID, postReads)
		default:
			fmt.Fprintf(w, "%s: replaying %d write(s) and %d read-named method call(s).\n", authz.WriteID, len(s.Writes.Writes), postReads)
		}
		cfg := egress.Config{Target: s.Target, Addrs: s.Addrs, Header: s.Header, Version: s.Version, Watch: u}
		sess := s.newSession(cfg)
		acc := authz.Accounts{B: s.SessionB, C: s.SessionC}
		res := authz.WriteResult{BTested: s.SessionB != nil, CTested: s.SessionC != nil}
		var err error
		if len(s.Writes.Writes) > 0 {
			res, err = s.WriteCheck(ctx, sess, s.Writes.Writes, acc, s.HARUser, s.Limits.Rate, s.Mode)
			if ctx.Err() != nil {
				return nil, nil, ErrInterrupted
			}
		}
		postRes := authz.POSTReadResult{BTested: s.SessionB != nil, CTested: s.SessionC != nil}
		if postReads > 0 && err == nil {
			fn := s.POSTReadCheck
			if fn == nil {
				fn = authz.CheckPOSTReads
			}
			postRes, err = fn(ctx, sess, s.Writes.POSTReads, acc, s.Limits.Rate, s.Mode)
			if ctx.Err() != nil {
				return nil, nil, ErrInterrupted
			}
		}
		var flowRes authz.FlowResult
		if flows > 0 && err == nil {
			fn := s.FlowCheck
			if fn == nil {
				fn = authz.CheckFlows
			}
			flowRes, err = fn(ctx, sess, s.Writes.Flows, s.Limits.Rate, s.Mode)
			if ctx.Err() != nil {
				return nil, nil, ErrInterrupted
			}
		}
		f.AddGaps(res.Gaps(s.Target.Origin())...)
		f.AddGaps(postRes.Gaps()...)
		f.AddGaps(flowRes.Gaps()...)
		var fs []findings.Finding
		if err != nil && !egress.IsBlocked(err) {
			f.Fail("", err.Error())
		} else {
			if postRes.CWorks() {
				res.CWorkedElsewhere = true
			}
			cWorks := res.CWorks() || postRes.CWorks()
			if len(s.Writes.Writes) > 0 || len(res.Replays) > 0 {
				fs = append(fs, authz.WriteFindings(s.Target.Origin(), res)...)
				authz.RecordWriteCandidates(f, s.Target.Origin(), res)
			}
			if postReads > 0 || len(postRes.Replays) > 0 {
				fs = append(fs, authz.POSTReadFindings(s.Target.Origin(), postRes, cWorks, s.HARUser)...)
				authz.RecordPOSTReadCandidates(f, s.Target.Origin(), postRes, s.HARUser)
			}
			if flows > 0 || len(flowRes.Replays) > 0 {
				fs = append(fs, authz.FlowFindings(s.Target.Origin(), flowRes)...)
				authz.RecordFlowCandidates(f, s.Target.Origin(), flowRes)
			}
			f.SetResult(res.WriteSummaryWithExtras(s.Writes, postRes, flowRes, s.HARUser))
			f.Ran(len(fs))
		}
		return f, s.end(ctx, u, f, fs), nil
	},
}

// SpecWritePrompt formats the confirmation prompt for OpenAPI-derived writes
// fetched from a remote --openapi URL after scanning starts (ADR 0111).
func (s *Scan) SpecWritePrompt(added []authz.Write) string {
	var b strings.Builder
	fmt.Fprintf(&b, "%s will send these %d OpenAPI write request(s) to %s:\n", authz.WriteID, len(added), s.Target)
	for _, wr := range added {
		fmt.Fprintf(&b, "  %s (from the OpenAPI spec)\n", wr.Label())
	}
	fmt.Fprintf(&b, "Each is sent %s; where the recording shows how account A made the object, SiegeKit first makes a copy with A's request. This changes data in the app: use a throwaway database or a snapshot. Type %q to run them: ", s.writeSenders(), ChangeTestData)
	return b.String()
}

// otherAccounts names the accounts besides A that the replays use, as
// "as account C, as account B and " (C first, ADR 0051), or "".
func (s *Scan) otherAccounts() string {
	out := ""
	if s.SessionC != nil {
		out += "as account C, "
	}
	if s.SessionB != nil {
		out += "as account B, "
	}
	if out != "" {
		out = strings.TrimSuffix(out, ", ") + " and "
	}
	return out
}

// writeSenders names the write replay's senders in the order they send
// (ADR 0051 item 2).
func (s *Scan) writeSenders() string {
	switch {
	case s.SessionC != nil && s.SessionB != nil:
		return "as account C, with no login and as account B"
	case s.SessionC != nil:
		return "as account C and with no login"
	case s.SessionB != nil:
		return "as account B and with no login"
	}
	return "with no login"
}

// accountsNotTested says which session variables are not set, or "".
func (s *Scan) accountsNotTested() string {
	switch {
	case s.SessionB == nil && s.SessionC == nil:
		return authz.SessionEnv + " and " + authz.SessionEnvC + " not set: accounts B and C are not tested"
	case s.SessionB == nil:
		return authz.SessionEnv + " not set: account B is not tested"
	case s.SessionC == nil:
		return authz.SessionEnvC + " not set: account C, an account outside A's shared spaces, is not tested"
	}
	return ""
}

// accountsInput names the session variables given, for the report.
func (s *Scan) accountsInput() string {
	out := ""
	if s.SessionB != nil {
		out += "; account B from " + authz.SessionEnv
	}
	if s.SessionC != nil {
		out += "; account C from " + authz.SessionEnvC
	}
	return out
}

// addSpecRequests adds the spec's routes to the requests access-control
// replays: its GET routes without parameters on every target (ADR 0035),
// and on local targets the route sweep, every GET route filled from the
// IDs A's recording showed (ADR 0052).
//
// On local targets it then sweeps the routes read from the server code
// (ADR 0053), filled the same way, leaving out those the spec already
// has: the spec says which parameters are required, the code does not.
// It returns how many code routes the spec already had.
func addSpecRequests(h *authz.HAR, spec *openapi.Spec, code []authz.SpecRoute, deployed bool) (inSpec int) {
	specPaths := map[string]bool{}
	if spec != nil {
		base, _ := openapi.BasePath(spec.Data, spec.Format)
		h.AddSpecRoutes(authz.SpecRoutes(spec.Data, spec.Format), base)
		if !deployed {
			sw := authz.SweepRoutes(spec.Data, spec.Format)
			for _, rt := range sw {
				specPaths[routeShape(base+rt.Path)] = true
			}
			h.AddSweepRoutes(sw, base)
		}
	}
	if deployed || len(code) == 0 {
		return 0
	}
	var rest []authz.SpecRoute
	for _, rt := range code {
		if specPaths[routeShape(rt.Path)] {
			inSpec++
			continue
		}
		rest = append(rest, rt)
	}
	h.AddSweepRoutes(rest, "")
	return inSpec
}

var rePathName = regexp.MustCompile(`\{[^{}/]*\}`)

// routeShape is a route path with its parameter names left out and no
// trailing slash, so /rooms/{rid} in the code and /rooms/{roomId} in the
// spec are the same route.
func routeShape(p string) string {
	p = rePathName.ReplaceAllString(p, "{}")
	if len(p) > 1 {
		p = strings.TrimSuffix(p, "/")
	}
	return p
}

// codeRoutes returns the routes read from --source, or nil.
func (s *Scan) codeRoutes() []authz.SpecRoute {
	if s.Code == nil || s.CodeErr != nil {
		return nil
	}
	return s.Code.Routes
}

// codeInput describes what was read from the server code, for the
// report's input line.
func (s *Scan) codeInput(inSpec int) string {
	if s.Code == nil {
		return ""
	}
	if s.CodeErr != nil {
		return fmt.Sprintf("; no routes read from the server code in %s (%v)", s.Source, s.CodeErr)
	}
	c := s.Code
	var kinds []string
	for _, k := range []string{coderoutes.KindGo, coderoutes.KindRocketChat, coderoutes.KindExpress} {
		if c.Found[k] > 0 {
			kinds = append(kinds, fmt.Sprintf("%s %d", k, c.Found[k]))
		}
	}
	out := fmt.Sprintf("; server code in %s: %d file(s) read, %d GET route(s) found", s.Source, c.Files, len(c.Routes))
	if len(kinds) > 0 {
		out += " (" + strings.Join(kinds, ", ") + ")"
	}
	if inSpec > 0 {
		out += fmt.Sprintf(", %d of them also in the OpenAPI spec and swept from it", inSpec)
	}
	out += fmt.Sprintf(", %d request(s) swept from them with IDs from the HAR file", s.HARRequests.FromCodeSweep)
	var left []string
	if c.Unresolved > 0 {
		left = append(left, fmt.Sprintf("%d route(s) whose path the code builds at run time, as a wildcard or by mounting a router (not swept)", c.Unresolved))
	}
	if c.TooBig > 0 {
		left = append(left, fmt.Sprintf("%d file(s) over the size or count limits (not read)", c.TooBig))
	}
	if c.TooDeep > 0 {
		left = append(left, fmt.Sprintf("%d folder(s) deeper than %d levels (not read)", c.TooDeep, checks.MaxDepth))
	}
	if c.Unparsed > 0 {
		left = append(left, fmt.Sprintf("%d Go file(s) that did not parse", c.Unparsed))
	}
	if c.Truncated {
		left = append(left, "the Go code was too large to follow to the end, so routes may be missing")
	}
	if len(left) > 0 {
		out += "; " + strings.Join(left, "; ")
	}
	return out
}
