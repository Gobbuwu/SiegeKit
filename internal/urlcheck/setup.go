package urlcheck

import (
	"context"
	"fmt"
	"io"

	"github.com/Gobbuwu/SiegeKit/internal/authz"
	"github.com/Gobbuwu/SiegeKit/internal/egress"
	"github.com/Gobbuwu/SiegeKit/internal/findings"
	"github.com/Gobbuwu/SiegeKit/internal/report"
	"github.com/Gobbuwu/SiegeKit/internal/runner"
	"github.com/Gobbuwu/SiegeKit/internal/setuppage"
)

// setupCheck probes well-known first-run setup and install routes (plus any
// user-named --setup-path routes) with GET requests only (issue #132, ADR 0105).
var setupCheck = &Check{
	ID: setuppage.ID, Name: setuppage.Name, Family: setuppage.Family, Watch: WholeRun,
	NotTested:   "The setup-page check asks only for 10 common first-run setup and install paths (plus any given with --setup-path), requires a non-login POST form in the HTML on default paths, and does not execute JavaScript, so single-page setup wizards rendered in scripts or mounted at other paths without --setup-path are not found.",
	unavailable: func(_ context.Context, s *Scan) (report.Unavailable, bool) { return s.platform() },
	plan: func(s *Scan, w io.Writer) {
		n := len(setuppage.Paths(s.SetupPaths))
		extra := ""
		if len(s.SetupPaths) > 0 {
			extra += fmt.Sprintf(" (including %d from --setup-path)", len(s.SetupPaths))
		}
		if len(s.SessionC) > 0 {
			extra += ", and again as account C (" + authz.SessionEnvC + ")"
		}
		fmt.Fprintf(w, "  %-20s siegekit %s: GET %d first-run setup/install path(s)%s; report any still reachable\n",
			setuppage.ID, s.Version, n, extra)
	},
	needs: func(s *Scan) []Need {
		if len(s.SessionC) == 0 {
			return nil
		}
		return []Need{{Kind: TestAccounts, Text: setuppage.ID + " checks setup routes"}}
	},
	run: func(ctx context.Context, s *Scan, f *report.Finish, w io.Writer) (*report.Finish, []findings.Finding, error) {
		n := len(setuppage.Paths(s.SetupPaths))
		input := fmt.Sprintf("%d setup/install path(s) on %s", n, s.Target.Origin())
		if len(s.SetupPaths) > 0 {
			input += fmt.Sprintf(" (%d from --setup-path)", len(s.SetupPaths))
		}
		if len(s.SessionC) > 0 {
			input += "; account C from " + authz.SessionEnvC
		}
		f.SetInput(input)
		u := s.begin(ctx)
		if b := u.Block(); b != nil {
			runner.HostBlocked(f, b, nil)
			return f, nil, nil
		}
		fmt.Fprintf(w, "%s: checking %d setup and install path(s).\n", setuppage.ID, n)
		cfg := s.config()
		cfg.ReadOnly, cfg.Watch = true, u
		res, err := s.SetupCheck(ctx, s.newSession(cfg), s.SetupPaths, s.SessionC, s.Limits.Rate)
		if ctx.Err() != nil {
			return nil, nil, ErrInterrupted
		}
		f.AddGaps(res.Gaps()...)
		var fs []findings.Finding
		if err != nil && !egress.IsBlocked(err) {
			f.Fail("", err.Error())
		} else {
			fs = setuppage.Findings(res)
			f.SetResult(setuppage.Summary(res))
			f.Ran(len(fs))
		}
		return f, s.end(ctx, u, f, fs), nil
	},
}
