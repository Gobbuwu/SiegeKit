package runner

import (
	"context"

	"github.com/Gobbuwu/SiegeKit/internal/egress"
	"github.com/Gobbuwu/SiegeKit/internal/findings"
	"github.com/Gobbuwu/SiegeKit/internal/manifest"
	"github.com/Gobbuwu/SiegeKit/internal/recheck"
	"github.com/Gobbuwu/SiegeKit/internal/report"
)

// rechecks reports whether m's URL findings are sent again (ADR 0091):
// only an active plugin's, which runs on local targets only under the
// attack scan's confirmation (ADR 0005, 0023), so the requests SiegeKit
// sends again are ones the tool already sent there.
func rechecks(m *manifest.Manifest, deployed bool) bool {
	return m.Mode == "active" && !deployed
}

// recheckFindings re-checks fs's tool findings that carry the request the
// tool sent, in the plugin's row f, and returns the findings to report.
func recheckFindings(ctx context.Context, m *manifest.Manifest, opt URLOptions, cfg egress.Config, f *report.Finish, fs []findings.Finding) []findings.Finding {
	if !rechecks(m, opt.Deployed) || !hasReplay(fs) {
		return fs
	}
	// A watch unit of its own, as the plugin's has ended: its start-page
	// read sees a host that stopped serving the app since.
	w := opt.Watch.Begin(ctx)
	if b := w.Block(); b != nil {
		return HostBlocked(f, b, fs)
	}
	cfg.Watch = w
	sess := egress.NewSession(cfg, egress.Hooks{Send: opt.recheckSend})
	fs = recheck.Run(ctx, sess, opt.Limits.Rate, f, fs)
	f.AddTally(sess.Tally())
	if b := w.End(ctx); b != nil {
		return HostBlocked(f, b, fs)
	}
	return fs
}

func hasReplay(fs []findings.Finding) bool {
	for _, x := range fs {
		if x.Replay != nil {
			return true
		}
	}
	return false
}
