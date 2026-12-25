package urlcheck

import (
	"context"
	"fmt"
	"io"
	"net/http"

	"github.com/Gobbuwu/SiegeKit/internal/aiendpoint"
	"github.com/Gobbuwu/SiegeKit/internal/egress"
	"github.com/Gobbuwu/SiegeKit/internal/findings"
	"github.com/Gobbuwu/SiegeKit/internal/report"
	"github.com/Gobbuwu/SiegeKit/internal/runner"
)

var aiCheck = &Check{
	ID:        aiendpoint.ID,
	Name:      aiendpoint.Name,
	Family:    aiendpoint.Family,
	Attack:    true,
	Watch:     WholeRun,
	NotTested: "The AI endpoint check runs only on local targets when given --ai-url and --ai-body (containing {prompt}), outside --profile quick, after a person confirms spending AI credits in a terminal. It sends at most 7 bounded canary requests to test direct instruction override (LLM01), hidden system-prompt or secret disclosure (LLM07/LLM02) and unescaped HTML reflection of model output (LLM05). Indirect prompt injection through external documents or databases, multi-turn jailbreaks, tool or function-calling agency (LLM06), vector stores and cloud-graded stochastic prompt suites (garak, promptfoo) are not tested.",
	unavailable: func(_ context.Context, s *Scan) (report.Unavailable, bool) {
		switch {
		case s.deployed():
			return report.Skip(report.CauseTargetMode, localOnly), true
		case runner.ProfileSkip(true, s.Profile) != "":
			return report.Skip(report.CauseProfile, runner.ProfileSkip(true, s.Profile)), true
		case s.AIEndpoint == nil:
			return report.Skip(report.CauseNoInput, "no AI endpoint was given: pass --ai-url and --ai-body (containing {prompt}) to test direct prompt injection, system-prompt leakage and unescaped HTML output"), true
		}
		return s.platform()
	},
	plan: func(s *Scan, w io.Writer) {
		fmt.Fprintf(w, "  %-20s siegekit %s: up to %d canary POST requests to %s (%s), at most one per second, testing prompt injection, system-prompt leakage and unescaped HTML output\n",
			aiendpoint.ID, s.Version, aiendpoint.MaxRequests, report.URLGapPath(s.AIEndpoint.Path), s.AIEndpoint.ContentType())
	},
	needs: func(s *Scan) []Need {
		return []Need{{
			Kind:   WriteList,
			Phrase: aiendpoint.ConfirmPhrase,
			Text: fmt.Sprintf("%s will send up to %d canary prompts to %s (%s). If the app forwards prompts to a paid AI provider, those requests may consume API credits and write chat history. Type %q to run them: ",
				aiendpoint.ID, aiendpoint.MaxRequests, s.AIEndpoint.URL, s.Target, aiendpoint.ConfirmPhrase),
			NoTerminal: fmt.Sprintf("it may consume paid AI provider credits, so a person must type %q in a terminal; run this command yourself (an AI assistant should ask you to). No flag skips this",
				aiendpoint.ConfirmPhrase),
		}}
	},
	run: func(ctx context.Context, s *Scan, f *report.Finish, w io.Writer) (*report.Finish, []findings.Finding, error) {
		pathOnly := report.URLGapPath(s.AIEndpoint.Path)
		f.SetInput(fmt.Sprintf("%s (%s, from --ai-url)", pathOnly, s.AIEndpoint.ContentType()))
		u := s.begin(ctx)
		if b := u.Block(); b != nil {
			runner.HostBlocked(f, b, nil)
			return f, nil, nil
		}
		fmt.Fprintf(w, "%s: probing %s.\n", aiendpoint.ID, pathOnly)
		cfg := s.config()
		cfg.Local, cfg.ReadOnly, cfg.Watch = true, false, u
		fn := s.AICheck
		if fn == nil {
			fn = aiendpoint.Check
		}
		res, err := fn(ctx, s.newSession(cfg), s.AIEndpoint, aiendpoint.Options{Rate: s.Limits.Rate})
		if ctx.Err() != nil {
			return nil, nil, ErrInterrupted
		}
		f.AddGaps(res.Gaps()...)
		var fs []findings.Finding
		if err != nil && !egress.IsBlocked(err) {
			f.Fail("", err.Error())
		} else {
			fs = aiendpoint.Findings(s.Target.Origin(), s.AIEndpoint, res)
			f.SetResult(res.Summary())
			f.Ran(len(fs))
		}
		return f, s.end(ctx, u, f, fs), nil
	},
}

func (s *Scan) aiLedgerEvents() []report.RouteEvent {
	if s.AIEndpoint == nil {
		return nil
	}
	pathOnly := report.URLGapPath(s.AIEndpoint.Path)
	ev := report.RouteEvent{
		Method:    http.MethodPost,
		Path:      pathOnly,
		MatchPath: pathOnly,
		Source:    report.SourceFlag,
	}
	if pr, ok := s.results[aiendpoint.ID]; ok {
		ev.Check = aiendpoint.ID
		ev.Status, ev.Cause = checkDisposition(pr)
	}
	return []report.RouteEvent{ev}
}
