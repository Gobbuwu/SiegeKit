package urlcheck

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"path/filepath"
	"strings"

	"github.com/Gobbuwu/SiegeKit/internal/authz"
	"github.com/Gobbuwu/SiegeKit/internal/egress"
	"github.com/Gobbuwu/SiegeKit/internal/findings"
	"github.com/Gobbuwu/SiegeKit/internal/graphql"
	"github.com/Gobbuwu/SiegeKit/internal/report"
	"github.com/Gobbuwu/SiegeKit/internal/runner"
)

var graphqlCheck = &Check{
	ID:        graphql.ID,
	Name:      graphql.Name,
	Family:    graphql.Family,
	Watch:     WholeRun,
	NotTested: "The GraphQL check runs only when given --graphql-url or a GraphQL request in --har. On deployed targets it sends only GET __schema introspection (no batching or query replay); on local targets it tests introspection, a bounded 20-alias query and a bounded 10-query JSON array batch (outside --profile quick), and read-only HAR GraphQL queries under account confirmation (mutations and subscriptions are left out).",
	unavailable: func(_ context.Context, s *Scan) (report.Unavailable, bool) {
		eps, _ := graphql.CollectEndpoints(s.GraphQLURL, s.GraphQLHAR)
		if len(eps) == 0 {
			if s.HAR != "" {
				return report.Skip(report.CauseNoInput, fmt.Sprintf("no GraphQL endpoint was given or found in %s: pass --graphql-url, or send a GraphQL request while recording", filepath.Base(s.HAR))), true
			}
			return report.Skip(report.CauseNoInput, "no GraphQL endpoint was given: pass --graphql-url, or --har with a recording that uses GraphQL"), true
		}
		return s.platform()
	},
	plan: func(s *Scan, w io.Writer) {
		eps, _ := graphql.CollectEndpoints(s.GraphQLURL, s.GraphQLHAR)
		if s.deployed() {
			fmt.Fprintf(w, "  %-20s siegekit %s: GET __schema introspection on %d GraphQL endpoint(s) (%s)\n",
				graphql.ID, s.Version, len(eps), strings.Join(eps, ", "))
			return
		}
		parts := []string{"POST/GET __schema introspection"}
		if s.Profile != "quick" {
			parts = append(parts, fmt.Sprintf("bounded %d-alias and %d-item array batching", graphql.AliasBatchCount, graphql.ArrayBatchCount))
		}
		if s.GraphQLHAR != nil && len(s.GraphQLHAR.Queries) > 0 {
			who := "as account A, " + s.otherAccounts() + "with no login"
			if s.otherAccounts() == "" {
				who = "as account A and with no login"
			}
			if note := s.accountsNotTested(); note != "" {
				who += " (" + note + ")"
			}
			parts = append(parts, fmt.Sprintf("replay %d GraphQL query request(s) from %s %s", len(s.GraphQLHAR.Queries), filepath.Base(s.HAR), who))
		}
		fmt.Fprintf(w, "  %-20s siegekit %s: test %d GraphQL endpoint(s) (%s): %s\n",
			graphql.ID, s.Version, len(eps), strings.Join(eps, ", "), strings.Join(parts, "; "))
	},
	needs: func(s *Scan) []Need {
		if !s.deployed() && s.GraphQLHAR != nil && len(s.GraphQLHAR.Queries) > 0 {
			return []Need{{Kind: TestAccounts, Text: graphql.ID + " replays GraphQL queries"}}
		}
		return nil
	},
	run: func(ctx context.Context, s *Scan, f *report.Finish, w io.Writer) (*report.Finish, []findings.Finding, error) {
		eps, epGaps := graphql.CollectEndpoints(s.GraphQLURL, s.GraphQLHAR)
		var inputParts []string
		if s.GraphQLURL != "" {
			inputParts = append(inputParts, s.GraphQLURL+" (from --graphql-url)")
		}
		if s.GraphQLHAR != nil && len(s.GraphQLHAR.Endpoints) > 0 {
			base := filepath.Base(s.HAR)
			if len(s.GraphQLHAR.Queries) > 0 {
				inputParts = append(inputParts, fmt.Sprintf("%s, %d GraphQL endpoint(s), %d query request(s)%s",
					base, len(s.GraphQLHAR.Endpoints), len(s.GraphQLHAR.Queries), s.accountsInput()))
			} else {
				inputParts = append(inputParts, fmt.Sprintf("%s, %d GraphQL endpoint(s)", base, len(s.GraphQLHAR.Endpoints)))
			}
		}
		f.SetInput(strings.Join(inputParts, "; "))
		f.AddGaps(epGaps...)
		if !s.deployed() && s.GraphQLHAR != nil {
			f.AddGaps(s.GraphQLHAR.QueryGaps...)
		}
		u := s.begin(ctx)
		if b := u.Block(); b != nil {
			runner.HostBlocked(f, b, nil)
			return f, nil, nil
		}
		fmt.Fprintf(w, "%s: checking %d GraphQL endpoint(s).\n", graphql.ID, len(eps))
		cfg := s.config()
		cfg.Local, cfg.ReadOnly, cfg.Watch = !s.deployed(), s.deployed(), u
		acc := authz.Accounts{B: s.SessionB, C: s.SessionC}
		res, err := s.GraphQLCheck(ctx, s.newSession(cfg), graphql.Options{
			Mode:      s.Mode,
			Profile:   s.Profile,
			Rate:      s.Limits.Rate,
			Endpoints: eps,
			HAR:       s.GraphQLHAR,
			Accounts:  acc,
			HARUser:   s.HARUser,
		})
		if ctx.Err() != nil {
			return nil, nil, ErrInterrupted
		}
		f.AddGaps(res.Gaps()...)
		var fs []findings.Finding
		if err != nil && !egress.IsBlocked(err) {
			f.Fail("", err.Error())
		} else {
			cWorks := res.QueriesRan && res.Queries.CWorks()
			fs = graphql.Findings(s.Target.Origin(), res, cWorks, s.HARUser)
			graphql.RecordCandidates(f, s.Target.Origin(), res, s.HARUser)
			f.SetResult(graphql.Summary(res, s.GraphQLHAR, cWorks, s.HARUser))
			f.Ran(len(fs))
		}
		return f, s.end(ctx, u, f, fs), nil
	},
}

func (s *Scan) graphqlLedgerEvents() []report.RouteEvent {
	eps, _ := graphql.CollectEndpoints(s.GraphQLURL, s.GraphQLHAR)
	if len(eps) == 0 && (s.GraphQLHAR == nil || len(s.GraphQLHAR.Queries) == 0) {
		return nil
	}
	pr, selected := s.results[graphql.ID]
	var events []report.RouteEvent
	method := http.MethodPost
	if s.deployed() {
		method = http.MethodGet
	}
	for _, ep := range eps {
		src := report.SourceHAR
		if ep == s.GraphQLURL {
			src = report.SourceFlag
		}
		ev := report.RouteEvent{
			Method:    method,
			Path:      ep,
			MatchPath: ep,
			Source:    src,
		}
		if selected {
			ev.Check = graphql.ID
			ev.Status, ev.Cause = checkDisposition(pr)
		}
		events = append(events, ev)
	}
	if s.GraphQLHAR != nil && !s.deployed() {
		for _, q := range s.GraphQLHAR.Queries {
			ev := report.RouteEvent{
				Method: q.Method,
				Path:   report.URLGapPath(q.Path),
				Source: report.SourceHAR,
			}
			if selected {
				ev.Check = graphql.ID
				ev.Status, ev.Cause = checkDisposition(pr)
			}
			events = append(events, ev)
		}
	}
	return events
}
