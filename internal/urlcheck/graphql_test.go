package urlcheck

import (
	"context"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/Gobbuwu/SiegeKit/internal/authz"
	"github.com/Gobbuwu/SiegeKit/internal/egress"
	"github.com/Gobbuwu/SiegeKit/internal/graphql"
	"github.com/Gobbuwu/SiegeKit/internal/report"
	"github.com/Gobbuwu/SiegeKit/internal/target"
)

func TestGraphQLNoInputAndProfile(t *testing.T) {
	// No --graphql-url and no HAR GraphQL -> CauseNoInput (0 requests).
	s := newScan(t, Inputs{}, Deps{}, graphql.ID)
	o := run(t, s)
	r := o.get(t, graphql.ID)
	if r.Status() != report.Skipped || r.Cause() != report.CauseNoInput || r.Requests() != 0 {
		t.Fatalf("no input: %+v", r)
	}
	if !strings.Contains(r.Reason(), "--graphql-url") {
		t.Errorf("reason %q missing --graphql-url", r.Reason())
	}

	// HAR without GraphQL -> CauseNoInput names HAR basename.
	sHAR := newScan(t, Inputs{HAR: "/tmp/app.har"}, Deps{}, graphql.ID)
	oHAR := run(t, sHAR)
	rHAR := oHAR.get(t, graphql.ID)
	if rHAR.Status() != report.Skipped || rHAR.Cause() != report.CauseNoInput || !strings.Contains(rHAR.Reason(), "app.har") {
		t.Fatalf("har without graphql: %+v", rHAR)
	}
}

func TestGraphQLNeedsAndRun(t *testing.T) {
	gqlHAR := &authz.GraphQLHAR{
		Endpoints: []string{"/graphql"},
		QueryGaps: []report.Gap{report.URLGap(report.GapOverLimit, "/graphql", "51st query capped")},
		Queries: []authz.POSTRead{{
			Method:     http.MethodPost,
			Path:       "/graphql",
			Body:       []byte(`{"query":"{ me { id } }"}`),
			RPCKind:    "GraphQL",
			MethodName: "me",
		}},
	}

	// Deployed target with HAR queries requires no TestAccounts and runs ReadOnly,
	// and must not report local-only HAR QueryGaps.
	depDep := Deps{
		GraphQLCheck: func(_ context.Context, sess *egress.Session, opts graphql.Options) (graphql.Result, error) {
			cfg := sess.Config()
			if !cfg.ReadOnly || cfg.Local || opts.Mode != target.Deployed {
				t.Errorf("deployed config %+v opts=%+v", cfg, opts)
			}
			sendOn(sess, 1)
			return graphql.Result{
				Endpoints:          []string{"/graphql"},
				IntrospectionTried: 1,
				Introspection:      []graphql.IntrospectionHit{{Path: "/graphql", Method: http.MethodGet, TypeCount: 5}},
			}, nil
		},
	}
	sDep := newScan(t, Inputs{Mode: target.Deployed, GraphQLURL: "/graphql", GraphQLHAR: gqlHAR}, depDep, graphql.ID)
	sDep.Prepare(t.Context(), nil)
	if needs := sDep.Needs(graphql.ID); len(needs) != 0 {
		t.Fatalf("deployed needs = %+v, want none", needs)
	}
	oDep := run(t, sDep)
	if oDep.err != nil || len(oDep.fs) != 1 || oDep.fs[0].RuleID != "graphql-introspection" {
		t.Fatalf("deployed run: err=%v fs=%+v", oDep.err, oDep.fs)
	}
	if gaps := oDep.get(t, graphql.ID).Gaps(); len(gaps) != 0 {
		t.Fatalf("deployed run leaked local QueryGaps: %+v", gaps)
	}

	// Local target with HAR queries requires TestAccounts and WholeRun watch, plus emits LedgerEvents.
	locDep := Deps{
		GraphQLCheck: func(_ context.Context, sess *egress.Session, opts graphql.Options) (graphql.Result, error) {
			cfg := sess.Config()
			if cfg.ReadOnly || !cfg.Local || cfg.Watch == nil {
				t.Errorf("local config %+v", cfg)
			}
			if !slices.Equal(opts.Endpoints, []string{"/flag-gql", "/graphql"}) {
				t.Errorf("endpoints = %v", opts.Endpoints)
			}
			sendOn(sess, 3)
			return graphql.Result{
				Endpoints:          opts.Endpoints,
				IntrospectionTried: 2,
				BatchingTried:      2,
			}, nil
		},
	}
	sLoc := newScan(t, Inputs{
		GraphQLURL: "/flag-gql",
		HAR:        "/tmp/rec.har",
		GraphQLHAR: gqlHAR,
		HARUser:    "alice",
	}, locDep, graphql.ID)
	watchHost(t, sLoc)
	sLoc.Prepare(t.Context(), nil)
	needs := sLoc.Needs(graphql.ID)
	if len(needs) != 1 || needs[0].Kind != TestAccounts {
		t.Fatalf("local needs = %+v", needs)
	}
	oLoc := run(t, sLoc)
	rLoc := oLoc.get(t, graphql.ID)
	if oLoc.err != nil || rLoc.Status() != report.Ran || rLoc.Requests() != 3 {
		t.Fatalf("local run: err=%v r=%+v", oLoc.err, rLoc)
	}
	events := sLoc.LedgerEvents()
	var paths []string
	for _, ev := range events {
		if ev.Check == graphql.ID {
			paths = append(paths, ev.Method+" "+ev.Path+":"+string(ev.Source))
		}
	}
	if !slices.Contains(paths, "POST /flag-gql:"+string(report.SourceFlag)) ||
		!slices.Contains(paths, "POST /graphql:"+string(report.SourceHAR)) {
		t.Errorf("graphql ledger events = %v", paths)
	}

	// GET-only HAR GraphQL query alongside local POST endpoint must not create
	// an extra methodless "" fallback route when BuildLedger reconciles findings.
	getOnlyHAR := &authz.GraphQLHAR{
		Endpoints: []string{"/graphql"},
		Queries: []authz.POSTRead{{
			Method:     http.MethodGet,
			Path:       "/graphql?query=%7Bme%7Bid%7D%7D",
			RPCKind:    "GraphQL",
			MethodName: "me",
		}},
	}
	sGet := newScan(t, Inputs{HAR: "/tmp/get.har", GraphQLHAR: getOnlyHAR}, Deps{
		GraphQLCheck: func(_ context.Context, sess *egress.Session, opts graphql.Options) (graphql.Result, error) {
			sendOn(sess, 1)
			return graphql.Result{
				Endpoints:          opts.Endpoints,
				IntrospectionTried: 1,
				Introspection:      []graphql.IntrospectionHit{{Path: "/graphql", Method: http.MethodPost, TypeCount: 2}},
			}, nil
		},
	}, graphql.ID)
	watchHost(t, sGet)
	oGet := run(t, sGet)
	rGet := oGet.get(t, graphql.ID)
	ledger := report.BuildLedger(
		&report.Run{Plugins: []report.PluginResult{rGet}, Findings: oGet.fs},
		"http://localhost:3000",
		sGet.LedgerEvents(),
	)
	for _, rt := range ledger.Routes {
		if rt.Method == "" {
			t.Errorf("unexpected methodless fallback route in ledger: %+v", rt)
		}
	}
}
