package urlcheck

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Gobbuwu/SiegeKit/internal/authz"
	"github.com/Gobbuwu/SiegeKit/internal/egress"
	"github.com/Gobbuwu/SiegeKit/internal/findings"
	"github.com/Gobbuwu/SiegeKit/internal/openapi"
	"github.com/Gobbuwu/SiegeKit/internal/report"
	"github.com/Gobbuwu/SiegeKit/internal/runner"
	"github.com/Gobbuwu/SiegeKit/internal/target"
)

type authzCall struct {
	cfg  egress.Config
	reqs []authz.Request
	b, c http.Header
	rate float64
}

func authzFake(res authz.Result, err error, calls *[]authzCall) func(context.Context, egress.Config, []authz.Request, authz.Accounts, float64) (authz.Result, error) {
	return func(_ context.Context, cfg egress.Config, reqs []authz.Request, acc authz.Accounts, rate float64) (authz.Result, error) {
		*calls = append(*calls, authzCall{cfg, reqs, acc.B, acc.C, rate})
		return res, err
	}
}

// harEntries is a HAR file of GET requests made with account A's session.
func harEntries(t *testing.T, urls ...string) []byte {
	t.Helper()
	var entries []map[string]any
	for _, u := range urls {
		entries = append(entries, map[string]any{"request": map[string]any{"method": "GET", "url": u, "headers": []map[string]string{{"name": "Authorization", "value": "Bearer A"}}}})
	}
	b, err := json.Marshal(map[string]any{"log": map[string]any{"entries": entries}})
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// harInputs are the inputs from a HAR file of data at target u.
func harInputs(t *testing.T, u *target.URL, data []byte) Inputs {
	t.Helper()
	name := filepath.Join(t.TempDir(), "a.har")
	if err := os.WriteFile(name, data, 0o600); err != nil {
		t.Fatal(err)
	}
	h, err := authz.ParseHAR(data, u)
	if err != nil {
		t.Fatal(err)
	}
	return Inputs{Target: u, HAR: name, HARRequests: h}
}

const testSpec = `{"openapi":"3.0.3","info":{"title":"t","version":"1"},"servers":[{"url":"/api"}],"paths":{"/items":{"get":{"responses":{"200":{"description":"ok"}}}}}}`

func session(v string) http.Header { return http.Header{"Authorization": {v}} }

func TestAccessControl(t *testing.T) {
	har := harEntries(t, "http://localhost:3000/rest/basket/1", "http://localhost:3000/main.js", "http://localhost:3000/api/Users")
	leak := authz.Result{ATried: 3, Requests: 7, BTested: true, Replays: []authz.Replay{{
		Request: authz.Request{Method: "GET", Path: "/rest/basket/1"},
		A:       authz.Answer{Status: 200, Body: []byte(`{"data":{"id":1}}`)},
		B:       authz.Answer{Status: 200, Body: []byte(`{"data":{"id":1}}`)},
		None:    authz.Answer{Status: 401}, BTested: true,
		Control: authz.Answer{Status: 404, Body: []byte(`{"error":"not found"}`)}, // ADR 0074 card 9
		Again:   authz.Answer{Status: 200, Body: []byte(`{"data":{"id":1}}`)},     // A's read after the control
	}}}
	var calls []authzCall
	scan := func(in Inputs, res authz.Result, err error, spec bool) outcome {
		t.Helper()
		calls = nil
		s := newScan(t, in, Deps{AuthzCheck: authzFake(res, err, &calls)}, authz.ID)
		if spec {
			s.Spec = &openapi.Spec{Data: []byte(testSpec), Format: "json", Source: "http://localhost:3000/openapi.json"}
		}
		return run(t, s)
	}

	// A local run: read-only configuration, B's session passed, the spec's
	// routes added, and the leak is a high finding.
	in := harInputs(t, mustURL(t, site), har)
	in.HARUser, in.SessionB = "alice", session("Bearer B")
	o := scan(in, leak, nil, true)
	if o.err != nil || len(calls) != 1 ||
		!strings.Contains(o.out, "access-control       siegekit 0.0.0-dev: replay 2 GET and HEAD request(s) from a.har as account A, as account B and with no login") ||
		!strings.Contains(o.out, "and every GET route of the OpenAPI spec, if one is given or found, filled with IDs from a.har (at most 500, ADR 0052)") {
		t.Fatalf("%v, %d checks\n%s", o.err, len(calls), o.out)
	}
	c := calls[0]
	if !c.cfg.ReadOnly || c.cfg.VerifyTLS || c.rate != 100 || c.b.Get("Authorization") != "Bearer B" || len(c.reqs) != 3 || c.reqs[1].Path != "/api/Users" || c.reqs[0].Header.Get("Authorization") != "Bearer A" ||
		c.reqs[2].Path != "/api/items" || c.reqs[2].Header.Get("Authorization") != "Bearer A" || len(c.reqs[2].Header) != 1 {
		t.Errorf("call %+v", c)
	}
	p := o.get(t, authz.ID)
	if p.Status() != report.Ran || p.Requests() != 7 || p.Findings() != 1 || p.Input() != "a.har, 2 request(s) recorded as account A; 1 route(s) from the OpenAPI spec http://localhost:3000/openapi.json; account B from SIEGEKIT_SESSION_B" ||
		p.Result() != "replayed 3 request(s) (2 from the HAR file, 1 from the OpenAPI spec): 1 readable by account B; account C not tested (SIEGEKIT_SESSION_C not set), 0 readable with no login, 0 with secret fields for no login; 1 static files not replayed" {
		t.Errorf("plugin %+v", p)
	}
	if len(o.fs) != 1 || o.fs[0].RuleID != "cross-account-read" || o.fs[0].Severity != findings.High || o.fs[0].Location.URI != "http://localhost:3000/rest/basket/1" || o.fs[0].CWEs[0] != "CWE-639" {
		t.Errorf("findings %+v", o.fs)
	}

	// Without B's session, only no login is tested; the plan says so.
	// Without a spec, only the HAR is replayed.
	o = scan(harInputs(t, mustURL(t, site), har), authz.Result{ATried: 2, Requests: 4}, nil, false)
	if len(calls) != 1 || calls[0].b != nil || len(calls[0].reqs) != 2 || !strings.Contains(o.out, "as account A and with no login (SIEGEKIT_SESSION_B and SIEGEKIT_SESSION_C not set: accounts B and C are not tested)") {
		t.Errorf("no B:\n%s", o.out)
	}
	if p := o.get(t, authz.ID); p.Input() != "a.har, 2 request(s) recorded as account A" || !strings.Contains(p.Result(), "accounts B and C not tested") {
		t.Errorf("no B: %+v", p)
	}

	// Account C (ADR 0051): its session is passed, and the plan names it.
	in = harInputs(t, mustURL(t, site), har)
	in.SessionB, in.SessionC = session("Bearer B"), session("Bearer C")
	o = scan(in, authz.Result{ATried: 2, Requests: 8, BTested: true, CTested: true}, nil, false)
	if len(calls) != 1 || calls[0].b.Get("Authorization") != "Bearer B" || calls[0].c.Get("Authorization") != "Bearer C" ||
		!strings.Contains(o.out, "from a.har as account A, as account C, as account B and with no login\n") {
		t.Errorf("C:\n%s", o.out)
	}
	if p := o.get(t, authz.ID); !strings.HasSuffix(p.Input(), "; account B from SIEGEKIT_SESSION_B; account C from SIEGEKIT_SESSION_C") || !strings.Contains(p.Result(), "readable by account C or B") {
		t.Errorf("C: %+v", p)
	}

	// A failed check fails; --profile quick runs it; macOS fails it with
	// nothing sent.
	if p := scan(harInputs(t, mustURL(t, site), har), authz.Result{}, errors.New("boom"), false).get(t, authz.ID); p.Status() != report.Failed {
		t.Errorf("failed check: %+v", p)
	}
	in = harInputs(t, mustURL(t, site), har)
	in.Profile = "quick"
	if scan(in, authz.Result{ATried: 2}, nil, false); len(calls) != 1 {
		t.Errorf("quick: %d checks", len(calls))
	}
	in = harInputs(t, mustURL(t, site), har)
	in.HostOS = "darwin"
	if p := scan(in, leak, nil, false).get(t, authz.ID); len(calls) != 0 || p.Status() != report.Failed {
		t.Errorf("darwin: %+v", p)
	}

	// Deployed targets run it too (answer 3a), with TLS checked, at the
	// deployed rate, and with no sweep of the spec's routes (ADR 0052).
	in = harInputs(t, mustURL(t, "https://shop.example/"), harEntries(t, "https://shop.example/api/me"))
	in.Mode, in.Limits = target.Deployed, runner.DeployedLimits
	o = scan(in, authz.Result{ATried: 1}, nil, false)
	if len(calls) != 1 || !calls[0].cfg.VerifyTLS || !calls[0].cfg.ReadOnly || calls[0].rate != 10 || strings.Contains(o.out, "every GET route of the OpenAPI spec") {
		t.Errorf("deployed: %+v\n%s", calls, o.out)
	}

	// A recording with no GET request skips access-control (ADR 0047).
	post, err := json.Marshal(map[string]any{"log": map[string]any{"entries": []map[string]any{{"request": map[string]any{
		"method": "POST", "url": "http://localhost:3000/api/order",
		"headers":  []map[string]string{{"name": "Cookie", "value": "s=A"}},
		"postData": map[string]string{"mimeType": "application/xml", "text": "<order/>"},
	}}}}})
	if err != nil {
		t.Fatal(err)
	}
	in = harInputs(t, mustURL(t, site), post)
	in.HAR = filepath.Join(filepath.Dir(in.HAR), "x.har")
	if p := scan(in, authz.Result{}, nil, false).get(t, authz.ID); len(calls) != 0 || p.Status() != report.Skipped || p.Cause() != report.CauseNoInput ||
		!strings.Contains(p.Reason(), "x.har has no GET or HEAD request to replay (0 naming an action left out, ADR 0048); its 1 request(s) go to zap-active") {
		t.Errorf("no GET: %+v", p)
	}
}
