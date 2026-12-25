package urlcheck

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/Gobbuwu/SiegeKit/internal/aiendpoint"
	"github.com/Gobbuwu/SiegeKit/internal/egress"
	"github.com/Gobbuwu/SiegeKit/internal/report"
	"github.com/Gobbuwu/SiegeKit/internal/target"
)

func mustAIEndpoint(t *testing.T, rawURL, rawBody string) *aiendpoint.Endpoint {
	t.Helper()
	tu, err := target.Parse("http://localhost:3000/")
	if err != nil {
		t.Fatal(err)
	}
	ep, err := aiendpoint.Parse(rawURL, rawBody, tu)
	if err != nil {
		t.Fatal(err)
	}
	return ep
}

func TestAIEndpointSkipAndNeeds(t *testing.T) {
	// Missing --ai-url/--ai-body -> CauseNoInput (0 requests).
	sNoIn := newScan(t, Inputs{}, Deps{}, aiendpoint.ID)
	oNoIn := run(t, sNoIn)
	rNoIn := oNoIn.get(t, aiendpoint.ID)
	if rNoIn.Status() != report.Skipped || rNoIn.Cause() != report.CauseNoInput || rNoIn.Requests() != 0 {
		t.Fatalf("no input: %+v", rNoIn)
	}
	if !strings.Contains(rNoIn.Reason(), "--ai-url") || !strings.Contains(rNoIn.Reason(), "--ai-body") {
		t.Errorf("reason %q missing --ai-url/--ai-body", rNoIn.Reason())
	}

	ep := mustAIEndpoint(t, "http://localhost:3000/api/ai/chat", `{"message":"{prompt}"}`)

	// Deployed mode -> skipped under localOnly (ADR 0108).
	sDep := newScan(t, Inputs{Mode: target.Deployed, AIEndpoint: ep}, Deps{}, aiendpoint.ID)
	oDep := run(t, sDep)
	rDep := oDep.get(t, aiendpoint.ID)
	if rDep.Status() != report.Skipped || rDep.Cause() != report.CauseTargetMode || rDep.Requests() != 0 {
		t.Fatalf("deployed: %+v", rDep)
	}

	// Quick profile -> skipped under CauseProfile (Attack == true).
	sQuick := newScan(t, Inputs{Profile: "quick", AIEndpoint: ep}, Deps{}, aiendpoint.ID)
	oQuick := run(t, sQuick)
	rQuick := oQuick.get(t, aiendpoint.ID)
	if rQuick.Status() != report.Skipped || rQuick.Cause() != report.CauseProfile {
		t.Fatalf("quick: %+v", rQuick)
	}

	// Needs: explicit WriteList phrase "spend ai credits" requiring a human terminal.
	sLoc := newScan(t, Inputs{AIEndpoint: ep}, Deps{
		AICheck: func(_ context.Context, sess *egress.Session, gotEP *aiendpoint.Endpoint, _ aiendpoint.Options) (aiendpoint.Result, error) {
			cfg := sess.Config()
			if cfg.ReadOnly || !cfg.Local || cfg.Watch == nil || gotEP != ep {
				t.Errorf("unexpected local config=%+v ep=%v", cfg, gotEP)
			}
			sendOn(sess, 4)
			return aiendpoint.Result{
				Requests: 4,
				Injection: &aiendpoint.InjectionHit{
					WitnessA: "SK11111111-SK22222222",
					WitnessB: "SK33333333-SK44444444",
				},
			}, nil
		},
	}, aiendpoint.ID)
	watchHost(t, sLoc)
	sLoc.Prepare(t.Context(), nil)
	needs := sLoc.Needs(aiendpoint.ID)
	if len(needs) != 1 || needs[0].Kind != WriteList || needs[0].Phrase != aiendpoint.ConfirmPhrase || !strings.Contains(needs[0].NoTerminal, aiendpoint.ConfirmPhrase) {
		t.Fatalf("needs = %+v", needs)
	}
	var planBuf bytes.Buffer
	planned := sLoc.Plan(&planBuf)
	if !slices.Equal(planned, []string{aiendpoint.ID}) || !strings.Contains(planBuf.String(), "/api/ai/chat") {
		t.Fatalf("plan=%v buf=%q", planned, planBuf.String())
	}

	oLoc := run(t, sLoc)
	if oLoc.err != nil || len(oLoc.fs) != 1 || oLoc.fs[0].RuleID != "ai-prompt-injection" {
		t.Fatalf("local run: err=%v fs=%+v", oLoc.err, oLoc.fs)
	}
	rLoc := oLoc.get(t, aiendpoint.ID)
	if rLoc.Status() != report.Ran || rLoc.Requests() != 4 || rLoc.Findings() != 1 {
		t.Fatalf("result = %+v", rLoc)
	}

	events := sLoc.LedgerEvents()
	idx := slices.IndexFunc(events, func(e report.RouteEvent) bool {
		return e.Check == aiendpoint.ID && e.Method == http.MethodPost && e.Path == "/api/ai/chat"
	})
	if idx < 0 || events[idx].Status != report.RouteTested || events[idx].Source != report.SourceFlag {
		t.Fatalf("ledger events missing ai-endpoint POST /api/ai/chat tested event: %+v", events)
	}
}

func TestAIEndpointFailureAndHostBlock(t *testing.T) {
	ep := mustAIEndpoint(t, "http://localhost:3000/api/ai/chat", `{"message":"{prompt}"}`)

	// Login wall error fails the check cleanly.
	sFail := newScan(t, Inputs{AIEndpoint: ep}, Deps{
		AICheck: func(context.Context, *egress.Session, *aiendpoint.Endpoint, aiendpoint.Options) (aiendpoint.Result, error) {
			return aiendpoint.Result{}, errors.New("the AI endpoint answered 401: it needs a login")
		},
	}, aiendpoint.ID)
	oFail := run(t, sFail)
	rFail := oFail.get(t, aiendpoint.ID)
	if rFail.Status() != report.Failed || !strings.Contains(rFail.Reason(), "401") {
		t.Fatalf("failed run = %+v", rFail)
	}

	// Host blocked before ai-endpoint runs stops immediately via WholeRun watch.
	sBlock := newScan(t, Inputs{AIEndpoint: ep}, Deps{}, aiendpoint.ID)
	h := watchHost(t, sBlock)
	sBlock.Watch.Begin(t.Context())
	h.blocked.Store(true)
	oBlock := run(t, sBlock)
	rBlock := oBlock.get(t, aiendpoint.ID)
	if rBlock.Status() != report.Failed || rBlock.Stop() != report.StopHostBlocked {
		t.Fatalf("host blocked before = %+v", rBlock)
	}

	// Host blocked during ai-endpoint keeps earlier findings and stops via s.end.
	var hDuring *hostPage
	sDuring := newScan(t, Inputs{AIEndpoint: ep}, Deps{
		AICheck: func(_ context.Context, sess *egress.Session, _ *aiendpoint.Endpoint, _ aiendpoint.Options) (aiendpoint.Result, error) {
			sendOn(sess, 2)
			hDuring.blocked.Store(true)
			return aiendpoint.Result{
				Requests: 2,
				Injection: &aiendpoint.InjectionHit{
					WitnessA: "SK11111111-SK22222222",
					WitnessB: "SK33333333-SK44444444",
				},
			}, nil
		},
	}, aiendpoint.ID)
	hDuring = watchHost(t, sDuring)
	oDuring := run(t, sDuring)
	rDuring := oDuring.get(t, aiendpoint.ID)
	if rDuring.Status() != report.Failed || rDuring.Stop() != report.StopHostBlocked || len(oDuring.fs) != 1 {
		t.Fatalf("host blocked during = %+v fs=%+v", rDuring, oDuring.fs)
	}
}
