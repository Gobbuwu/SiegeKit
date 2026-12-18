package urlcheck

import (
	"bytes"
	"context"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/Gobbuwu/SiegeKit/internal/authz"
	"github.com/Gobbuwu/SiegeKit/internal/egress"
	"github.com/Gobbuwu/SiegeKit/internal/findings"
	"github.com/Gobbuwu/SiegeKit/internal/report"
	"github.com/Gobbuwu/SiegeKit/internal/target"
	"github.com/Gobbuwu/SiegeKit/internal/websocket"
)

func TestWebSocketNoInputAndSkip(t *testing.T) {
	// No --ws-url and no HAR WebSocket -> CauseNoInput (0 requests).
	s := newScan(t, Inputs{}, Deps{}, websocket.ID)
	o := run(t, s)
	r := o.get(t, websocket.ID)
	if r.Status() != report.Skipped || r.Cause() != report.CauseNoInput || r.Requests() != 0 {
		t.Fatalf("no input: %+v", r)
	}
	if !strings.Contains(r.Reason(), "--ws-url") {
		t.Errorf("reason %q missing --ws-url", r.Reason())
	}

	// HAR without WebSocket -> CauseNoInput names HAR basename.
	sHAR := newScan(t, Inputs{HAR: "/tmp/app.har"}, Deps{}, websocket.ID)
	oHAR := run(t, sHAR)
	rHAR := oHAR.get(t, websocket.ID)
	if rHAR.Status() != report.Skipped || rHAR.Cause() != report.CauseNoInput || !strings.Contains(rHAR.Reason(), "app.har") {
		t.Fatalf("har without websocket: %+v", rHAR)
	}
}

func TestWebSocketNeedsAndRun(t *testing.T) {
	wsHAR := &authz.WebSocketHAR{
		Endpoints: []string{"/ws"},
		Cookies:   http.Header{"Cookie": {"session=alice"}},
		ReadGaps:  []report.Gap{report.URLGap(report.GapOverLimit, "/ws", "51st message capped")},
		Reads: []authz.WSRead{{
			POSTRead: authz.POSTRead{
				Method:     "WS",
				Path:       "/ws",
				Body:       []byte(`{"msg":"method","id":"1","method":"loadRoomNotes","params":["room-9"]}`),
				RPCKind:    "WS-DDP",
				MethodName: "loadRoomNotes",
			},
		}},
	}

	// Deployed target with HAR reads requires no TestAccounts, runs ReadOnly,
	// and never leaks local ReadGaps.
	depDep := Deps{
		WebSocketCheck: func(_ context.Context, sess *egress.Session, opts websocket.Options) (websocket.Result, error) {
			cfg := sess.Config()
			if !cfg.ReadOnly || cfg.Local || opts.Mode != target.Deployed {
				t.Errorf("deployed config %+v opts=%+v", cfg, opts)
			}
			sendOn(sess, 2)
			return websocket.Result{
				Endpoints: []string{"/ws"},
				CSWSH:     []websocket.CSWSHHit{{Path: "/ws"}},
			}, nil
		},
	}
	sDep := newScan(t, Inputs{Mode: target.Deployed, WebSocketURL: "/ws", WebSocketHAR: wsHAR}, depDep, websocket.ID)
	sDep.Prepare(t.Context(), nil)
	if needs := sDep.Needs(websocket.ID); len(needs) != 0 {
		t.Fatalf("deployed needs = %+v, want none", needs)
	}
	oDep := run(t, sDep)
	if oDep.err != nil || len(oDep.fs) != 1 || oDep.fs[0].RuleID != "websocket-cross-origin" {
		t.Fatalf("deployed run: err=%v fs=%+v", oDep.err, oDep.fs)
	}
	if gaps := oDep.get(t, websocket.ID).Gaps(); len(gaps) != 0 {
		t.Fatalf("deployed run leaked local ReadGaps: %+v", gaps)
	}

	// Local target with HAR reads requires TestAccounts, uses WholeRun watch,
	// and emits LedgerEvents without creating methodless "" fallback routes.
	locDep := Deps{
		WebSocketCheck: func(_ context.Context, sess *egress.Session, opts websocket.Options) (websocket.Result, error) {
			cfg := sess.Config()
			if cfg.ReadOnly || !cfg.Local || cfg.Watch == nil {
				t.Errorf("local config %+v", cfg)
			}
			if !slices.Equal(opts.Endpoints, []string{"/flag-ws", "/ws"}) {
				t.Errorf("endpoints = %v", opts.Endpoints)
			}
			sendOn(sess, 4)
			return websocket.Result{
				Endpoints: opts.Endpoints,
				CSWSH:     []websocket.CSWSHHit{{Path: "/ws"}},
			}, nil
		},
	}
	sLoc := newScan(t, Inputs{
		WebSocketURL: "/flag-ws",
		HAR:          "/tmp/rec.har",
		WebSocketHAR: wsHAR,
		HARUser:      "alice",
	}, locDep, websocket.ID)
	watchHost(t, sLoc)
	sLoc.Prepare(t.Context(), nil)
	needs := sLoc.Needs(websocket.ID)
	if len(needs) != 1 || needs[0].Kind != TestAccounts {
		t.Fatalf("local needs = %+v", needs)
	}
	oLoc := run(t, sLoc)
	rLoc := oLoc.get(t, websocket.ID)
	if oLoc.err != nil || rLoc.Status() != report.Ran || rLoc.Requests() != 4 {
		t.Fatalf("local run: err=%v r=%+v", oLoc.err, rLoc)
	}
	events := sLoc.LedgerEvents()
	var paths []string
	for _, ev := range events {
		if ev.Check == websocket.ID {
			paths = append(paths, ev.Method+" "+ev.Path+":"+string(ev.Source))
		}
	}
	if !slices.Contains(paths, "GET /flag-ws:"+string(report.SourceFlag)) ||
		!slices.Contains(paths, "GET /ws:"+string(report.SourceHAR)) {
		t.Errorf("websocket ledger events = %v", paths)
	}
	ledger := report.BuildLedger(
		&report.Run{Plugins: []report.PluginResult{rLoc}, Findings: oLoc.fs},
		"http://localhost:3000",
		events,
	)
	for _, rt := range ledger.Routes {
		if rt.Method == "" {
			t.Errorf("unexpected methodless fallback route in ledger: %+v", rt)
		}
	}

	// Same path having both GET websocket-cross-origin and WS cross-account-read
	// plus WS inconclusive candidate must attribute each to its proper route.
	sBoth := newScan(t, Inputs{HAR: "/tmp/rec.har", WebSocketHAR: wsHAR, HARUser: "alice"}, Deps{
		WebSocketCheck: func(_ context.Context, sess *egress.Session, opts websocket.Options) (websocket.Result, error) {
			sendOn(sess, 2)
			return websocket.Result{
				Endpoints: []string{"/ws"},
				CSWSH:     []websocket.CSWSHHit{{Path: "/ws"}},
			}, nil
		},
	}, websocket.ID)
	watchHost(t, sBoth)
	oBoth := run(t, sBoth)
	rBoth := oBoth.get(t, websocket.ID)
	wsFinding := findings.Finding{
		RuleID:   "cross-account-read",
		Severity: findings.High,
		Verdict:  findings.Confirmed,
		Location: findings.Location{URI: "http://localhost:3000/ws"},
		Variant:  "method loadRoomNotes",
		Sources:  []findings.Source{{Plugin: websocket.ID, RuleID: "cross-account-read"}},
	}
	bothLedger := report.BuildLedger(
		&report.Run{Plugins: []report.PluginResult{rBoth}, Findings: append(oBoth.fs, wsFinding)},
		"http://localhost:3000",
		sBoth.LedgerEvents(),
	)
	var getStatus, wsStatus report.RouteStatus
	var getFindings, wsFindings int
	for _, rt := range bothLedger.Routes {
		if rt.Method == "" {
			t.Errorf("unexpected methodless fallback route in bothLedger: %+v", rt)
		}
		if rt.Path == "/ws" {
			switch rt.Method {
			case http.MethodGet:
				getStatus = rt.Status
				for _, ck := range rt.Checks {
					if ck.Status == report.RouteFinding {
						getFindings++
					}
				}
			case "WS":
				wsStatus = rt.Status
				for _, ck := range rt.Checks {
					if ck.Status == report.RouteFinding {
						wsFindings++
					}
				}
			}
		}
	}
	if getStatus != report.RouteFinding || getFindings != 1 || wsStatus != report.RouteFinding || wsFindings != 1 {
		t.Errorf("route split failed: GET=(%v,%d) WS=(%v,%d) routes=%+v", getStatus, getFindings, wsStatus, wsFindings, bothLedger.Routes)
	}
}

func TestWebSocketQueryRedactedInPlanAndInput(t *testing.T) {
	dep := Deps{
		WebSocketCheck: func(_ context.Context, sess *egress.Session, opts websocket.Options) (websocket.Result, error) {
			sendOn(sess, 1)
			return websocket.Result{Endpoints: opts.Endpoints}, nil
		},
	}
	s := newScan(t, Inputs{
		WebSocketURL: "/ws?token=supersecret99",
		HAR:          "/tmp/rec.har",
		WebSocketHAR: &authz.WebSocketHAR{
			Endpoints: []string{"/socket.io/?EIO=4&transport=websocket&auth=tok2"},
		},
	}, dep, websocket.ID)
	watchHost(t, s)
	var planBuf bytes.Buffer
	websocketCheck.plan(s, &planBuf)
	if strings.Contains(planBuf.String(), "supersecret99") || strings.Contains(planBuf.String(), "tok2") {
		t.Fatalf("plan leaked query parameter: %s", planBuf.String())
	}
	o := run(t, s)
	inp := o.get(t, websocket.ID).Input()
	if strings.Contains(inp, "supersecret99") || strings.Contains(inp, "tok2") {
		t.Fatalf("report Input leaked query parameter: %s", inp)
	}
}
