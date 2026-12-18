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
	"github.com/Gobbuwu/SiegeKit/internal/report"
	"github.com/Gobbuwu/SiegeKit/internal/runner"
	"github.com/Gobbuwu/SiegeKit/internal/websocket"
)

var websocketCheck = &Check{
	ID:        websocket.ID,
	Name:      websocket.Name,
	Family:    websocket.Family,
	Watch:     WholeRun,
	NotTested: "The WebSocket check runs only when given --ws-url or a WebSocket entry in --har. On deployed targets it sends only GET upgrade handshakes (closing immediately without sending frames) to test cookie-authenticated cross-site WebSocket hijacking (Origin validation); on local targets it also replays read-named HAR WebSocket messages (DDP, Socket.IO and JSON-RPC) under account confirmation (write, subscription and login messages are left out).",
	unavailable: func(_ context.Context, s *Scan) (report.Unavailable, bool) {
		eps, _ := websocket.CollectEndpoints(s.WebSocketURL, s.WebSocketHAR)
		if len(eps) == 0 {
			if s.HAR != "" {
				return report.Skip(report.CauseNoInput, fmt.Sprintf("no WebSocket endpoint was given or found in %s: pass --ws-url, or open a WebSocket while recording", filepath.Base(s.HAR))), true
			}
			return report.Skip(report.CauseNoInput, "no WebSocket endpoint was given: pass --ws-url, or --har with a recording that uses WebSockets"), true
		}
		return s.platform()
	},
	plan: func(s *Scan, w io.Writer) {
		eps, _ := websocket.CollectEndpoints(s.WebSocketURL, s.WebSocketHAR)
		clean := make([]string, len(eps))
		for i, ep := range eps {
			clean[i] = report.URLGapPath(ep)
		}
		parts := []string{fmt.Sprintf("CSWSH handshake check on %d WebSocket endpoint(s) (%s)", len(clean), strings.Join(clean, ", "))}
		if !s.deployed() && s.WebSocketHAR != nil && len(s.WebSocketHAR.Reads) > 0 {
			who := "as account A, " + s.otherAccounts() + "with no login"
			if s.otherAccounts() == "" {
				who = "as account A and with no login"
			}
			if note := s.accountsNotTested(); note != "" {
				who += " (" + note + ")"
			}
			parts = append(parts, fmt.Sprintf("replay %d WebSocket read message(s) from %s %s", len(s.WebSocketHAR.Reads), filepath.Base(s.HAR), who))
		}
		fmt.Fprintf(w, "  %-20s siegekit %s: %s\n", websocket.ID, s.Version, strings.Join(parts, "; "))
	},
	needs: func(s *Scan) []Need {
		if !s.deployed() && s.WebSocketHAR != nil && len(s.WebSocketHAR.Reads) > 0 {
			return []Need{{Kind: TestAccounts, Text: websocket.ID + " replays WebSocket read messages"}}
		}
		return nil
	},
	run: func(ctx context.Context, s *Scan, f *report.Finish, w io.Writer) (*report.Finish, []findings.Finding, error) {
		eps, epGaps := websocket.CollectEndpoints(s.WebSocketURL, s.WebSocketHAR)
		var inputParts []string
		if s.WebSocketURL != "" {
			inputParts = append(inputParts, report.URLGapPath(s.WebSocketURL)+" (from --ws-url)")
		}
		if s.WebSocketHAR != nil && len(s.WebSocketHAR.Endpoints) > 0 {
			base := filepath.Base(s.HAR)
			if len(s.WebSocketHAR.Reads) > 0 {
				inputParts = append(inputParts, fmt.Sprintf("%s, %d WebSocket endpoint(s), %d read message(s)%s",
					base, len(s.WebSocketHAR.Endpoints), len(s.WebSocketHAR.Reads), s.accountsInput()))
			} else {
				inputParts = append(inputParts, fmt.Sprintf("%s, %d WebSocket endpoint(s)", base, len(s.WebSocketHAR.Endpoints)))
			}
		}
		f.SetInput(strings.Join(inputParts, "; "))
		f.AddGaps(epGaps...)
		if !s.deployed() && s.WebSocketHAR != nil {
			f.AddGaps(s.WebSocketHAR.ReadGaps...)
		}
		u := s.begin(ctx)
		if b := u.Block(); b != nil {
			runner.HostBlocked(f, b, nil)
			return f, nil, nil
		}
		fmt.Fprintf(w, "%s: checking %d WebSocket endpoint(s).\n", websocket.ID, len(eps))
		cfg := s.config()
		cfg.Local, cfg.ReadOnly, cfg.Watch = !s.deployed(), s.deployed(), u
		acc := authz.Accounts{B: s.SessionB, C: s.SessionC}
		res, err := s.WebSocketCheck(ctx, s.newSession(cfg), websocket.Options{
			Mode:      s.Mode,
			Profile:   s.Profile,
			Rate:      s.Limits.Rate,
			Endpoints: eps,
			HAR:       s.WebSocketHAR,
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
			cWorks := res.ReadsRan && res.Reads.CWorks()
			fs = websocket.Findings(s.Target.Origin(), res, cWorks, s.HARUser)
			websocket.RecordCandidates(f, s.Target.Origin(), res, s.HARUser)
			f.SetResult(websocket.Summary(res, s.WebSocketHAR, cWorks, s.HARUser))
			f.Ran(len(fs))
		}
		return f, s.end(ctx, u, f, fs), nil
	},
}

func (s *Scan) websocketLedgerEvents() []report.RouteEvent {
	eps, _ := websocket.CollectEndpoints(s.WebSocketURL, s.WebSocketHAR)
	if len(eps) == 0 && (s.WebSocketHAR == nil || len(s.WebSocketHAR.Reads) == 0) {
		return nil
	}
	pr, selected := s.results[websocket.ID]
	var events []report.RouteEvent
	for _, ep := range eps {
		pathOnly := report.URLGapPath(ep)
		src := report.SourceHAR
		if ep == s.WebSocketURL {
			src = report.SourceFlag
		}
		ev := report.RouteEvent{
			Method:    http.MethodGet,
			Path:      pathOnly,
			MatchPath: pathOnly,
			Source:    src,
		}
		if selected {
			ev.Check = websocket.ID
			ev.Status, ev.Cause = checkDisposition(pr)
		}
		events = append(events, ev)
	}
	if s.WebSocketHAR != nil && !s.deployed() {
		for _, rd := range s.WebSocketHAR.Reads {
			pathOnly := report.URLGapPath(rd.Path)
			ev := report.RouteEvent{
				Method: "WS",
				Path:   pathOnly,
				Source: report.SourceHAR,
			}
			if selected {
				ev.Check = websocket.ID
				ev.Status, ev.Cause = checkDisposition(pr)
			}
			events = append(events, ev)
		}
	}
	return events
}
