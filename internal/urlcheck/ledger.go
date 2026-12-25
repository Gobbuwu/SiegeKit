package urlcheck

import (
	"cmp"
	"net/http"
	"strings"

	"github.com/Gobbuwu/SiegeKit/internal/authz"
	"github.com/Gobbuwu/SiegeKit/internal/login"
	"github.com/Gobbuwu/SiegeKit/internal/openapi"
	"github.com/Gobbuwu/SiegeKit/internal/publicmaps"
	"github.com/Gobbuwu/SiegeKit/internal/ratelimit"
	"github.com/Gobbuwu/SiegeKit/internal/report"
	"github.com/Gobbuwu/SiegeKit/internal/served"
	"github.com/Gobbuwu/SiegeKit/internal/setuppage"
)

// LedgerEvents collects the HTTP routes discovered and checked by s for
// BuildLedger. Call it after s.Run returns.
func (s *Scan) LedgerEvents() []report.RouteEvent {
	var events []report.RouteEvent

	// 1. OpenAPI routes (all HTTP methods).
	if s.Spec != nil {
		for _, rt := range openapi.Routes(s.Spec.Data, s.Spec.Format) {
			events = append(events, report.RouteEvent{
				Method: rt.Method,
				Path:   rt.Path,
				Source: report.SourceOpenAPI,
			})
		}
	}

	// 2. Server code routes.
	for _, rt := range s.codeRoutes() {
		events = append(events, report.RouteEvent{
			Method: http.MethodGet,
			Path:   rt.Path,
			Source: report.SourceCode,
		})
	}

	// 3. Start page & fetched pages from served-secrets / public-maps.
	events = append(events, s.startPageLedgerEvents()...)

	// 4. HAR read & sweep routes (tested and skipped).
	if s.HARRequests != nil {
		events = append(events, s.harReadLedgerEvents()...)
	}

	// 5. HAR write & tried routes (tested and skipped).
	if s.Writes != nil {
		events = append(events, s.harWriteLedgerEvents()...)
	}

	// 6. Flag / HAR throttle and auth-page endpoints.
	events = append(events, s.throttleLedgerEvents()...)

	// 7. User-named --setup-path routes (issue #132, ADR 0105).
	events = append(events, s.setupLedgerEvents()...)

	// 8. GraphQL endpoints and read queries (DoD 1.13, ADR 0112).
	events = append(events, s.graphqlLedgerEvents()...)

	// 9. WebSocket endpoints and read messages (DoD 1.14, ADR 0113).
	events = append(events, s.websocketLedgerEvents()...)

	// 10. AI endpoint target (DoD 3, ADR 0118).
	events = append(events, s.aiLedgerEvents()...)

	return events
}

func (s *Scan) startPageLedgerEvents() []report.RouteEvent {
	var events []report.RouteEvent
	sr, hasServed := s.results[served.ID]
	mr, hasMaps := s.results[publicmaps.ID]

	emitPage := func(raw string) {
		if hasServed {
			st, cause := checkDisposition(sr)
			events = append(events, report.RouteEvent{
				Method: http.MethodGet, Path: raw, Source: report.SourceStartPage,
				Check: served.ID, Status: st, Cause: cause,
			})
		}
		if hasMaps {
			st, cause := checkDisposition(mr)
			events = append(events, report.RouteEvent{
				Method: http.MethodGet, Path: raw, Source: report.SourceStartPage,
				Check: publicmaps.ID, Status: st, Cause: cause,
			})
		}
	}

	if s.col != nil && len(s.col.res.Files) > 0 {
		for _, f := range s.col.res.Files {
			if f.Kind == served.Page {
				emitPage(f.URL)
			}
		}
		return events
	}
	if hasServed || hasMaps {
		startPath := "/"
		if s.Target != nil && s.Target.Path != "" {
			startPath = s.Target.Path
		}
		emitPage(startPath)
	}
	return events
}

func (s *Scan) harReadLedgerEvents() []report.RouteEvent {
	var events []report.RouteEvent
	h := s.HARRequests
	pr, selected := s.results[authz.ID]
	specStart := len(h.Requests) - h.FromSpec - h.FromSweep
	sweepStart := len(h.Requests) - h.FromSweep
	codeSweepStart := len(h.Requests) - h.FromCodeSweep

	for i, r := range h.Requests {
		src := report.SourceHAR
		switch {
		case i >= codeSweepStart && r.Route != "":
			src = report.SourceCode
		case i >= sweepStart && r.Route != "":
			src = report.SourceOpenAPI
		case i >= specStart && i < sweepStart:
			src = report.SourceOpenAPI
		}
		canonical := cmp.Or(r.Route, report.URLGapPath(r.Path))
		ev := report.RouteEvent{
			Method:    r.Method,
			Path:      canonical,
			MatchPath: report.URLGapPath(r.Path),
			Source:    src,
		}
		if selected {
			ev.Check = authz.ID
			ev.Status, ev.Cause = checkDisposition(pr)
		}
		events = append(events, ev)
	}
	for _, g := range s.idGuesses {
		ev := report.RouteEvent{
			Method: g.Method,
			Path:   report.URLGapPath(g.Path),
			Source: report.SourceHAR,
		}
		if selected {
			ev.Check = authz.ID
			ev.Status, ev.Cause = checkDisposition(pr)
		}
		events = append(events, ev)
	}
	for _, sk := range h.Skipped {
		events = append(events, report.RouteEvent{
			Method: sk.Method,
			Path:   sk.Path,
			Source: report.SourceHAR,
			Check:  authz.ID,
			Status: report.RouteUntested,
			Cause:  string(sk.Cause),
			Detail: sk.Detail,
		})
	}
	return events
}

func (s *Scan) harWriteLedgerEvents() []report.RouteEvent {
	var events []report.RouteEvent
	pr, selected := s.results[authz.WriteID]
	for _, w := range s.Writes.Writes {
		src := report.SourceHAR
		canonical := report.URLGapPath(w.Path)
		matchPath := ""
		if w.FromSpec && w.SpecRoute != "" {
			src = report.SourceOpenAPI
			canonical = w.SpecRoute
			matchPath = report.URLGapPath(w.Path)
		}
		ev := report.RouteEvent{
			Method:    w.Method,
			Path:      canonical,
			MatchPath: matchPath,
			Source:    src,
		}
		if selected {
			ev.Check = authz.WriteID
			ev.Status, ev.Cause = checkDisposition(pr)
		}
		events = append(events, ev)
	}
	for _, fl := range s.Writes.Flows {
		ev := report.RouteEvent{
			Method: fl.Final.Method,
			Path:   report.URLGapPath(fl.Final.Path),
			Source: report.SourceHAR,
		}
		if selected {
			ev.Check = authz.WriteID
			ev.Status, ev.Cause = checkDisposition(pr)
		}
		events = append(events, ev)
	}
	for _, p := range s.Writes.POSTReads {
		ev := report.RouteEvent{
			Method: p.Method,
			Path:   report.URLGapPath(p.Path),
			Source: report.SourceHAR,
		}
		if selected {
			ev.Check = authz.WriteID
			ev.Status, ev.Cause = checkDisposition(pr)
		}
		events = append(events, ev)
	}
	for _, sk := range s.Writes.Skipped {
		events = append(events, report.RouteEvent{
			Method: sk.Method,
			Path:   sk.Path,
			Source: report.SourceHAR,
			Check:  authz.WriteID,
			Status: report.RouteUntested,
			Cause:  string(sk.Cause),
			Detail: sk.Detail,
		})
	}
	return events
}

func (s *Scan) throttleLedgerEvents() []report.RouteEvent {
	var events []report.RouteEvent
	if s.Login != nil {
		targetPath := cmp.Or(s.loginRes.URL, s.Login.URL)
		if pr, ok := s.results[login.ID]; ok {
			st, cause := checkDisposition(pr)
			events = append(events, report.RouteEvent{
				Method: http.MethodPost, Path: targetPath, MatchPath: s.Login.URL,
				Source: report.SourceFlag, Check: login.ID, Status: st, Cause: cause,
			})
		}
		if pr, ok := s.results[login.SprayID]; ok {
			st, cause := checkDisposition(pr)
			events = append(events, report.RouteEvent{
				Method: http.MethodPost, Path: targetPath, MatchPath: s.Login.URL,
				Source: report.SourceFlag, Check: login.SprayID, Status: st, Cause: cause,
			})
		}
	}
	if s.RateEndpoint != nil {
		if pr, ok := s.results[ratelimit.ID]; ok {
			st, cause := checkDisposition(pr)
			events = append(events, report.RouteEvent{
				Method: s.RateEndpoint.Method, Path: s.RateEndpoint.URL,
				Source: report.SourceFlag, Check: ratelimit.ID, Status: st, Cause: cause,
			})
		}
	}
	for _, p := range ratelimit.Pages {
		e := s.Pages[p]
		if e == nil {
			continue
		}
		src := report.SourceHAR
		if strings.HasPrefix(e.From, "--") {
			src = report.SourceFlag
		}
		if pr, ok := s.results[p.ID()]; ok {
			st, cause := checkDisposition(pr)
			events = append(events, report.RouteEvent{
				Method: http.MethodPost, Path: e.URL,
				Source: src, Check: p.ID(), Status: st, Cause: cause,
			})
		}
	}
	return events
}

func (s *Scan) setupLedgerEvents() []report.RouteEvent {
	if len(s.SetupPaths) == 0 {
		return nil
	}
	pr, ok := s.results[setuppage.ID]
	if !ok {
		return nil
	}
	st, cause := checkDisposition(pr)
	events := make([]report.RouteEvent, 0, len(s.SetupPaths))
	for _, p := range s.SetupPaths {
		events = append(events, report.RouteEvent{
			Method: http.MethodGet,
			Path:   report.URLGapPath(p),
			Source: report.SourceFlag,
			Check:  setuppage.ID,
			Status: st,
			Cause:  cause,
		})
	}
	return events
}

func checkDisposition(pr report.PluginResult) (report.RouteStatus, string) {
	if pr.Status() == report.Ran {
		return report.RouteTested, ""
	}
	if pr.Cause() != "" {
		return report.RouteUntested, string(pr.Cause())
	}
	if pr.Stop() != "" {
		return report.RouteUntested, string(pr.Stop())
	}
	return report.RouteUntested, string(report.UntestedCheckFailed)
}
