// Package graphql implements SiegeKit's GraphQL endpoint checks (DoD 1.13,
// ADR 0112): __schema introspection (GET-only on --deployed targets; POST with
// GET fallback on local targets), bounded alias and JSON array batching on
// local targets (outside --profile quick), and read-only HAR query access-control
// replay on local targets.
package graphql

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/Gobbuwu/SiegeKit/internal/authz"
	"github.com/Gobbuwu/SiegeKit/internal/egress"
	"github.com/Gobbuwu/SiegeKit/internal/errkind"
	"github.com/Gobbuwu/SiegeKit/internal/findings"
	"github.com/Gobbuwu/SiegeKit/internal/report"
	"github.com/Gobbuwu/SiegeKit/internal/target"
)

const (
	// ID, Name and Family identify the check in plans and reports.
	ID     = "graphql"
	Name   = "GraphQL introspection, batching and query access"
	Family = "dast"

	// MaxEndpoints caps how many unique GraphQL endpoint paths are tested.
	MaxEndpoints = 10
	// AliasBatchCount is the fixed bounded alias batch size sent per endpoint.
	AliasBatchCount = 20
	// ArrayBatchCount is the fixed bounded JSON array batch size sent per endpoint.
	ArrayBatchCount = 10
	// MaxAnswer caps the response body read from introspection/batch probes.
	MaxAnswer = 2 << 20
)

const introspectionQuery = "{__schema{queryType{name}types{name}}}"

var (
	introspectionBody, _ = json.Marshal(map[string]any{"query": introspectionQuery})
	aliasBatchBody       = buildAliasBatchBody()
	arrayBatchBody       = buildArrayBatchBody()
)

func buildAliasBatchBody() []byte {
	var b strings.Builder
	b.WriteByte('{')
	for i := range AliasBatchCount {
		if i > 0 {
			b.WriteByte(' ')
		}
		fmt.Fprintf(&b, "a%d:__typename", i)
	}
	b.WriteByte('}')
	raw, _ := json.Marshal(map[string]any{"query": b.String()})
	return raw
}

func buildArrayBatchBody() []byte {
	items := make([]map[string]any, ArrayBatchCount)
	for i := range items {
		items[i] = map[string]any{"query": "{__typename}"}
	}
	raw, _ := json.Marshal(items)
	return raw
}

// ParseURL validates --graphql-url against t's origin. It accepts either an
// absolute URL on t's origin or a path starting with a single "/", rejecting
// query strings and fragments.
func ParseURL(raw string, t *target.URL) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", errors.New("--graphql-url cannot be empty")
	}
	lower := strings.ToLower(raw)
	var candidate string
	switch {
	case strings.HasPrefix(lower, "http://") || strings.HasPrefix(lower, "https://"):
		candidate = raw
	case strings.HasPrefix(raw, "//"):
		return "", fmt.Errorf("--graphql-url %q must start with a single /", raw)
	case strings.HasPrefix(raw, "/"):
		candidate = t.Origin() + raw
	default:
		return "", fmt.Errorf("--graphql-url %q must start with / or be a URL on %s", raw, t.Origin())
	}
	u, err := url.Parse(candidate)
	if err != nil {
		return "", fmt.Errorf("--graphql-url %q: %w", raw, err)
	}
	if u.RawQuery != "" {
		return "", errors.New("--graphql-url must name the endpoint path without a query string")
	}
	onOrigin, _, err := target.OnOrigin(t, candidate, "--graphql-url", false)
	if err != nil {
		return "", err
	}
	if onOrigin.Path == "" {
		return "/", nil
	}
	return onOrigin.Path, nil
}

// CollectEndpoints merges an optional --graphql-url path and HAR-discovered
// GraphQL paths, deduplicated in order and capped at MaxEndpoints.
func CollectEndpoints(flagPath string, har *authz.GraphQLHAR) ([]string, []report.Gap) {
	var eps []string
	var gaps []report.Gap
	seen := map[string]bool{}
	add := func(p string) {
		p = report.URLGapPath(p)
		if p == "" || seen[p] {
			return
		}
		seen[p] = true
		if len(eps) >= MaxEndpoints {
			gaps = append(gaps, report.URLGap(report.GapOverLimit, p,
				fmt.Sprintf("GraphQL endpoint not tested: over the %d-endpoint limit", MaxEndpoints)))
			return
		}
		eps = append(eps, p)
	}
	if flagPath != "" {
		add(flagPath)
	}
	if har != nil {
		for _, p := range har.Endpoints {
			add(p)
		}
		gaps = append(gaps, har.EndpointGaps...)
	}
	return eps, gaps
}

// Options configures one GraphQL check execution.
type Options struct {
	Mode      target.Mode
	Profile   string
	Rate      float64
	Endpoints []string
	HAR       *authz.GraphQLHAR
	Accounts  authz.Accounts
	HARUser   string
}

// IntrospectionHit records an endpoint exposing __schema introspection.
type IntrospectionHit struct {
	Path      string
	Method    string
	TypeCount int
}

// BatchHit records an endpoint accepting unbounded alias or array batches.
type BatchHit struct {
	Path  string
	Alias bool
	Array bool
}

// Missed records an endpoint probe whose response could not be read cleanly.
type Missed struct {
	Path    string
	Status  errkind.Status
	Err     error
	Outcome errkind.Outcome
}

// Result holds what Check observed.
type Result struct {
	Endpoints          []string
	IntrospectionTried int
	BatchingTried      int
	Introspection      []IntrospectionHit
	Batching           []BatchHit
	Missed             []Missed
	Queries            authz.POSTReadResult
	QueriesRan         bool
}

// Gaps returns one report.Gap per missed probe plus any query replay size gaps.
func (r Result) Gaps() []report.Gap {
	var out []report.Gap
	for _, m := range r.Missed {
		cause := report.GapNoAnswer
		if m.Outcome == errkind.TooLarge {
			cause = report.GapTooLarge
		}
		detail := fmt.Sprintf("the target answered %d", m.Status)
		if m.Err != nil {
			detail = m.Err.Error()
		}
		out = append(out, report.URLGap(cause, m.Path, detail))
	}
	if r.QueriesRan {
		out = append(out, r.Queries.Gaps()...)
	}
	return out
}

// Check tests each endpoint for open introspection (GET-only when deployed;
// POST with GET fallback locally), bounded alias/array batching (local full
// profile only), and recorded HAR query access control (local only).
func Check(ctx context.Context, sess *egress.Session, opts Options) (Result, error) {
	var res Result
	res.Endpoints = opts.Endpoints
	var interval time.Duration
	if opts.Rate > 0 {
		interval = time.Duration(float64(time.Second) / opts.Rate)
	}
	local := opts.Mode == target.Local && !sess.Config().VerifyTLS && !sess.Config().ReadOnly
	jsonHdr := http.Header{
		"Content-Type": {"application/json"},
		"Accept":       {"application/json"},
	}
	getHdr := http.Header{"Accept": {"application/json"}}
	getPath := func(ep string) string {
		return ep + "?query=" + url.QueryEscape(introspectionQuery)
	}
	send := func(method, path string, hdr http.Header, body []byte) (errkind.Status, []byte, errkind.Outcome, error) {
		if err := sess.Pace(ctx, interval); err != nil {
			return 0, nil, 0, err
		}
		if err := ctx.Err(); err != nil {
			return 0, nil, 0, err
		}
		ans, o, err := sess.Send(ctx, method, path, hdr, body, MaxAnswer)
		var status errkind.Status
		var respBody []byte
		if ans != nil {
			status, respBody = ans.Status, ans.Body
		}
		return status, respBody, o, err
	}

	for i, ep := range opts.Endpoints {
		res.IntrospectionTried++
		method := http.MethodGet
		probePath := getPath(ep)
		hdr := getHdr
		var body []byte
		if local {
			method = http.MethodPost
			probePath = ep
			hdr = jsonHdr
			body = introspectionBody
		}
		status, respBody, o, err := send(method, probePath, hdr, body)
		if ctx.Err() != nil {
			return res, ctx.Err()
		}
		if o == errkind.ToolGaveUp {
			return res, ctx.Err()
		}
		if egress.IsBlocked(err) {
			return res, err
		}
		if local && !o.Inconclusive() && status == http.StatusMethodNotAllowed {
			method = http.MethodGet
			status, respBody, o, err = send(method, getPath(ep), getHdr, nil)
			if ctx.Err() != nil {
				return res, ctx.Err()
			}
			if o == errkind.ToolGaveUp {
				return res, ctx.Err()
			}
			if egress.IsBlocked(err) {
				return res, err
			}
		}
		recordRemaining := func(from int) {
			for _, rest := range opts.Endpoints[from:] {
				res.Missed = append(res.Missed, Missed{
					Path:    rest,
					Err:     errors.New("not tried: an earlier GraphQL probe timed out, so SiegeKit stopped probing"),
					Outcome: errkind.NotSent,
				})
			}
		}
		if o.Inconclusive() {
			res.Missed = append(res.Missed, Missed{Path: ep, Status: status, Err: err, Outcome: o})
			if o == errkind.Timeout {
				recordRemaining(i + 1)
				return res, nil
			}
			continue
		}
		if status == http.StatusOK {
			if n := countSchemaTypes(respBody); n > 0 {
				res.Introspection = append(res.Introspection, IntrospectionHit{
					Path:      ep,
					Method:    method,
					TypeCount: n,
				})
			}
		}

		if !local || opts.Profile == "quick" {
			continue
		}
		res.BatchingTried++
		var bh BatchHit
		bh.Path = ep

		aStatus, aBody, aOut, aErr := send(http.MethodPost, ep, jsonHdr, aliasBatchBody)
		if ctx.Err() != nil {
			return res, ctx.Err()
		}
		if aOut == errkind.ToolGaveUp {
			return res, ctx.Err()
		}
		if egress.IsBlocked(aErr) {
			return res, aErr
		}
		if aOut.Inconclusive() {
			res.Missed = append(res.Missed, Missed{Path: ep, Status: aStatus, Err: aErr, Outcome: aOut})
			if aOut == errkind.Timeout {
				recordRemaining(i + 1)
				return res, nil
			}
		} else if aStatus == http.StatusOK && hasAliasBatchResult(aBody) {
			bh.Alias = true
		}

		bStatus, bBody, bOut, bErr := send(http.MethodPost, ep, jsonHdr, arrayBatchBody)
		if ctx.Err() != nil {
			return res, ctx.Err()
		}
		if bOut == errkind.ToolGaveUp {
			return res, ctx.Err()
		}
		if egress.IsBlocked(bErr) {
			return res, bErr
		}
		if bOut.Inconclusive() {
			res.Missed = append(res.Missed, Missed{Path: ep, Status: bStatus, Err: bErr, Outcome: bOut})
			if bOut == errkind.Timeout {
				recordRemaining(i + 1)
				return res, nil
			}
		} else if bStatus == http.StatusOK && hasArrayBatchResult(bBody) {
			bh.Array = true
		}

		if bh.Alias || bh.Array {
			res.Batching = append(res.Batching, bh)
		}
	}

	if local && opts.HAR != nil && len(opts.HAR.Queries) > 0 {
		qRes, err := authz.CheckGraphQLQueries(ctx, sess, opts.HAR.Queries, opts.Accounts, opts.Rate, opts.Mode)
		res.Queries = qRes
		res.QueriesRan = true
		if err != nil {
			return res, err
		}
	}
	return res, nil
}

func countSchemaTypes(body []byte) int {
	var env struct {
		Data struct {
			Schema struct {
				Types []struct {
					Name string `json:"name"`
				} `json:"types"`
			} `json:"__schema"`
		} `json:"data"`
	}
	if json.Unmarshal(body, &env) != nil {
		return 0
	}
	n := 0
	for _, t := range env.Data.Schema.Types {
		if strings.TrimSpace(t.Name) != "" {
			n++
		}
	}
	return n
}

func hasAliasBatchResult(body []byte) bool {
	if authz.GraphQLRefused(body) {
		return false
	}
	var env struct {
		Data map[string]any `json:"data"`
	}
	if json.Unmarshal(body, &env) != nil || env.Data == nil {
		return false
	}
	for i := range AliasBatchCount {
		s, ok := env.Data[fmt.Sprintf("a%d", i)].(string)
		if !ok || strings.TrimSpace(s) == "" {
			return false
		}
	}
	return true
}

func hasArrayBatchResult(body []byte) bool {
	var items []struct {
		Data   map[string]any `json:"data"`
		Errors []any          `json:"errors"`
	}
	if json.Unmarshal(body, &items) != nil || len(items) != ArrayBatchCount {
		return false
	}
	for _, it := range items {
		if len(it.Errors) > 0 || it.Data == nil {
			return false
		}
		s, ok := it.Data["__typename"].(string)
		if !ok || strings.TrimSpace(s) == "" {
			return false
		}
	}
	return true
}

// Findings converts Check's observations into SiegeKit findings.
func Findings(origin string, res Result, cWorks bool, loginName string) []findings.Finding {
	var out []findings.Finding
	for _, h := range res.Introspection {
		out = append(out, findings.Finding{
			RuleID: "graphql-introspection",
			Title:  "GraphQL schema introspection is open",
			Message: fmt.Sprintf("%s %s answered an introspection __schema query with %d schema type(s) (status 200). Anyone can query the full GraphQL API schema, listing types, queries, mutations and input fields. Disable GraphQL introspection in production unless the schema is meant to be public.",
				h.Method, origin+h.Path, h.TypeCount),
			Severity: findings.Low,
			CWEs:     []string{"CWE-200"},
			Location: findings.Location{URI: origin + h.Path},
			Family:   Family,
			Verdict:  findings.Confirmed,
		})
	}
	for _, b := range res.Batching {
		var kinds []string
		if b.Alias {
			kinds = append(kinds, fmt.Sprintf("%d aliased fields in one query", AliasBatchCount))
		}
		if b.Array {
			kinds = append(kinds, fmt.Sprintf("a JSON array batch of %d queries in one HTTP request", ArrayBatchCount))
		}
		out = append(out, findings.Finding{
			RuleID: "graphql-batch-not-limited",
			Title:  "GraphQL query batching is not limited at small sizes",
			Message: fmt.Sprintf("POST %s answered %s with all __typename results (status 200). Attackers can pack many queries or mutations into one HTTP request to multiply database cost or bypass HTTP-request-based rate limits and password lockouts (OWASP API4). Limit batch sizes, alias counts and query depth/cost on the server.",
				origin+b.Path, strings.Join(kinds, " and ")),
			Severity: findings.Low,
			CWEs:     []string{"CWE-770"},
			Location: findings.Location{URI: origin + b.Path},
			Family:   Family,
			Verdict:  findings.Confirmed,
		})
	}
	for i := range out {
		out[i].Sources = []findings.Source{{Plugin: ID, RuleID: out[i].RuleID}}
		out[i].ComputeFingerprint()
	}
	if res.QueriesRan {
		out = append(out, authz.GraphQLQueryFindings(origin, res.Queries, cWorks, loginName)...)
	}
	return out
}

// RecordCandidates records inconclusive and refuted GraphQL query candidates.
func RecordCandidates(f *report.Finish, origin string, res Result, loginName string) {
	if res.QueriesRan {
		authz.RecordGraphQLQueryCandidates(f, origin, res.Queries, loginName)
	}
}

// Summary formats a single-line summary of res for SiegeKit's reports.
func Summary(res Result, har *authz.GraphQLHAR, cWorks bool, loginName string) string {
	s := fmt.Sprintf("checked %d GraphQL endpoint(s): %d with open introspection, %d accepting unbounded batches",
		len(res.Endpoints), len(res.Introspection), len(res.Batching))
	if res.BatchingTried == 0 && res.IntrospectionTried > 0 {
		s = fmt.Sprintf("checked %d GraphQL endpoint(s): %d with open introspection (batching not run)",
			len(res.Endpoints), len(res.Introspection))
	}
	if res.QueriesRan {
		s += "; " + authz.GraphQLQuerySummary(res.Queries, har, cWorks, loginName)
	}
	return s
}
