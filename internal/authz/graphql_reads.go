package authz

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"

	"github.com/Gobbuwu/SiegeKit/internal/egress"
	"github.com/Gobbuwu/SiegeKit/internal/findings"
	"github.com/Gobbuwu/SiegeKit/internal/report"
	"github.com/Gobbuwu/SiegeKit/internal/target"
)

const (
	// MaxGraphQLQueries caps recorded GraphQL queries replayed by the graphql check.
	MaxGraphQLQueries = 50
	// MaxGraphQLEndpoints caps unique GraphQL endpoint paths discovered from a HAR file.
	MaxGraphQLEndpoints = 10
)

const graphqlPluginID = "graphql"

// GraphQLHAR holds the GraphQL endpoints and read-only queries extracted from a HAR recording.
type GraphQLHAR struct {
	Endpoints            []string
	Queries              []POSTRead
	SkippedMutations     int
	SkippedSubscriptions int
	Lockout              int
	Duplicate            int
	OverLimit            int
	EndpointsOverLimit   int
	EndpointGaps         []report.Gap
	QueryGaps            []report.Gap
}

func graphQLOpFromHAR(method, rawPath string, body []byte) (kind, opName string, fields []string, ok bool) {
	switch method {
	case http.MethodPost:
		var one map[string]any
		if json.Unmarshal(body, &one) == nil {
			return graphQLNamedDoc(one)
		}
		var batch []map[string]any
		if json.Unmarshal(body, &batch) != nil || len(batch) == 0 {
			return "", "", nil, false
		}
		kind = "query"
		var names []string
		for _, b := range batch {
			k, n, f, isGQL := graphQLNamedDoc(b)
			if !isGQL {
				return "", "", nil, false
			}
			fields = append(fields, f...)
			if n != "" {
				names = append(names, n)
			}
			if k != "query" && kind == "query" {
				kind = k
			}
		}
		return kind, strings.Join(names, ", "), fields, true
	case http.MethodGet:
		_, rawQ, hasQ := strings.Cut(rawPath, "?")
		if !hasQ || rawQ == "" {
			return "", "", nil, false
		}
		vals, err := url.ParseQuery(rawQ)
		if err != nil {
			return "", "", nil, false
		}
		q := vals.Get("query")
		if strings.TrimSpace(q) == "" {
			return "", "", nil, false
		}
		doc := map[string]any{"query": q}
		if op := vals.Get("operationName"); op != "" {
			doc["operationName"] = op
		}
		return graphQLNamedDoc(doc)
	default:
		return "", "", nil, false
	}
}

// ParseGraphQLHAR extracts GraphQL endpoints and read-only query operations
// (excluding mutations, subscriptions, and lockout operations) from a HAR file.
func ParseGraphQLHAR(data []byte, t *target.URL) (*GraphQLHAR, error) {
	if len(data) > MaxHARSize {
		return nil, fmt.Errorf("the HAR file is larger than %d MiB", MaxHARSize>>20)
	}
	var f struct {
		Log struct {
			Entries []harWriteEntry `json:"entries"`
		} `json:"log"`
	}
	if err := json.Unmarshal(data, &f); err != nil {
		return nil, fmt.Errorf("not a HAR file: %v", err)
	}
	out := &GraphQLHAR{}
	seenEP := map[string]bool{}
	seenQ := map[string]bool{}
	for _, e := range f.Log.Entries {
		r := e.Request
		u, err := url.Parse(r.URL)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.User != nil {
			continue
		}
		o, err := target.Parse(u.Scheme + "://" + u.Host + "/")
		if err != nil || o.Origin() != t.Origin() {
			continue
		}
		method := strings.ToUpper(r.Method)
		if method != http.MethodGet && method != http.MethodPost {
			continue
		}
		p := u.EscapedPath()
		if p == "" {
			p = "/"
		}
		if IsStaticPath(p) || !target.SendablePath(p) {
			continue
		}
		epPath := report.URLGapPath(p)
		if u.RawQuery != "" {
			p += "?" + u.RawQuery
		}
		var body []byte
		hd := replayHeaders(r.Headers)
		if pd := r.PostData; pd != nil {
			if pd.Text != nil {
				body = []byte(*pd.Text)
			}
			if pd.MimeType != "" && len(body) > 0 {
				hd.Set("Content-Type", pd.MimeType)
			}
		}
		if len(body) == 0 {
			hd.Del("Content-Type")
		}
		kind, opName, fields, ok := graphQLOpFromHAR(method, p, body)
		if !ok {
			continue
		}
		if !seenEP[epPath] {
			seenEP[epPath] = true
			if len(out.Endpoints) < MaxGraphQLEndpoints {
				out.Endpoints = append(out.Endpoints, epPath)
			} else {
				out.EndpointsOverLimit++
				out.EndpointGaps = append(out.EndpointGaps, report.URLGap(report.GapOverLimit, epPath,
					fmt.Sprintf("GraphQL endpoint not tested: over the %d-endpoint limit", MaxGraphQLEndpoints)))
			}
		}
		switch kind {
		case "mutation":
			out.SkippedMutations++
			continue
		case "subscription":
			out.SkippedSubscriptions++
			continue
		}
		if why := lockoutReason(method, epPath+"/"+strings.Join(fields, "/")+"/"+opName); why != "" {
			out.Lockout++
			continue
		}
		key := method + " " + p + " " + string(body)
		if seenQ[key] {
			out.Duplicate++
			continue
		}
		seenQ[key] = true
		if len(out.Queries) == MaxGraphQLQueries {
			out.OverLimit++
			out.QueryGaps = append(out.QueryGaps, report.URLGap(report.GapOverLimit, epPath,
				fmt.Sprintf("%s %s (GraphQL %s) not replayed: over the %d-query limit", method, epPath, opName, MaxGraphQLQueries)))
			continue
		}
		out.Queries = append(out.Queries, POSTRead{
			Method:     method,
			Path:       p,
			Header:     hd,
			Body:       slices.Clone(body),
			RPCKind:    rpcGraphQL,
			MethodName: opName,
		})
	}
	return out, nil
}

// CheckGraphQLQueries replays recorded GraphQL query requests as accounts A, C,
// B and with no login on local targets (ADR 0112).
func CheckGraphQLQueries(ctx context.Context, sess *egress.Session, reqs []POSTRead, acc Accounts, rate float64, mode target.Mode) (POSTReadResult, error) {
	if mode != target.Local || sess.Config().VerifyTLS {
		return POSTReadResult{}, errors.New("GraphQL query replay runs only on local targets (ADR 0112)")
	}
	if sess.Config().ReadOnly {
		return POSTReadResult{}, errors.New("GraphQL query replay requires a non-read-only local session")
	}
	return CheckPOSTReads(ctx, sess, reqs, acc, rate, mode)
}

// GraphQLRefused reports whether a 2xx GraphQL answer refused the operation.
func GraphQLRefused(body []byte) bool {
	return graphQLRefused(body)
}

// GraphQLQueryFindings converts GraphQL query replays into findings under the
// graphql plugin (ADR 0112).
func GraphQLQueryFindings(origin string, res POSTReadResult, cWorks bool, loginName string) []findings.Finding {
	return postReadFindings(origin, res, cWorks, loginName, graphqlPluginID)
}

// RecordGraphQLQueryCandidates records refuted and inconclusive GraphQL query
// candidates in f with matching per-operation fingerprints.
func RecordGraphQLQueryCandidates(f *report.Finish, origin string, res POSTReadResult, loginName string) {
	RecordPOSTReadCandidates(f, origin, res, loginName)
}

// GraphQLQuerySummary summarizes what CheckGraphQLQueries tested and skipped.
func GraphQLQuerySummary(res POSTReadResult, g *GraphQLHAR, cWorks bool, loginName string) string {
	c := CountPOSTReads(res, cWorks, loginName)
	s := fmt.Sprintf("replayed %d GraphQL query request(s)", res.ATried)
	switch {
	case res.BTested && res.CTested:
		s += fmt.Sprintf(": %d readable by account C or B, %d only by account B (low)", c.Cross, c.BOnly)
	case res.CTested:
		s += fmt.Sprintf(": %d readable by account C; account B not tested (%s not set)", c.Cross, SessionEnv)
	case res.BTested:
		s += fmt.Sprintf(": %d readable by account B; account C not tested (%s not set)", c.Cross, SessionEnvC)
	default:
		s += ": accounts B and C not tested (" + SessionEnv + " and " + SessionEnvC + " not set)"
	}
	if loginName != "" {
		s += fmt.Sprintf(", %d readable with no login", c.NoLogin)
	} else {
		s += ", no-login reads not reported (no --har-user)"
	}
	s += fmt.Sprintf(", %d with secret fields for no login", c.Secrets)
	var notes []string
	if res.AFailed > 0 {
		notes = append(notes, fmt.Sprintf("%d did not answer account A with data and were not sent further", res.AFailed))
	}
	if res.BTested && res.BRefused > 0 && res.BRefused == res.ATried-res.AFailed {
		notes = append(notes, "account B was refused on every GraphQL query: check that its session in "+SessionEnv+" is still valid")
	}
	if res.Rate429 > 0 {
		notes = append(notes, fmt.Sprintf("%d answer(s) were 429 (rate limited) and say nothing about access, so coverage may be incomplete: lower the request rate and run again", res.Rate429))
	}
	if res.cSent() && !cWorks {
		notes = append(notes, "account C's session was not seen to work differently from a request with no login, so it may have expired (check "+SessionEnvC+"); no finding of account B's was lowered")
	}
	if g != nil {
		if g.Lockout > 0 {
			notes = append(notes, fmt.Sprintf("%d GraphQL query(s) not replayed because their names match lockout or login words", g.Lockout))
		}
		if g.SkippedMutations > 0 {
			notes = append(notes, fmt.Sprintf("%d GraphQL mutation(s) not replayed by query replay", g.SkippedMutations))
		}
		if g.SkippedSubscriptions > 0 {
			notes = append(notes, fmt.Sprintf("%d GraphQL subscription(s) not replayed", g.SkippedSubscriptions))
		}
		if g.Duplicate > 0 {
			notes = append(notes, fmt.Sprintf("%d duplicate GraphQL query request(s) not replayed", g.Duplicate))
		}
		if g.OverLimit > 0 {
			notes = append(notes, fmt.Sprintf("%d GraphQL query request(s) over the %d-query limit not replayed", g.OverLimit, MaxGraphQLQueries))
		}
	}
	if len(notes) > 0 {
		s += "; " + strings.Join(notes, "; ")
	}
	return s
}
