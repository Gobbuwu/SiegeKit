package authz

import (
	"cmp"
	"encoding/json"
	"fmt"
	"maps"
	"math"
	"net/http"
	"net/url"
	"slices"
	"strings"

	"github.com/Gobbuwu/SiegeKit/internal/report"
)

// MaxSpecWrites caps unrecorded state-changing requests added from an explicit
// --openapi spec under access-control-write (DoD 1.11, ADR 0111).
const MaxSpecWrites = 30

type specRollback struct {
	writesLen       int
	gapsLen         int
	lockout         int
	lockoutPathsLen int
	skippedLen      int
}

// SpecWriteRoute is one state-changing OpenAPI operation with at least one
// path parameter, suitable for testing on objects account A read or created.
type SpecWriteRoute struct {
	Method       string
	Path         string
	Params       []SpecParam
	Unreadable   bool
	Schema       map[string]any // resolved JSON object schema for PUT/PATCH/POST body
	RequiredSSRF bool           // true when a required query or body field asks for a URL/address
}

type rawSpecWriteDoc struct {
	rawDoc
	Components struct {
		Parameters    map[string]rawParam        `json:"parameters"`
		RequestBodies map[string]json.RawMessage `json:"requestBodies"`
		Schemas       map[string]json.RawMessage `json:"schemas"`
	} `json:"components"`
	Definitions map[string]json.RawMessage `json:"definitions"` // Swagger 2.0
}

type rawWriteOp struct {
	Parameters  []writeParam    `json:"parameters"`
	RequestBody json.RawMessage `json:"requestBody"`
}

type writeParam struct {
	rawParam
	SchemaRaw json.RawMessage `json:"schema"`
}

// SpecWriteRoutes extracts PUT, PATCH, DELETE, and object-scoped POST operations
// (those declaring at least one path parameter) from an OpenAPI 3 or Swagger
// 2.0 spec (JSON or YAML). Collection POSTs with no path parameter are excluded.
func SpecWriteRoutes(data []byte, format string) []SpecWriteRoute {
	switch format {
	case "json":
	case "yaml":
		j, err := yamlToJSON(data)
		if err != nil {
			return nil
		}
		data = j
	default:
		return nil
	}
	var doc rawSpecWriteDoc
	if json.Unmarshal(trimBOM(data), &doc) != nil {
		return nil
	}
	doc.rawDoc.Components.Parameters = doc.Components.Parameters

	var out []SpecWriteRoute
	paths := slices.Sorted(maps.Keys(doc.Paths))
	methods := []string{"put", "patch", "post", "delete"}
	for _, p := range paths {
		if !strings.HasPrefix(p, "/") || strings.HasPrefix(p, "//") ||
			strings.ContainsAny(p, "?#\\ \t\r\n\x00") || !rePathTemplate.MatchString(p) {
			continue
		}
		item := doc.Paths[p]
		var common []rawParam
		if raw, ok := item["parameters"]; ok {
			_ = json.Unmarshal(raw, &common)
		}
		for _, mLower := range methods {
			rawOpBytes, ok := item[mLower]
			if !ok {
				continue
			}
			var op rawWriteOp
			if json.Unmarshal(rawOpBytes, &op) != nil {
				continue
			}
			opParams := make([]rawParam, 0, len(op.Parameters))
			var bodySchema map[string]any
			var requiredSSRF bool
			for _, wp := range op.Parameters {
				opParams = append(opParams, wp.rawParam)
				if wp.In == "body" && len(wp.SchemaRaw) > 0 {
					bodySchema = doc.resolveSchema(wp.SchemaRaw, 0, map[string]bool{})
					if schemaRequiresSSRF(bodySchema, 0) {
						requiredSSRF = true
					}
				}
			}
			params, unreadable := doc.resolveParams(append(common, opParams...))
			if !unreadable {
				unreadable = undeclaredPathParam(p, params)
			}
			if bodySchema == nil && len(op.RequestBody) > 0 {
				bodySchema = doc.resolveRequestBodySchema(op.RequestBody)
				if schemaRequiresSSRF(bodySchema, 0) {
					requiredSSRF = true
				}
			}
			out = append(out, SpecWriteRoute{
				Method:       strings.ToUpper(mLower),
				Path:         p,
				Params:       params,
				Unreadable:   unreadable,
				Schema:       bodySchema,
				RequiredSSRF: requiredSSRF,
			})
		}
	}
	slices.SortFunc(out, func(a, b SpecWriteRoute) int {
		da := a.Method == http.MethodDelete
		db := b.Method == http.MethodDelete
		if da != db {
			if da {
				return 1
			}
			return -1
		}
		if c := cmp.Compare(a.Path, b.Path); c != 0 {
			return c
		}
		return cmp.Compare(a.Method, b.Method)
	})
	return out
}

func (d rawSpecWriteDoc) resolveRequestBodySchema(raw json.RawMessage) map[string]any {
	var rb struct {
		Ref     string `json:"$ref"`
		Content map[string]struct {
			Schema json.RawMessage `json:"schema"`
		} `json:"content"`
	}
	if json.Unmarshal(raw, &rb) != nil {
		return nil
	}
	if rb.Ref != "" {
		if target := d.derefRequestBody(rb.Ref); len(target) > 0 {
			if json.Unmarshal(target, &rb) != nil {
				return nil
			}
		}
	}
	for _, ct := range []string{"application/json", "application/merge-patch+json"} {
		if c, ok := rb.Content[ct]; ok && len(c.Schema) > 0 {
			return d.resolveSchema(c.Schema, 0, map[string]bool{})
		}
	}
	for _, k := range slices.Sorted(maps.Keys(rb.Content)) {
		if strings.Contains(strings.ToLower(k), "json") && len(rb.Content[k].Schema) > 0 {
			return d.resolveSchema(rb.Content[k].Schema, 0, map[string]bool{})
		}
	}
	return nil
}

func (d rawSpecWriteDoc) derefRequestBody(ref string) json.RawMessage {
	if strings.HasPrefix(ref, "#/components/requestBodies/") {
		return d.Components.RequestBodies[strings.TrimPrefix(ref, "#/components/requestBodies/")]
	}
	return nil
}

func (d rawSpecWriteDoc) derefSchema(ref string) json.RawMessage {
	switch {
	case strings.HasPrefix(ref, "#/components/schemas/"):
		return d.Components.Schemas[strings.TrimPrefix(ref, "#/components/schemas/")]
	case strings.HasPrefix(ref, "#/definitions/"):
		return d.Definitions[strings.TrimPrefix(ref, "#/definitions/")]
	}
	return nil
}

func (d rawSpecWriteDoc) resolveSchema(raw json.RawMessage, depth int, seen map[string]bool) map[string]any {
	if depth > 6 || len(raw) == 0 {
		return nil
	}
	var m map[string]any
	if json.Unmarshal(raw, &m) != nil || m == nil {
		return nil
	}
	if ref, ok := m["$ref"].(string); ok && ref != "" {
		if seen[ref] {
			return nil
		}
		target := d.derefSchema(ref)
		if len(target) == 0 {
			return nil
		}
		seen[ref] = true
		defer delete(seen, ref)
		return d.resolveSchema(target, depth+1, seen)
	}
	if props, ok := m["properties"].(map[string]any); ok {
		resolved := make(map[string]any, len(props))
		for k, v := range props {
			if subBytes, err := json.Marshal(v); err == nil {
				if sub := d.resolveSchema(subBytes, depth+1, seen); sub != nil {
					resolved[k] = sub
					continue
				}
			}
			resolved[k] = v
		}
		m["properties"] = resolved
	}
	return m
}

func asksAddressName(name string) bool {
	l := strings.ToLower(name)
	for _, w := range []string{"url", "uri", "webhook", "callback", "endpoint", "redirect"} {
		if l == w || strings.HasSuffix(l, w) || strings.HasSuffix(l, "_"+w) {
			return true
		}
	}
	return false
}

func schemaRequiresSSRF(schema map[string]any, depth int) bool {
	if schema == nil || depth > 4 {
		return false
	}
	reqSet := map[string]bool{}
	if reqs, ok := schema["required"].([]any); ok {
		for _, r := range reqs {
			if s, ok := r.(string); ok {
				reqSet[s] = true
			}
		}
	}
	props, ok := schema["properties"].(map[string]any)
	if !ok {
		return false
	}
	for k, rawProp := range props {
		pm, ok := rawProp.(map[string]any)
		if !ok {
			continue
		}
		if reqSet[k] {
			fmtStr, _ := pm["format"].(string)
			sp := SpecParam{Name: k, Format: fmtStr}
			if sp.asksURL("") || asksAddressName(k) {
				return true
			}
		}
		if schemaRequiresSSRF(pm, depth+1) {
			return true
		}
	}
	return false
}

// AddSpecWrites derives unrecorded PUT, PATCH, DELETE, and sub-resource POST
// writes from an explicit OpenAPI spec on objects account A created or read in
// the HAR, requiring a matching recorded A read-back for each candidate.
// Returned writes are also appended to w.Writes.
func (w *Writes) AddSpecWrites(data []byte, format, base string) []Write {
	if w == nil || w.ids == nil || len(w.reads) == 0 {
		return nil
	}
	routes := SpecWriteRoutes(data, format)
	if len(routes) == 0 {
		return nil
	}
	if w.specSnap == nil {
		w.specSnap = &specRollback{
			writesLen:       len(w.Writes),
			gapsLen:         len(w.Gaps),
			lockout:         w.Lockout,
			lockoutPathsLen: len(w.LockoutPaths),
			skippedLen:      len(w.Skipped),
		}
	}
	done := map[string]bool{}
	for _, existing := range w.Writes {
		done[existing.Method+" "+shapeOf(existing.Path)] = true
	}
	var added []Write
	for _, rt := range routes {
		if rt.Unreadable || rt.RequiredSSRF {
			continue
		}
		filledPaths, skippedURL := fillSpecWritePaths(w.ids, rt, base)
		if skippedURL {
			continue
		}
		specTemplate := joinSpecBase(base, rt.Path)
		for _, fullPath := range filledPaths {
			if rt.Method == http.MethodPost && readPath(fullPath) {
				continue
			}
			if why := lockoutReason(rt.Method, fullPath); why != "" {
				w.Lockout++
				w.addSkipped(rt.Method, specTemplate, report.UntestedLockoutWrite, why)
				name := rt.Method + " " + pathOf(fullPath)
				if !containsString(w.LockoutPaths, name) {
					w.LockoutPaths = append(w.LockoutPaths, name)
				}
				continue
			}
			key := rt.Method + " " + shapeOf(fullPath)
			if done[key] {
				continue
			}
			rd, hasRead := bestReadBack(fullPath, w.reads)
			if !hasRead {
				continue
			}
			done[key] = true
			if len(added) == MaxSpecWrites {
				w.SpecOverLimit++
				w.Gaps = append(w.Gaps, report.URLGap(report.GapOverLimit, specTemplate, fmt.Sprintf("%s from the OpenAPI spec, not tried: over the %d-spec-write limit", rt.Method, MaxSpecWrites)))
				break
			}
			wr := buildSpecWrite(rt, fullPath, specTemplate, rd, w.creates)
			w.Writes = append(w.Writes, wr)
			added = append(added, wr)
			break
		}
	}
	return added
}

// RemoveSpecWrites restores Writes state (writes, gaps, lockout stats, and
// skipped routes) to before AddSpecWrites when confirmation is declined.
func (w *Writes) RemoveSpecWrites() {
	if w == nil {
		return
	}
	if s := w.specSnap; s != nil {
		if len(w.Writes) >= s.writesLen {
			w.Writes = w.Writes[:s.writesLen]
		}
		if len(w.Gaps) >= s.gapsLen {
			w.Gaps = w.Gaps[:s.gapsLen]
		}
		w.Lockout = s.lockout
		if len(w.LockoutPaths) >= s.lockoutPathsLen {
			w.LockoutPaths = w.LockoutPaths[:s.lockoutPathsLen]
		}
		if len(w.Skipped) >= s.skippedLen {
			w.Skipped = w.Skipped[:s.skippedLen]
		}
		w.SpecOverLimit = 0
		w.specSnap = nil
		return
	}
	out := w.Writes[:0]
	for _, wr := range w.Writes {
		if !wr.FromSpec {
			out = append(out, wr)
		}
	}
	w.Writes = out
	w.SpecOverLimit = 0
}

func joinSpecBase(base, p string) string {
	base = strings.TrimSuffix(base, "/")
	if base == "" {
		return p
	}
	if p == "/" {
		return base + "/"
	}
	if strings.HasPrefix(p, base+"/") || p == base {
		return p
	}
	return base + p
}

func fillSpecWritePaths(ids *idSet, rt SpecWriteRoute, base string) ([]string, bool) {
	p := joinSpecBase(base, rt.Path)
	type seg struct {
		name   string
		values []string
	}
	var pathParams []seg
	for _, pm := range rt.Params {
		if pm.In != "path" {
			continue
		}
		vals := ids.candidates(pm.Name)
		if len(vals) == 0 && pm.isIDParam() {
			vals = ids.all
			if len(vals) > maxFillPerRoute {
				vals = vals[:maxFillPerRoute]
			}
		}
		if len(vals) == 0 {
			return nil, false
		}
		pathParams = append(pathParams, seg{pm.Name, vals})
	}
	q := url.Values{}
	var idQuery []seg
	for _, pm := range rt.Params {
		if pm.In != "query" || !pm.Required {
			continue
		}
		if pm.isIDParam() {
			vals := ids.candidates(pm.Name)
			if len(vals) == 0 {
				return nil, false
			}
			idQuery = append(idQuery, seg{pm.Name, vals})
			continue
		}
		v := pm.fillValue()
		if pm.asksURL(v) || asksAddressName(pm.Name) {
			return nil, true
		}
		q.Set(pm.Name, v)
	}
	combos := []map[string]string{{}}
	for _, sg := range append(pathParams, idQuery...) {
		var next []map[string]string
		for _, c := range combos {
			for _, v := range sg.values {
				m := maps.Clone(c)
				m[sg.name] = v
				next = append(next, m)
				if len(next) >= maxFillPerRoute {
					break
				}
			}
		}
		combos = next
	}
	var out []string
	for _, c := range combos {
		path := p
		qv := cloneValues(q)
		for _, sg := range pathParams {
			path = replacePathParam(path, sg.name, c[sg.name])
		}
		for _, sg := range idQuery {
			qv.Set(sg.name, c[sg.name])
		}
		if len(qv) > 0 {
			path += "?" + qv.Encode()
		}
		out = append(out, path)
	}
	return out, false
}

func bestReadBack(filledPath string, reads []recordedRead) (recordedRead, bool) {
	wp := strings.TrimSuffix(pathOf(filledPath), "/")
	var best recordedRead
	bestScore := -1
	for _, rd := range reads {
		if ActionReason(rd.path) != "" || isPrefetch(rd.header) {
			continue
		}
		rp := strings.TrimSuffix(rd.path, "/")
		var score int
		switch {
		case rp == wp:
			score = 10000 + len(rp)
		case reID.MatchString(lastSegment(rp)) && strings.HasPrefix(wp+"/", rp+"/"):
			score = len(rp)
		default:
			continue
		}
		if rd.header.Get("Rsc") == "" {
			score += 1000
		}
		if len(rd.body) > 0 {
			score += 500
		}
		if score > bestScore {
			best, bestScore = rd, score
		}
	}
	return best, bestScore >= 0
}

func buildSpecWrite(rt SpecWriteRoute, fullPath, specTemplate string, rd recordedRead, creates []recordedCreate) Write {
	h := rd.header.Clone()
	h.Del("Content-Type")
	wr := Write{
		Method:       rt.Method,
		Path:         fullPath,
		Header:       h,
		Parent:       rd.path,
		ParentHeader: rd.header.Clone(),
		FromSpec:     true,
		SpecRoute:    specTemplate,
	}
	if rt.Method != http.MethodDelete {
		wr.Body = synthSpecWriteBody(rt, rd.body)
		wr.Header.Set("Content-Type", "application/json")
	}
	wr.Create = findCreate(wr, math.MaxInt, creates)
	return wr
}

func synthSpecWriteBody(rt SpecWriteRoute, readBody []byte) []byte {
	var cur map[string]any
	if len(readBody) > 0 {
		if obj := objectBody(readBody); len(obj) > 0 {
			_ = json.Unmarshal(obj, &cur)
		}
	}
	if rt.Schema != nil {
		if obj := synthObject(rt.Schema, cur, 0); len(obj) > 0 {
			if b, err := json.Marshal(obj); err == nil {
				return b
			}
		}
	}
	if (rt.Method == http.MethodPut || rt.Method == http.MethodPatch) && len(cur) > 0 {
		mutated := maps.Clone(cur)
		for _, k := range slices.Sorted(maps.Keys(mutated)) {
			if idRank(k) >= 0 {
				continue
			}
			switch v := mutated[k].(type) {
			case string:
				mutated[k] = distinctString(v)
				if b, err := json.Marshal(mutated); err == nil {
					return b
				}
			case bool:
				mutated[k] = !v
				if b, err := json.Marshal(mutated); err == nil {
					return b
				}
			case float64:
				mutated[k] = v + 1
				if b, err := json.Marshal(mutated); err == nil {
					return b
				}
			}
		}
		if b, err := json.Marshal(mutated); err == nil {
			return b
		}
	}
	return []byte(`{}`)
}

func synthObject(schema, cur map[string]any, depth int) map[string]any {
	if schema == nil || depth > 3 {
		return nil
	}
	props, ok := schema["properties"].(map[string]any)
	if !ok || len(props) == 0 {
		return nil
	}
	out := map[string]any{}
	keys := slices.Sorted(maps.Keys(props))
	if len(keys) > 16 {
		keys = keys[:16]
	}
	for _, k := range keys {
		if idRank(k) >= 0 || asksAddressName(k) {
			continue
		}
		pm, ok := props[k].(map[string]any)
		if !ok {
			continue
		}
		fmtStr, _ := pm["format"].(string)
		if (SpecParam{Format: fmtStr}).asksURL("") {
			continue
		}
		out[k] = synthValue(pm, cur[k], depth)
	}
	return out
}

func synthValue(pm map[string]any, cur any, depth int) any {
	if enum, ok := pm["enum"].([]any); ok && len(enum) > 0 {
		for _, cand := range enum {
			if cand != cur {
				return cand
			}
		}
		return enum[0]
	}
	typ, _ := pm["type"].(string)
	switch typ {
	case "boolean":
		if b, ok := cur.(bool); ok {
			return !b
		}
		return true
	case "integer", "number":
		if f, ok := cur.(float64); ok {
			return f + 1
		}
		return 2
	case "object":
		var subCur map[string]any
		if m, ok := cur.(map[string]any); ok {
			subCur = m
		}
		if obj := synthObject(pm, subCur, depth+1); obj != nil {
			return obj
		}
		return map[string]any{}
	case "array":
		return []any{}
	default:
		s, _ := cur.(string)
		return distinctString(s)
	}
}

func distinctString(cur string) string {
	if cur == "siegekit-check" {
		return "siegekit-check-2"
	}
	return "siegekit-check"
}
