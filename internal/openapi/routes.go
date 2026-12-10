package openapi

import (
	"bytes"
	"cmp"
	"encoding/json"
	"net/http"
	"slices"
	"strings"

	yaml "go.yaml.in/yaml/v3"
)

// MaxRoutes caps how many routes Routes extracts from one spec.
const MaxRoutes = 10000

// Route is one HTTP method and path template declared in an OpenAPI or
// Swagger spec, with any server basePath prepended.
type Route struct {
	Method string
	Path   string
}

var httpMethods = map[string]string{
	"get":     http.MethodGet,
	"head":    http.MethodHead,
	"post":    http.MethodPost,
	"put":     http.MethodPut,
	"patch":   http.MethodPatch,
	"delete":  http.MethodDelete,
	"options": http.MethodOptions,
}

// Routes returns the HTTP method and path pairs declared in b (JSON or
// YAML OpenAPI 3 / Swagger 2.0), sorted by path then method and capped at
// MaxRoutes. Non-method keys ("parameters", "summary", "x-*") and paths
// that fail path hygiene are skipped.
func Routes(b []byte, format string) []Route {
	if len(b) > MaxSize {
		return nil
	}
	b = bytes.TrimPrefix(b, []byte("\xef\xbb\xbf"))
	base, _ := BasePath(b, format)

	var paths map[string]map[string]any
	switch format {
	case "json":
		var doc struct {
			Paths map[string]map[string]json.RawMessage `json:"paths"`
		}
		if json.Unmarshal(b, &doc) != nil {
			return nil
		}
		paths = make(map[string]map[string]any, len(doc.Paths))
		for p, ops := range doc.Paths {
			m := make(map[string]any, len(ops))
			for k := range ops {
				m[k] = struct{}{}
			}
			paths[p] = m
		}
	case "yaml":
		paths = yamlPathMethods(b)
	default:
		return nil
	}
	if len(paths) == 0 {
		return nil
	}

	var out []Route
	seen := map[Route]bool{}
	for rawPath, ops := range paths {
		if !validRoutePath(rawPath) {
			continue
		}
		full := joinBase(base, rawPath)
		for op := range ops {
			method, ok := httpMethods[strings.ToLower(op)]
			if !ok {
				continue
			}
			rt := Route{Method: method, Path: full}
			if !seen[rt] {
				seen[rt] = true
				out = append(out, rt)
			}
		}
	}
	slices.SortFunc(out, func(a, b Route) int {
		if c := cmp.Compare(a.Path, b.Path); c != 0 {
			return c
		}
		return cmp.Compare(a.Method, b.Method)
	})
	if len(out) > MaxRoutes {
		out = out[:MaxRoutes]
	}
	return out
}

func validRoutePath(p string) bool {
	if !strings.HasPrefix(p, "/") || strings.HasPrefix(p, "//") {
		return false
	}
	if strings.ContainsAny(p, "?#;\\ ") {
		return false
	}
	for i := 0; i < len(p); i++ {
		if p[i] < 0x20 || p[i] == 0x7f {
			return false
		}
	}
	return true
}

func joinBase(base, p string) string {
	if base == "" {
		return p
	}
	if p == "/" {
		return base + "/"
	}
	return base + p
}

// yamlPathMethods extracts only the paths -> path -> method keys from a
// YAML spec, bounding alias depth and total nodes so alias bombs fail fast.
func yamlPathMethods(b []byte) map[string]map[string]any {
	var root yaml.Node
	if yaml.Unmarshal(b, &root) != nil || len(root.Content) == 0 {
		return nil
	}
	doc := derefYAML(root.Content[0], 0)
	if doc == nil || doc.Kind != yaml.MappingNode {
		return nil
	}
	for i := 0; i+1 < len(doc.Content); i += 2 {
		k := derefYAML(doc.Content[i], 0)
		if k == nil || k.Value != "paths" {
			continue
		}
		pm := derefYAML(doc.Content[i+1], 0)
		if pm == nil || pm.Kind != yaml.MappingNode {
			return nil
		}
		out := make(map[string]map[string]any, min(len(pm.Content)/2, MaxRoutes))
		for j := 0; j+1 < len(pm.Content); j += 2 {
			pk := derefYAML(pm.Content[j], 0)
			pv := derefYAML(pm.Content[j+1], 0)
			if pk == nil || pv == nil || pk.Kind != yaml.ScalarNode || pv.Kind != yaml.MappingNode {
				continue
			}
			ops := make(map[string]any, len(pv.Content)/2)
			for m := 0; m+1 < len(pv.Content); m += 2 {
				mk := derefYAML(pv.Content[m], 0)
				if mk != nil && mk.Kind == yaml.ScalarNode {
					ops[mk.Value] = struct{}{}
				}
			}
			out[pk.Value] = ops
			if len(out) >= MaxRoutes {
				break
			}
		}
		return out
	}
	return nil
}

func derefYAML(n *yaml.Node, depth int) *yaml.Node {
	for n != nil && n.Kind == yaml.AliasNode {
		if depth >= 32 {
			return nil
		}
		n = n.Alias
		depth++
	}
	return n
}
