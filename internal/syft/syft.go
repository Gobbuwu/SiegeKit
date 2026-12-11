// Package syft validates and sanitizes Syft's CycloneDX JSON SBOM output
// (ADR 0099). The report is untrusted input (threat model T7): size and
// nesting depth are bounded, and container mount paths are stripped before
// writing sbom.cdx.json.
package syft

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strings"
	"unicode/utf8"

	"github.com/Gobbuwu/SiegeKit/internal/sarif"
)

// MaxSize is the largest SBOM accepted, in bytes.
const MaxSize = sarif.MaxSize

const maxDepth = 32

var reSpecVersion = regexp.MustCompile(`^[0-9]{1,4}(\.[0-9]{1,4}){1,2}$`)

// Options control SBOM validation and sanitization.
type Options struct {
	MountPath string // container path of the target (e.g. "/target"), stripped from paths
}

// Result holds the sanitized CycloneDX JSON SBOM and a deterministic summary.
type Result struct {
	SBOM     []byte
	Summary  string
	Packages int
}

// Parse reads a Syft CycloneDX JSON report, validates its top-level format and
// nesting depth, strips container mount paths, and returns the sanitized JSON
// plus a deterministic package summary.
func Parse(r io.Reader, opt Options) (Result, error) {
	data, err := io.ReadAll(io.LimitReader(r, MaxSize+1))
	if err != nil {
		return Result{}, err
	}
	if len(data) > MaxSize {
		return Result{}, fmt.Errorf("syft SBOM larger than %d bytes", MaxSize)
	}
	var doc map[string]any
	if err := json.Unmarshal(data, &doc); err != nil {
		return Result{}, fmt.Errorf("decode Syft SBOM: %w", err)
	}
	if doc == nil {
		return Result{}, errors.New("decode Syft SBOM: expected JSON object")
	}
	if err := checkDepth(doc, 0); err != nil {
		return Result{}, err
	}
	bomFormat, _ := doc["bomFormat"].(string)
	if bomFormat != "CycloneDX" {
		return Result{}, fmt.Errorf("decode Syft SBOM: unexpected bomFormat %q", clipErrValue(bomFormat, 64))
	}
	specVersion, _ := doc["specVersion"].(string)
	if !reSpecVersion.MatchString(specVersion) {
		return Result{}, fmt.Errorf("decode Syft SBOM: invalid specVersion %q", clipErrValue(specVersion, 64))
	}

	mount := strings.TrimRight(opt.MountPath, "/")
	if meta, ok := doc["metadata"].(map[string]any); ok {
		sanitizeProperties(meta, mount)
		if comp, ok := meta["component"].(map[string]any); ok {
			sanitizeComponentFields(comp, mount)
			if nested, exists := comp["components"]; exists && nested != nil {
				arr, ok := nested.([]any)
				if !ok {
					return Result{}, errors.New("decode Syft SBOM: metadata.component.components must be an array")
				}
				if _, err := sanitizeComponents(arr, mount, 1); err != nil {
					return Result{}, err
				}
			}
		}
	}

	var count int
	if rawComps, exists := doc["components"]; exists && rawComps != nil {
		arr, ok := rawComps.([]any)
		if !ok {
			return Result{}, errors.New("decode Syft SBOM: components must be an array")
		}
		n, err := sanitizeComponents(arr, mount, 1)
		if err != nil {
			return Result{}, err
		}
		count = n
	}

	cw := cappedWriter{limit: MaxSize}
	enc := json.NewEncoder(&cw)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(doc); err != nil {
		return Result{}, fmt.Errorf("encode Syft SBOM: %w", err)
	}
	return Result{
		SBOM:     cw.buf.Bytes(),
		Summary:  fmt.Sprintf("CycloneDX %s SBOM: %d package(s)", specVersion, count),
		Packages: count,
	}, nil
}

type cappedWriter struct {
	buf   bytes.Buffer
	limit int
}

func (w *cappedWriter) Write(p []byte) (int, error) {
	if len(p) > w.limit-w.buf.Len() {
		return 0, fmt.Errorf("syft SBOM larger than %d bytes", w.limit)
	}
	return w.buf.Write(p)
}

func checkDepth(v any, depth int) error {
	if depth > maxDepth {
		return fmt.Errorf("decode Syft SBOM: JSON nesting deeper than %d levels", maxDepth)
	}
	switch x := v.(type) {
	case map[string]any:
		for _, child := range x {
			if err := checkDepth(child, depth+1); err != nil {
				return err
			}
		}
	case []any:
		for _, child := range x {
			if err := checkDepth(child, depth+1); err != nil {
				return err
			}
		}
	}
	return nil
}

func sanitizeComponents(arr []any, mount string, depth int) (int, error) {
	if depth > maxDepth {
		return 0, fmt.Errorf("decode Syft SBOM: component nesting deeper than %d levels", maxDepth)
	}
	count := 0
	for _, item := range arr {
		comp, ok := item.(map[string]any)
		if !ok {
			continue
		}
		count++
		sanitizeComponentFields(comp, mount)
		if nested, exists := comp["components"]; exists && nested != nil {
			sub, ok := nested.([]any)
			if !ok {
				return 0, errors.New("decode Syft SBOM: nested components must be an array")
			}
			n, err := sanitizeComponents(sub, mount, depth+1)
			if err != nil {
				return 0, err
			}
			count += n
		}
	}
	return count, nil
}

func sanitizeComponentFields(comp map[string]any, mount string) {
	if mount == "" {
		return
	}
	if name, ok := comp["name"].(string); ok {
		comp["name"] = stripMount(name, mount)
	}
	sanitizeProperties(comp, mount)
	if ev, ok := comp["evidence"].(map[string]any); ok {
		if occs, ok := ev["occurrences"].([]any); ok {
			for _, item := range occs {
				occ, ok := item.(map[string]any)
				if !ok {
					continue
				}
				if loc, ok := occ["location"].(string); ok {
					occ["location"] = stripMount(loc, mount)
				}
			}
		}
	}
}

func sanitizeProperties(obj map[string]any, mount string) {
	if mount == "" {
		return
	}
	props, ok := obj["properties"].([]any)
	if !ok {
		return
	}
	for _, item := range props {
		p, ok := item.(map[string]any)
		if !ok {
			continue
		}
		name, _ := p["name"].(string)
		if strings.HasPrefix(name, "syft:") {
			if val, ok := p["value"].(string); ok {
				p["value"] = stripMount(val, mount)
			}
		}
	}
}

func stripMount(val, mount string) string {
	if mount == "" || mount == "/" {
		return val
	}
	fileMount := "file://" + mount
	trimmed := strings.TrimRight(val, "/")
	if trimmed == mount || trimmed == fileMount {
		return "."
	}
	for _, prefix := range []string{mount + "/", fileMount + "/"} {
		if rest, ok := strings.CutPrefix(val, prefix); ok {
			rest = strings.TrimLeft(rest, "/")
			if rest == "" {
				return "."
			}
			return rest
		}
	}
	return val
}

func clipErrValue(s string, maxBytes int) string {
	if maxBytes <= 0 {
		return ""
	}
	if len(s) <= maxBytes && utf8.ValidString(s) {
		return s
	}
	var b strings.Builder
	b.Grow(min(len(s), maxBytes) + 3)
	truncated := false
	for i := 0; i < len(s); {
		r, size := utf8.DecodeRuneInString(s[i:])
		if r == utf8.RuneError && size == 1 {
			if b.Len()+len("\uFFFD") > maxBytes {
				truncated = true
				break
			}
			b.WriteString("\uFFFD")
			i++
			continue
		}
		if b.Len()+size > maxBytes {
			truncated = true
			break
		}
		b.WriteString(s[i : i+size])
		i += size
	}
	if truncated {
		b.WriteString("...")
	}
	return b.String()
}
