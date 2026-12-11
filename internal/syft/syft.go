// Package syft validates and sanitizes Syft's CycloneDX JSON SBOM output
// (ADR 0099). The report is untrusted input (threat model T7): size and
// nesting depth are bounded, and container mount paths are stripped before
// writing sbom.cdx.json.
package syft

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strings"

	"github.com/Gobbuwu/SiegeKit/internal/sarif"
)

// MaxSize is the largest SBOM accepted, in bytes.
const MaxSize = sarif.MaxSize

const maxDepth = 32

var reSpecVersion = regexp.MustCompile(`^[0-9]+(\.[0-9]+){1,2}$`)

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
	bomFormat, _ := doc["bomFormat"].(string)
	if bomFormat != "CycloneDX" {
		return Result{}, fmt.Errorf("decode Syft SBOM: unexpected bomFormat %q", bomFormat)
	}
	specVersion, _ := doc["specVersion"].(string)
	if !reSpecVersion.MatchString(specVersion) {
		return Result{}, fmt.Errorf("decode Syft SBOM: invalid specVersion %q", specVersion)
	}

	mount := strings.TrimRight(opt.MountPath, "/")
	if meta, ok := doc["metadata"].(map[string]any); ok {
		if comp, ok := meta["component"].(map[string]any); ok {
			if name, ok := comp["name"].(string); ok {
				comp["name"] = stripMount(name, mount)
			}
			sanitizeProperties(comp, mount)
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

	out, err := json.Marshal(doc)
	if err != nil {
		return Result{}, fmt.Errorf("encode Syft SBOM: %w", err)
	}
	out = append(out, '\n')
	return Result{
		SBOM:     out,
		Summary:  fmt.Sprintf("CycloneDX %s SBOM: %d package(s)", specVersion, count),
		Packages: count,
	}, nil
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
		sanitizeProperties(comp, mount)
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

func sanitizeProperties(comp map[string]any, mount string) {
	if mount == "" {
		return
	}
	props, ok := comp["properties"].([]any)
	if !ok {
		return
	}
	for _, item := range props {
		p, ok := item.(map[string]any)
		if !ok {
			continue
		}
		name, _ := p["name"].(string)
		if isLocationProp(name) {
			if val, ok := p["value"].(string); ok {
				p["value"] = stripMount(val, mount)
			}
		}
	}
}

func isLocationProp(name string) bool {
	return name == "syft:location:path" ||
		(strings.HasPrefix(name, "syft:location:") && strings.HasSuffix(name, ":path"))
}

func stripMount(val, mount string) string {
	if mount == "" {
		return val
	}
	if val == mount {
		return "."
	}
	if strings.HasPrefix(val, mount+"/") {
		return sarif.RelURI(val, mount)
	}
	return val
}
