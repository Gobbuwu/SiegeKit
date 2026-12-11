// Package checkov reads Checkov's JSON companion report (results_json.json)
// for files Checkov could not parse (ADR 0067, ADR 0102). Tool output is
// untrusted input (threat model T7): size and item counts are limited and
// values are only decoded.
package checkov

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"

	"github.com/Gobbuwu/SiegeKit/internal/logparse"
	"github.com/Gobbuwu/SiegeKit/internal/sarif"
)

// MaxSize is the largest Checkov JSON report accepted, in bytes.
const MaxSize = sarif.MaxSize

// MaxPaths caps the number of unique parsing_errors paths returned.
const MaxPaths = 10000

type frameworkReport struct {
	CheckType string `json:"check_type"`
	Results   *struct {
		ParsingErrors []string `json:"parsing_errors"`
	} `json:"results"`
	ParsingErrors *int `json:"parsing_errors"`
}

// ReadParsingErrors reads Checkov 3.4.5's results_json.json and returns the
// deduplicated target-relative paths listed in results.parsing_errors.
// Checkov writes three valid JSON shapes depending on how many frameworks had
// non-empty results (runner_registry.py:248-258):
//  1. 0 non-empty frameworks: a flat summary object with "parsing_errors": 0.
//  2. 1 non-empty framework: a single report object with "check_type" and "results".
//  3. 2+ non-empty frameworks: a JSON array of report objects.
func ReadParsingErrors(r io.Reader, mountPath string) ([]string, error) {
	data, err := io.ReadAll(io.LimitReader(r, MaxSize+1))
	if err != nil {
		return nil, err
	}
	if len(data) > MaxSize {
		return nil, fmt.Errorf("checkov JSON report larger than %d bytes", MaxSize)
	}
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 {
		return nil, errors.New("decode Checkov JSON report: empty")
	}
	var reports []frameworkReport
	switch trimmed[0] {
	case '[':
		if err := json.Unmarshal(trimmed, &reports); err != nil {
			return nil, fmt.Errorf("decode Checkov JSON report: %w", err)
		}
		if len(reports) == 0 {
			return nil, errors.New("decode Checkov JSON report: empty report array")
		}
		for _, rep := range reports {
			if rep.CheckType == "" || rep.Results == nil {
				return nil, errors.New("decode Checkov JSON report: array entry lacks check_type or results")
			}
		}
	case '{':
		var rep frameworkReport
		if err := json.Unmarshal(trimmed, &rep); err != nil {
			return nil, fmt.Errorf("decode Checkov JSON report: %w", err)
		}
		if rep.Results == nil && rep.ParsingErrors != nil && *rep.ParsingErrors > 0 {
			return nil, fmt.Errorf("decode Checkov JSON report: summary reports %d parsing errors without file paths", *rep.ParsingErrors)
		}
		isSummary := rep.CheckType == "" && rep.Results == nil && rep.ParsingErrors != nil && *rep.ParsingErrors == 0
		isFramework := rep.CheckType != "" && rep.Results != nil
		if !isSummary && !isFramework {
			return nil, errors.New("decode Checkov JSON report: invalid object shape")
		}
		reports = []frameworkReport{rep}
	default:
		return nil, errors.New("decode Checkov JSON report: expected JSON object or array")
	}

	seen := map[string]bool{}
	var out []string
	for _, rep := range reports {
		if rep.Results == nil {
			continue
		}
		for _, raw := range rep.Results.ParsingErrors {
			if len(out) >= MaxPaths {
				break
			}
			p := logparse.CleanPath(raw, mountPath)
			if p == "" {
				p = "."
			}
			if seen[p] {
				continue
			}
			seen[p] = true
			out = append(out, p)
		}
	}
	return out, nil
}
