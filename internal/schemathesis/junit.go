package schemathesis

import (
	"encoding/xml"
	"fmt"
	"io"
	"strings"
)

// MaxJUnitSize is the largest Schemathesis JUnit XML report accepted, in bytes.
const MaxJUnitSize = 16 << 20

// MaxSkippedOperations caps the number of skipped operations extracted from a
// JUnit XML report.
const MaxSkippedOperations = 5000

// SkippedOperation is one OpenAPI operation Schemathesis skipped, read from its
// JUnit XML report (ADR 0067, ADR 0103).
type SkippedOperation struct {
	Method string
	Path   string
	Reason string
}

type junitRoot struct {
	XMLName   xml.Name     `xml:""`
	Suites    []junitSuite `xml:"testsuite"`
	TestCases []junitCase  `xml:"testcase"`
}

type junitSuite struct {
	TestCases []junitCase `xml:"testcase"`
}

type junitCase struct {
	Name    string         `xml:"name,attr"`
	Skipped []junitSkipped `xml:"skipped"`
}

type junitSkipped struct {
	Message string `xml:"message,attr"`
	Body    string `xml:",chardata"`
}

// ReadJUnitSkipped extracts skipped API operations and their reasons from
// Schemathesis's JUnit XML report (--report-junit-path). Only <skipped>
// elements are read; <failure> and <error> payloads (which may contain cURL
// commands or credentials) are never decoded (threat models T7 and T9).
func ReadJUnitSkipped(r io.Reader, basePath string, baseKnown bool) ([]SkippedOperation, error) {
	data, err := io.ReadAll(io.LimitReader(r, MaxJUnitSize+1))
	if err != nil {
		return nil, fmt.Errorf("read Schemathesis JUnit report: %w", err)
	}
	if len(data) > MaxJUnitSize {
		return nil, fmt.Errorf("schemathesis JUnit report larger than %d bytes", MaxJUnitSize)
	}
	var root junitRoot
	if err := xml.Unmarshal(data, &root); err != nil {
		return nil, fmt.Errorf("decode Schemathesis JUnit report: %s", clean(err.Error()))
	}
	if root.XMLName.Local != "testsuites" && root.XMLName.Local != "testsuite" {
		return nil, fmt.Errorf("decode Schemathesis JUnit report: unexpected root element %q", clean(root.XMLName.Local))
	}
	var out []SkippedOperation
	seen := make(map[SkippedOperation]struct{})
	collect := func(cases []junitCase) {
		for _, tc := range cases {
			if len(out) >= MaxSkippedOperations {
				return
			}
			if len(tc.Skipped) == 0 || len(tc.Name) > 2048 {
				continue
			}
			m := reOperation.FindStringSubmatch(tc.Name)
			if m == nil || strings.HasPrefix(m[2], "//") {
				continue
			}
			p := m[2]
			if baseKnown {
				p = basePath + p
			}
			if strings.HasPrefix(p, "//") {
				continue
			}
			reason := strings.TrimSpace(clean(tc.Skipped[0].Body))
			if reason == "" {
				reason = strings.TrimSpace(clean(tc.Skipped[0].Message))
			}
			op := SkippedOperation{
				Method: m[1],
				Path:   p,
				Reason: reason,
			}
			if _, dup := seen[op]; !dup {
				seen[op] = struct{}{}
				out = append(out, op)
			}
		}
	}
	collect(root.TestCases)
	for _, s := range root.Suites {
		collect(s.TestCases)
	}
	return out, nil
}
