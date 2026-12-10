package docs_test

import (
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
)

var (
	reUsesLine = regexp.MustCompile(`^\s*(?:-\s*)?uses:\s*([^\s#]+)`)
	rePinned   = regexp.MustCompile(`@[0-9a-f]{40}$`)
	reKeyLine  = regexp.MustCompile(`^\s*(?:-\s*)?([a-zA-Z0-9_-]+):`)
)

// TestWorkflowSupplyChain enforces ADR 0008 and ADR 0097 across every GitHub
// Actions workflow: full 40-hex commit SHA pins, read-only top-level
// permissions, persist-credentials: false on checkout, OpenSSF Scorecard API
// workflow constraints, and OSV-Scanner CI wiring with the ADR 0080 split.
func TestWorkflowSupplyChain(t *testing.T) {
	paths, err := filepath.Glob(filepath.Join("..", ".github", "workflows", "*.yml"))
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	byName := map[string]string{}
	for _, p := range paths {
		b, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		name := filepath.Base(p)
		names = append(names, name)
		byName[name] = strings.ReplaceAll(string(b), "\r\n", "\n")
	}
	for _, want := range []string{"ci.yml", "dco.yml", "gate.yml", "scorecard.yml"} {
		if !slices.Contains(names, want) {
			t.Fatalf("missing workflow %s (found %v)", want, names)
		}
	}

	for name, body := range byName {
		t.Run(name, func(t *testing.T) {
			checkAllWorkflowRules(t, body)
		})
	}

	t.Run("scorecard.yml contract", func(t *testing.T) {
		body := byName["scorecard.yml"]
		for _, want := range []string{
			"branch_protection_rule:",
			"schedule:",
			"cron:",
			"push:",
			"branches: [main]",
			"security-events: write",
			"id-token: write",
			"contents: read",
			"actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1",
			"ossf/scorecard-action@23f22cd43608bae7a1f1fa2603d7314dee9538a5",
			"results_file: results.sarif",
			"results_format: sarif",
			"publish_results: true",
			"fail_on_publish_error: true",
			"actions/upload-artifact@cf430e030ddbb5b0abf93d22962f4752f3646cd9",
			"github/codeql-action/upload-sarif@915412ff23e8b7659517e607487dbeae018f2934",
		} {
			if !strings.Contains(body, want) {
				t.Errorf("scorecard.yml missing %q", want)
			}
		}
		// OpenSSF Scorecard API rejects publish_results: true when env:,
		// defaults:, run:, container:, or services: appear in the workflow.
		for i, line := range strings.Split(body, "\n") {
			trimmed := strings.TrimSpace(line)
			if trimmed == "" || strings.HasPrefix(trimmed, "#") {
				continue
			}
			m := reKeyLine.FindStringSubmatch(line)
			if m == nil {
				continue
			}
			switch m[1] {
			case "env", "defaults", "run", "container", "services":
				t.Errorf("scorecard.yml line %d: forbidden key %q (rejected by Scorecard publish API)", i+1, m[1])
			}
		}
	})

	t.Run("ci.yml and osv-scan.sh contract", func(t *testing.T) {
		ci := byName["ci.yml"]
		wantJobName := `name: Test (${{ matrix.os }}${{ matrix.engine && format(', {0}', matrix.engine) || '' }})`
		if !strings.Contains(ci, wantJobName) {
			t.Errorf("ci.yml must keep required Test job name %q unchanged", wantJobName)
		}
		if !strings.Contains(ci, ".github/osv-scan.sh") {
			t.Errorf("ci.yml must invoke .github/osv-scan.sh")
		}
		b, err := os.ReadFile(filepath.Join("..", ".github", "osv-scan.sh"))
		if err != nil {
			t.Fatalf("read .github/osv-scan.sh: %v", err)
		}
		script := strings.ReplaceAll(string(b), "\r\n", "\n")
		for _, want := range []string{
			"ghcr.io/google/osv-scanner@sha256:a70ffffc2bfd33482953e5d6b64c6fcdb30239717a07b0f0d3ab2859ce3e4cde",
			"fixtures=(.github/gate)",
			"shipped=(go.mod go.sum)",
			"--no-call-analysis=all",
		} {
			if !strings.Contains(script, want) {
				t.Errorf(".github/osv-scan.sh missing %q", want)
			}
		}
	})
}

func checkAllWorkflowRules(t *testing.T, body string) {
	t.Helper()
	lines := strings.Split(body, "\n")

	// Check top-level permissions before jobs:.
	inTopPerms := false
	sawContentsRead := false
	for i, line := range lines {
		if strings.HasPrefix(line, "jobs:") {
			break
		}
		if strings.HasPrefix(line, "permissions:") {
			inTopPerms = true
			if strings.Contains(line, "write") {
				t.Errorf("line %d: workflow-level write permission forbidden", i+1)
			}
			continue
		}
		if inTopPerms {
			trimmed := strings.TrimSpace(line)
			if trimmed == "" || strings.HasPrefix(trimmed, "#") {
				continue
			}
			if !strings.HasPrefix(line, " ") && !strings.HasPrefix(line, "\t") {
				inTopPerms = false
				continue
			}
			if strings.Contains(trimmed, "write") {
				t.Errorf("line %d: workflow-level write permission forbidden: %s", i+1, trimmed)
			}
			if trimmed == "contents: read" {
				sawContentsRead = true
			}
		}
	}
	if !sawContentsRead {
		t.Error("workflow must declare top-level permissions: contents: read")
	}

	// Check every uses: pin and every actions/checkout@ step.
	for i, line := range lines {
		m := reUsesLine.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		ref := m[1]
		if !rePinned.MatchString(ref) {
			t.Errorf("line %d: uses %q is not pinned to a 40-hex commit SHA (ADR 0008)", i+1, ref)
		}
		if strings.HasPrefix(ref, "actions/checkout@") {
			stepIndent := len(line) - len(strings.TrimLeft(line, " "))
			found := false
			for j := i + 1; j < len(lines); j++ {
				next := lines[j]
				trimmed := strings.TrimSpace(next)
				if trimmed == "" || strings.HasPrefix(trimmed, "#") {
					continue
				}
				nextIndent := len(next) - len(strings.TrimLeft(next, " "))
				if nextIndent < stepIndent || (nextIndent == stepIndent && strings.HasPrefix(trimmed, "- ")) {
					break
				}
				if trimmed == "persist-credentials: false" {
					found = true
					break
				}
			}
			if !found {
				t.Errorf("line %d: actions/checkout step missing persist-credentials: false", i+1)
			}
		}
	}
}
