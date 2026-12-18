// Package opengrep holds SiegeKit's own Apache-2.0 Opengrep rules for
// JavaScript, TypeScript, and OWASP LLM05 improper output handling (ADR 0100).
package opengrep

import (
	_ "embed"
	"os"
	"path/filepath"
)

// RulesFile is the filename materialized inside sandbox.InputMount.
const RulesFile = "siegekit.yaml"

// Rules is SiegeKit's embedded Apache-2.0 Opengrep rule file.
//
//go:embed rules.yaml
var Rules []byte

var chmod = os.Chmod

// WriteInputDir creates a read-only input directory under work holding
// RulesFile, readable by the container user even under a restrictive umask.
func WriteInputDir(work string) (string, error) {
	dir, err := os.MkdirTemp(work, "opengrep-input-")
	if err != nil {
		return "", err
	}
	if err := chmod(dir, 0o755); err != nil { // #nosec G302 -- non-secret rules inside 0700 work dir, readable by container user
		return "", err
	}
	p := filepath.Join(dir, RulesFile)
	if err := os.WriteFile(p, Rules, 0o644); err != nil { // #nosec G306 -- non-secret rules inside 0700 work dir
		return "", err
	}
	if err := chmod(p, 0o644); err != nil { // #nosec G302 -- readable by container user even under a restrictive host umask
		return "", err
	}
	return dir, nil
}
