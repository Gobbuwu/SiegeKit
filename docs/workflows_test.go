package docs_test

import (
	"crypto/ecdsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/Gobbuwu/SiegeKit/internal/waiterbin"
	"go.yaml.in/yaml/v3"
)

var rePinned = regexp.MustCompile(`@[0-9a-f]{40}$`)

var scorecardAllowedActions = []string{
	"actions/checkout",
	"actions/upload-artifact",
	"github/codeql-action/upload-sarif",
	"ossf/scorecard-action",
	"step-security/harden-runner",
}

// TestWorkflowSupplyChain enforces ADR 0008 and ADR 0097 across every GitHub
// Actions workflow using go.yaml.in/yaml/v3: full 40-hex commit SHA pins,
// read-only top-level permissions, persist-credentials: false on checkout,
// OpenSSF Scorecard API workflow constraints, and OSV-Scanner CI wiring with
// the ADR 0080 split.
func TestWorkflowSupplyChain(t *testing.T) {
	ymlPaths, err := filepath.Glob(filepath.Join("..", ".github", "workflows", "*.yml"))
	if err != nil {
		t.Fatal(err)
	}
	yamlPaths, err := filepath.Glob(filepath.Join("..", ".github", "workflows", "*.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	paths := append(ymlPaths, yamlPaths...)
	slices.Sort(paths)

	var names []string
	docs := map[string]*yaml.Node{}
	for _, p := range paths {
		b, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		var root yaml.Node
		if err := yaml.Unmarshal(b, &root); err != nil {
			t.Fatalf("parse %s: %v", p, err)
		}
		if root.Kind != yaml.DocumentNode || len(root.Content) != 1 || root.Content[0].Kind != yaml.MappingNode {
			t.Fatalf("%s: expected top-level YAML mapping", p)
		}
		name := filepath.Base(p)
		names = append(names, name)
		docs[name] = root.Content[0]
	}
	for _, want := range []string{"ci.yml", "dco.yml", "gate.yml", "scorecard.yml"} {
		if !slices.Contains(names, want) {
			t.Fatalf("missing workflow %s (found %v)", want, names)
		}
	}

	for _, name := range names {
		t.Run(name, func(t *testing.T) {
			checkWorkflowNode(t, docs[name])
		})
	}

	t.Run("scorecard.yml contract", func(t *testing.T) {
		m := docs["scorecard.yml"]
		// OpenSSF Scorecard publish API rejects env:, defaults:, run:, container:, services: anywhere.
		walkKeys(m, func(k string, line int) {
			switch k {
			case "env", "defaults", "run", "container", "services":
				t.Errorf("scorecard.yml line %d: forbidden key %q (rejected by Scorecard publish API)", line, k)
			}
		})

		on := mapVal(m, "on")
		if on == nil || on.Kind != yaml.MappingNode {
			t.Fatal("scorecard.yml: missing on mapping")
		}
		if _, ok := mapKey(on, "branch_protection_rule"); !ok {
			t.Error("scorecard.yml: missing on.branch_protection_rule")
		}
		sched := mapVal(on, "schedule")
		if sched == nil || sched.Kind != yaml.SequenceNode || len(sched.Content) == 0 || scalarVal(mapVal(sched.Content[0], "cron")) == "" {
			t.Error("scorecard.yml: missing on.schedule cron entry")
		}
		pushBranches := mapVal(mapVal(on, "push"), "branches")
		if !seqContains(pushBranches, "main") {
			t.Error("scorecard.yml: on.push.branches must include main")
		}

		analysis := mapVal(mapVal(m, "jobs"), "analysis")
		if analysis == nil {
			t.Fatal("scorecard.yml: missing jobs.analysis")
		}
		if got := scalarVal(mapVal(analysis, "runs-on")); got != "ubuntu-latest" {
			t.Errorf("scorecard.yml: jobs.analysis.runs-on = %q, want ubuntu-latest", got)
		}
		perms := mapVal(analysis, "permissions")
		for k, want := range map[string]string{
			"contents":        "read",
			"security-events": "write",
			"id-token":        "write",
		} {
			if got := scalarVal(mapVal(perms, k)); got != want {
				t.Errorf("scorecard.yml: jobs.analysis.permissions.%s = %q, want %q", k, got, want)
			}
		}

		steps := mapVal(analysis, "steps")
		if steps == nil || steps.Kind != yaml.SequenceNode || len(steps.Content) == 0 {
			t.Fatal("scorecard.yml: missing jobs.analysis.steps")
		}
		wantPins := map[string]string{
			"actions/checkout":                  "actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1",
			"ossf/scorecard-action":             "ossf/scorecard-action@23f22cd43608bae7a1f1fa2603d7314dee9538a5",
			"actions/upload-artifact":           "actions/upload-artifact@cf430e030ddbb5b0abf93d22962f4752f3646cd9",
			"github/codeql-action/upload-sarif": "github/codeql-action/upload-sarif@915412ff23e8b7659517e607487dbeae018f2934",
		}
		seen := map[string]bool{}
		for _, step := range steps.Content {
			uses := scalarVal(mapVal(step, "uses"))
			if uses == "" {
				t.Errorf("scorecard.yml line %d: step missing uses:", step.Line)
				continue
			}
			action, _, _ := strings.Cut(uses, "@")
			if !slices.Contains(scorecardAllowedActions, action) {
				t.Errorf("scorecard.yml line %d: action %q is not in Scorecard publish API allowlist", step.Line, action)
			}
			if want, ok := wantPins[action]; ok && uses != want {
				t.Errorf("scorecard.yml line %d: uses %q, want %q", step.Line, uses, want)
			}
			seen[action] = true
			switch action {
			case "ossf/scorecard-action":
				with := mapVal(step, "with")
				for k, want := range map[string]string{
					"results_file":          "results.sarif",
					"results_format":        "sarif",
					"publish_results":       "true",
					"fail_on_publish_error": "true",
				} {
					if got := scalarVal(mapVal(with, k)); got != want {
						t.Errorf("scorecard.yml: scorecard-action with.%s = %q, want %q", k, got, want)
					}
				}
			case "actions/upload-artifact", "github/codeql-action/upload-sarif":
				ifCond := scalarVal(mapVal(step, "if"))
				if !strings.Contains(ifCond, "!cancelled()") && ifCond != "always()" {
					t.Errorf("scorecard.yml line %d: %s must run on publish failure (if: ${{ !cancelled() }} or always()), got %q", step.Line, action, ifCond)
				}
			}
		}
		for action := range wantPins {
			if !seen[action] {
				t.Errorf("scorecard.yml: missing step using %s", action)
			}
		}
	})

	t.Run("ci.yml and osv-scan.sh contract", func(t *testing.T) {
		ci := docs["ci.yml"]
		testJob := mapVal(mapVal(ci, "jobs"), "test")
		if testJob == nil {
			t.Fatal("ci.yml: missing jobs.test")
		}
		wantJobName := `Test (${{ matrix.os }}${{ matrix.engine && format(', {0}', matrix.engine) || '' }})`
		if got := scalarVal(mapVal(testJob, "name")); got != wantJobName {
			t.Errorf("ci.yml: jobs.test.name = %q, want %q", got, wantJobName)
		}
		foundOSV := false
		if steps := mapVal(testJob, "steps"); steps != nil {
			for _, step := range steps.Content {
				if scalarVal(mapVal(step, "name")) == "OSV-Scanner" {
					foundOSV = true
					if got := scalarVal(mapVal(step, "if")); got != "matrix.engine == 'podman'" {
						t.Errorf("ci.yml: OSV-Scanner step if = %q, want matrix.engine == 'podman'", got)
					}
					if got := strings.TrimSpace(scalarVal(mapVal(step, "run"))); got != ".github/osv-scan.sh" {
						t.Errorf("ci.yml: OSV-Scanner step run = %q, want .github/osv-scan.sh", got)
					}
				}
			}
		}
		if !foundOSV {
			t.Error("ci.yml: jobs.test missing OSV-Scanner step")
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
			"grep -Fxq",
			"--pull=never",
			"--read-only-tmpfs=false",
			"-e HOME=/tmp",
			"--tmpfs /dev/shm:rw,nosuid,nodev,noexec,size=64m",
			`if ! ver=$("$engine" run`,
			`jq -e 'type == "object" and has("results")`,
		} {
			if !strings.Contains(script, want) {
				t.Errorf(".github/osv-scan.sh missing %q", want)
			}
		}
		for _, forbid := range []string{
			"--allow-no-lockfiles",
			`chmod 0755 "$work"`,
			"chmod 0777",
		} {
			if strings.Contains(script, forbid) {
				t.Errorf(".github/osv-scan.sh must not contain %q", forbid)
			}
		}
	})

	t.Run("go_version_alignment", func(t *testing.T) {
		if waiterbin.GoVersion != "go1.27.5" {
			t.Errorf("waiterbin.GoVersion = %q, want go1.27.5", waiterbin.GoVersion)
		}
		for _, wf := range []string{"ci.yml", "gate.yml"} {
			root := docs[wf]
			if root == nil {
				t.Fatalf("missing %s", wf)
			}
			got := scalarVal(mapVal(mapVal(root, "env"), "GO_VERSION"))
			if "go"+got != waiterbin.GoVersion {
				t.Errorf("%s: env.GO_VERSION = %q, want %q to match waiterbin.GoVersion", wf, got, strings.TrimPrefix(waiterbin.GoVersion, "go"))
			}
		}
		wantCmd := "GOTOOLCHAIN=" + waiterbin.GoVersion
		for _, doc := range []string{"CONTRIBUTING.md", "CLAUDE.md"} {
			b, err := os.ReadFile(filepath.Join("..", doc))
			if err != nil {
				t.Fatalf("read %s: %v", doc, err)
			}
			if !strings.Contains(string(b), wantCmd) {
				t.Errorf("%s missing %q", doc, wantCmd)
			}
		}
	})

	t.Run("ci.yml and verify-signatures.sh contract", func(t *testing.T) {
		ci := docs["ci.yml"]
		testJob := mapVal(mapVal(ci, "jobs"), "test")
		if testJob == nil {
			t.Fatal("ci.yml: missing jobs.test")
		}
		foundSigStep := false
		if steps := mapVal(testJob, "steps"); steps != nil {
			for _, step := range steps.Content {
				if scalarVal(mapVal(step, "name")) == "Verify pinned image signatures" {
					foundSigStep = true
					if got := scalarVal(mapVal(step, "if")); got != "matrix.engine == 'podman'" {
						t.Errorf("ci.yml: Verify pinned image signatures if = %q, want matrix.engine == 'podman'", got)
					}
					if got := strings.TrimSpace(scalarVal(mapVal(step, "run"))); got != ".github/verify-signatures.sh" {
						t.Errorf("ci.yml: Verify pinned image signatures run = %q, want .github/verify-signatures.sh", got)
					}
				}
			}
		}
		if !foundSigStep {
			t.Error("ci.yml: jobs.test missing Verify pinned image signatures step")
		}

		// Collect every unique pinned OCI image digest across built-in manifests + sandbox.RelayImage.
		pinned := map[string]bool{}
		manifests, err := filepath.Glob(filepath.Join("..", "plugins", "*", "plugin.json"))
		if err != nil || len(manifests) == 0 {
			t.Fatalf("glob plugins: %v (%d)", err, len(manifests))
		}
		for _, mp := range manifests {
			b, err := os.ReadFile(mp)
			if err != nil {
				t.Fatal(err)
			}
			var doc struct {
				Tool struct {
					Artifacts []struct {
						Kind string `json:"kind"`
						Ref  string `json:"ref"`
					} `json:"artifacts"`
				} `json:"tool"`
			}
			if err := json.Unmarshal(b, &doc); err != nil {
				t.Fatalf("parse %s: %v", mp, err)
			}
			for _, a := range doc.Tool.Artifacts {
				if a.Kind == "oci-image" {
					pinned[a.Ref] = true
				}
			}
		}
		sbBytes, err := os.ReadFile(filepath.Join("..", "internal", "sandbox", "sandbox.go"))
		if err != nil {
			t.Fatal(err)
		}
		reRelayConst := regexp.MustCompile(`RelayImage\s*=\s*"([^"]+@sha256:[a-f0-9]{64})"`)
		m := reRelayConst.FindSubmatch(sbBytes)
		if len(m) != 2 {
			t.Fatal("could not locate RelayImage constant in internal/sandbox/sandbox.go")
		}
		pinned[string(m[1])] = true

		sigBytes, err := os.ReadFile(filepath.Join("..", ".github", "verify-signatures.sh"))
		if err != nil {
			t.Fatalf("read .github/verify-signatures.sh: %v", err)
		}
		script := strings.ReplaceAll(string(sigBytes), "\r\n", "\n")
		cosignImg := "ghcr.io/sigstore/cosign/cosign@sha256:7d08ec40d6f6fd9ced81a498c367ee6d4dd90d73218f58a791f78661bdbef769"
		for _, want := range []string{
			cosignImg,
			`WANT_VERSION="v3.1.6"`,
			"--pull=never",
			"--read-only",
			"--read-only-tmpfs=false",
			"--cap-drop=ALL",
			"--security-opt=no-new-privileges",
			"--user 65532:65532",
			"--tmpfs /tmp:rw,nosuid,nodev,noexec,mode=1777,size=64m",
			"version --json",
			".github/keys/gosec-cosign.pub",
		} {
			if !strings.Contains(script, want) {
				t.Errorf(".github/verify-signatures.sh missing %q", want)
			}
		}

		// Every OCI image digest in .github/verify-signatures.sh (other than cosign itself)
		// must match the exact set of pinned images (no missing, no stale digests).
		reOCI := regexp.MustCompile(`[a-z0-9.-]+/[a-z0-9._/-]+@sha256:[a-f0-9]{64}`)
		inScript := map[string]bool{}
		for _, ref := range reOCI.FindAllString(script, -1) {
			if ref == cosignImg {
				continue
			}
			inScript[ref] = true
		}
		for ref := range pinned {
			if !inScript[ref] {
				t.Errorf(".github/verify-signatures.sh missing pinned image %s", ref)
			}
		}
		for ref := range inScript {
			if !pinned[ref] {
				t.Errorf(".github/verify-signatures.sh lists stale image %s not pinned by any built-in plugin or RelayImage", ref)
			}
		}

		// THIRD_PARTY.md must carry a Signature / provenance column and cover every pinned image.
		tpBytes, err := os.ReadFile(filepath.Join("..", "THIRD_PARTY.md"))
		if err != nil {
			t.Fatal(err)
		}
		tp := strings.ReplaceAll(string(tpBytes), "\r\n", "\n")
		if !strings.Contains(tp, "| Plugin | Image | Tag resolved | Signature / provenance |") {
			t.Error("THIRD_PARTY.md Pinned images table missing Signature / provenance column")
		}
		for ref := range pinned {
			if !strings.Contains(tp, ref) {
				t.Errorf("THIRD_PARTY.md missing pinned image %s", ref)
			}
		}

		// .github/keys/gosec-cosign.pub must be securego/gosec's exact ECDSA public key.
		pubBytes, err := os.ReadFile(filepath.Join("..", ".github", "keys", "gosec-cosign.pub"))
		if err != nil {
			t.Fatalf("read .github/keys/gosec-cosign.pub: %v", err)
		}
		blk, _ := pem.Decode(pubBytes)
		if blk == nil || blk.Type != "PUBLIC KEY" {
			t.Fatalf(".github/keys/gosec-cosign.pub is not a PUBLIC KEY PEM block")
		}
		pub, err := x509.ParsePKIXPublicKey(blk.Bytes)
		if err != nil {
			t.Fatalf("parse gosec public key: %v", err)
		}
		if _, ok := pub.(*ecdsa.PublicKey); !ok {
			t.Fatalf("gosec public key type = %T, want *ecdsa.PublicKey", pub)
		}
		sum := sha256.Sum256(blk.Bytes)
		const wantHint = "xwn3IPXzCD0V8sCJh+Q/MWHTtXLBJRYWNJ9RoPrhklg="
		if got := base64.StdEncoding.EncodeToString(sum[:]); got != wantHint {
			t.Errorf("gosec-cosign.pub SPKI SHA-256 hint = %q, want %q", got, wantHint)
		}
	})

	t.Run("ci.yml fuzz sharding and timeout contract", func(t *testing.T) {
		ci := docs["ci.yml"]
		testJob := mapVal(mapVal(ci, "jobs"), "test")
		if testJob == nil {
			t.Fatal("ci.yml: missing jobs.test")
		}
		timeoutNode := mapVal(testJob, "timeout-minutes")
		if timeoutNode == nil || timeoutNode.Kind != yaml.ScalarNode {
			t.Fatal("ci.yml: jobs.test missing timeout-minutes")
		}
		var timeoutMin int
		if err := timeoutNode.Decode(&timeoutMin); err != nil || timeoutMin < 75 {
			t.Fatalf("ci.yml: jobs.test.timeout-minutes = %q (err=%v), want integer >= 75", timeoutNode.Value, err)
		}

		steps := mapVal(testJob, "steps")
		if steps == nil {
			t.Fatal("ci.yml: jobs.test missing steps")
		}
		wantIf := map[string]string{
			"Fuzz parsers (1/2)": "matrix.engine == 'podman' && matrix.arch == 'amd64'",
			"Fuzz parsers (2/2)": "matrix.engine == 'docker' && matrix.arch == 'amd64'",
		}
		reFuzzCmd := regexp.MustCompile(`(?m)^\s*go\s+test\s+.*-fuzz=([^\s]+)\s+.*\s+(\./[^\s]+)\s*$`)
		shardCounts := map[string]int{}
		seenPairs := map[string]string{}
		for _, step := range steps.Content {
			name := scalarVal(mapVal(step, "name"))
			expectedIf, isShard := wantIf[name]
			if !isShard {
				if name == "Fuzz parsers" {
					t.Errorf("ci.yml: unsharded %q step still present; expected sharded Fuzz parsers (1/2) and (2/2)", name)
				}
				continue
			}
			if gotIf := scalarVal(mapVal(step, "if")); gotIf != expectedIf {
				t.Errorf("ci.yml: step %q if = %q, want %q", name, gotIf, expectedIf)
			}
			runScript := scalarVal(mapVal(step, "run"))
			matches := reFuzzCmd.FindAllStringSubmatch(runScript, -1)
			shardCounts[name] = len(matches)
			if len(matches) == 0 {
				t.Errorf("ci.yml: step %q contains zero fuzz commands", name)
			}
			for _, m := range matches {
				key := m[1] + " " + m[2]
				if prev, dup := seenPairs[key]; dup {
					t.Errorf("ci.yml: duplicate fuzz target %s in %s and %s", key, prev, name)
				}
				seenPairs[key] = name
			}
		}
		for name := range wantIf {
			if _, ok := shardCounts[name]; !ok {
				t.Errorf("ci.yml: missing fuzz step %q", name)
			}
		}
		c1, c2 := shardCounts["Fuzz parsers (1/2)"], shardCounts["Fuzz parsers (2/2)"]
		if diff := c1 - c2; diff < -1 || diff > 1 {
			t.Errorf("ci.yml: fuzz shard sizes unbalanced (%d vs %d, diff must be <= 1)", c1, c2)
		}
		if len(seenPairs) < 55 {
			t.Errorf("ci.yml: total sharded fuzz targets = %d, want >= 55", len(seenPairs))
		}
	})
}

func checkWorkflowNode(t *testing.T, m *yaml.Node) {
	t.Helper()
	perms := mapVal(m, "permissions")
	if perms == nil || perms.Kind != yaml.MappingNode {
		t.Error("workflow must declare top-level permissions mapping")
	} else {
		sawContentsRead := false
		for i := 0; i+1 < len(perms.Content); i += 2 {
			k, v := perms.Content[i].Value, perms.Content[i+1].Value
			if strings.Contains(strings.ToLower(v), "write") {
				t.Errorf("line %d: workflow-level write permission forbidden (%s: %s)", perms.Content[i].Line, k, v)
			}
			if k == "contents" && v == "read" {
				sawContentsRead = true
			}
		}
		if !sawContentsRead {
			t.Error("workflow top-level permissions must include contents: read")
		}
	}

	jobs := mapVal(m, "jobs")
	if jobs == nil || jobs.Kind != yaml.MappingNode {
		t.Error("workflow missing jobs mapping")
		return
	}
	for i := 0; i+1 < len(jobs.Content); i += 2 {
		job := jobs.Content[i+1]
		if uses := scalarVal(mapVal(job, "uses")); uses != "" && !rePinned.MatchString(uses) {
			t.Errorf("line %d: job uses %q is not pinned to a 40-hex commit SHA (ADR 0008)", job.Line, uses)
		}
		steps := mapVal(job, "steps")
		if steps == nil || steps.Kind != yaml.SequenceNode {
			continue
		}
		for _, step := range steps.Content {
			uses := scalarVal(mapVal(step, "uses"))
			if uses == "" {
				continue
			}
			if !rePinned.MatchString(uses) {
				t.Errorf("line %d: uses %q is not pinned to a 40-hex commit SHA (ADR 0008)", step.Line, uses)
			}
			if strings.HasPrefix(uses, "actions/checkout@") {
				with := mapVal(step, "with")
				if got := scalarVal(mapVal(with, "persist-credentials")); got != "false" {
					t.Errorf("line %d: actions/checkout step must set with.persist-credentials: false (got %q)", step.Line, got)
				}
			}
		}
	}
}

func mapKey(m *yaml.Node, key string) (*yaml.Node, bool) {
	if m == nil || m.Kind != yaml.MappingNode {
		return nil, false
	}
	for i := 0; i+1 < len(m.Content); i += 2 {
		if m.Content[i].Value == key {
			return m.Content[i+1], true
		}
	}
	return nil, false
}

func mapVal(m *yaml.Node, key string) *yaml.Node {
	v, _ := mapKey(m, key)
	return v
}

func scalarVal(n *yaml.Node) string {
	if n == nil || n.Kind != yaml.ScalarNode {
		return ""
	}
	return n.Value
}

func seqContains(n *yaml.Node, want string) bool {
	if n == nil || n.Kind != yaml.SequenceNode {
		return false
	}
	for _, c := range n.Content {
		if c.Kind == yaml.ScalarNode && c.Value == want {
			return true
		}
	}
	return false
}

func walkKeys(n *yaml.Node, fn func(key string, line int)) {
	if n == nil {
		return
	}
	switch n.Kind {
	case yaml.MappingNode:
		for i := 0; i+1 < len(n.Content); i += 2 {
			fn(n.Content[i].Value, n.Content[i].Line)
			walkKeys(n.Content[i+1], fn)
		}
	case yaml.SequenceNode, yaml.DocumentNode:
		for _, c := range n.Content {
			walkKeys(c, fn)
		}
	}
}

// TestGateNpmCIAndJuiceShopHeap verifies that gate.yml routes every npm ci call
// through .github/gate/npm-ci.sh, gives every Juice Shop container start 6 GiB
// of V8 heap headroom, and that npm-ci.sh preserves non-zero failure exit codes.
func TestGateNpmCIAndJuiceShopHeap(t *testing.T) {
	t.Run("gate_yml_contract", func(t *testing.T) {
		gateBytes, err := os.ReadFile(filepath.Join("..", ".github", "workflows", "gate.yml"))
		if err != nil {
			t.Fatal(err)
		}
		gateText := string(gateBytes)
		reBareNpmCI := regexp.MustCompile(`(?m)\bnpm\s+ci\b`)
		if matches := reBareNpmCI.FindAllString(gateText, -1); len(matches) > 0 {
			t.Fatalf("gate.yml still invokes bare npm ci (%d occurrences); use .github/gate/npm-ci.sh", len(matches))
		}
		if !strings.Contains(gateText, "npm-ci.sh") {
			t.Fatal("gate.yml does not reference .github/gate/npm-ci.sh")
		}

		lines := strings.Split(gateText, "\n")
		juiceShopStarts := 0
		pendingJuiceShop := false
		for i, line := range lines {
			if strings.Contains(line, ".github/gate/pull.sh") && strings.Contains(line, "bkimminich/juice-shop@sha256:") {
				if pendingJuiceShop {
					t.Fatalf("gate.yml:%d Juice Shop pull without matching run -d container start", i+1)
				}
				pendingJuiceShop = true
				continue
			}
			if strings.Contains(line, "run -d") && (pendingJuiceShop || strings.Contains(line, "bkimminich/juice-shop@sha256:")) {
				if !strings.Contains(line, "NODE_OPTIONS=--max-old-space-size=6144") {
					t.Fatalf("gate.yml:%d Juice Shop container start missing NODE_OPTIONS=--max-old-space-size=6144", i+1)
				}
				juiceShopStarts++
				pendingJuiceShop = false
			}
		}
		if pendingJuiceShop {
			t.Fatal("gate.yml has trailing Juice Shop pull without matching run -d")
		}
		if juiceShopStarts == 0 {
			t.Fatal("gate.yml contains zero Juice Shop container starts to check")
		}

		scriptPath := filepath.Join("..", ".github", "gate", "npm-ci.sh")
		scriptBytes, err := os.ReadFile(scriptPath)
		if err != nil {
			t.Fatal(err)
		}
		if strings.ContainsRune(string(scriptBytes), '\r') {
			t.Fatalf("%s contains CRLF line endings", scriptPath)
		}
		if strings.Contains(string(scriptBytes), "if npm ci ") {
			t.Fatalf("%s must capture npm ci exit status without an else-less if resetting $?", scriptPath)
		}
	})

	t.Run("npm_ci_sh_retry", func(t *testing.T) {
		if runtime.GOOS == "windows" {
			t.Skip("MSYS2 sh on Windows resolves system sleep.exe ahead of extensionless stubs; verified on Linux/macOS CI")
		}
		shPath, err := exec.LookPath("sh")
		if err != nil {
			t.Skip("sh not found in PATH")
		}
		absScript, err := filepath.Abs(filepath.Join("..", ".github", "gate", "npm-ci.sh"))
		if err != nil {
			t.Fatal(err)
		}

		stubDir := t.TempDir()
		sleepLog := filepath.Join(stubDir, "sleep.log")
		sleepStub := filepath.Join(stubDir, "sleep")
		if err := os.WriteFile(sleepStub, []byte("#!/bin/sh\nprintf '%s\\n' \"$1\" >> \"$SLEEP_LOG\"\nexit 0\n"), 0o755); err != nil {
			t.Fatal(err)
		}
		failCountFile := filepath.Join(stubDir, "fail_count")
		npmStub := filepath.Join(stubDir, "npm")
		if err := os.WriteFile(npmStub, []byte("#!/bin/sh\ncnt=$(cat \"$FAIL_COUNT_FILE\" 2>/dev/null || echo 0)\ncnt=$((cnt + 1))\nprintf '%s' \"$cnt\" > \"$FAIL_COUNT_FILE\"\nexit 7\n"), 0o755); err != nil {
			t.Fatal(err)
		}

		cmd := exec.Command(shPath, absScript, "--silent")
		cmd.Env = append(os.Environ(),
			"PATH="+stubDir+string(os.PathListSeparator)+os.Getenv("PATH"),
			"SLEEP_LOG="+sleepLog,
			"FAIL_COUNT_FILE="+failCountFile,
		)
		out, err := cmd.CombinedOutput()
		var exitErr *exec.ExitError
		if !errors.As(err, &exitErr) || exitErr.ExitCode() != 7 {
			t.Fatalf("expected exit code 7 when npm always fails, got err=%v output:\n%s", err, out)
		}
		gotCount, err := os.ReadFile(failCountFile)
		if err != nil || string(gotCount) != "4" {
			t.Fatalf("expected 4 npm attempts, got %q (err=%v)", string(gotCount), err)
		}
		gotSleeps, err := os.ReadFile(sleepLog)
		if err != nil || strings.ReplaceAll(string(gotSleeps), "\r\n", "\n") != "2\n4\n6\n" {
			t.Fatalf("expected backoff sleeps 2,4,6, got %q (err=%v)", string(gotSleeps), err)
		}

		attemptsFile := filepath.Join(stubDir, "attempts")
		if err := os.WriteFile(npmStub, []byte("#!/bin/sh\ncnt=$(cat \"$ATTEMPTS_FILE\" 2>/dev/null || echo 0)\ncnt=$((cnt + 1))\nprintf '%s' \"$cnt\" > \"$ATTEMPTS_FILE\"\nif [ \"$cnt\" -lt 3 ]; then exit 5; fi\nexit 0\n"), 0o755); err != nil {
			t.Fatal(err)
		}
		cmdOK := exec.Command(shPath, absScript, "--silent")
		cmdOK.Env = append(os.Environ(),
			"PATH="+stubDir+string(os.PathListSeparator)+os.Getenv("PATH"),
			"SLEEP_LOG="+sleepLog,
			"ATTEMPTS_FILE="+attemptsFile,
		)
		if outOK, errOK := cmdOK.CombinedOutput(); errOK != nil {
			t.Fatalf("expected transient failure recovery on attempt 3, got err=%v output:\n%s", errOK, outOK)
		}
	})

	t.Run("storage_gate_sh_contract", func(t *testing.T) {
		storageScriptPath := filepath.Join("..", ".github", "gate", "storage", "gate.sh")
		b, err := os.ReadFile(storageScriptPath)
		if err != nil {
			t.Fatal(err)
		}
		text := string(b)
		if runtime.GOOS != "windows" && strings.ContainsRune(text, '\r') {
			t.Fatalf("%s contains CRLF line endings", storageScriptPath)
		}
		if strings.Contains(text, "curl -sfL --retry 3") {
			t.Fatalf("%s still uses bare curl -sfL --retry 3 without --retry-all-errors", storageScriptPath)
		}
		if strings.Contains(text, "--retry-delay") {
			t.Fatalf("%s must not override curl exponential backoff with flat --retry-delay", storageScriptPath)
		}
		if strings.Count(text, "--retry-all-errors") < 2 {
			t.Fatalf("%s missing --retry-all-errors on both Firebase and Envoy curl fetches", storageScriptPath)
		}
		if !strings.Contains(text, "--filter=blob:none") || !strings.Contains(text, "https://github.com/supabase/supabase.git") || !strings.Contains(text, "sha256sum -c --quiet") {
			t.Fatalf("%s missing dual-origin git sparse-checkout primary and SHA-256 verification for ENVOY_FILES", storageScriptPath)
		}
		if !strings.Contains(text, "$E logs storage 2>&1 | tail -50 || true") || !strings.Contains(text, "for c in sbdb sbauth sbgw; do $E logs \"$c\" 2>&1 | tail -20 || true; done") {
			t.Fatalf("%s logs) case must guard missing storage/supabase containers with || true", storageScriptPath)
		}
	})
}
