package docs_test

import (
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/Gobbuwu/SiegeKit/internal/waiterbin"
	"go.yaml.in/yaml/v3"
)

const (
	pinnedCheckout    = "actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1"
	pinnedSetupGo     = "actions/setup-go@b7ad1dad31e06c5925ef5d2fc7ad053ef454303e"
	pinnedUploadArt   = "actions/upload-artifact@cf430e030ddbb5b0abf93d22962f4752f3646cd9"
	pinnedDownloadArt = "actions/download-artifact@9000827ccba6bdab643e8b6fd33ac0654aef8333"
	pinnedAttestProv  = "actions/attest-build-provenance@4d101475d8b20a2381f78447822ac1eab6504dd8"

	pinnedCosignImg = "ghcr.io/sigstore/cosign/cosign@sha256:7d08ec40d6f6fd9ced81a498c367ee6d4dd90d73218f58a791f78661bdbef769"
	pinnedSyftImg   = "docker.io/anchore/syft@sha256:e97e20b6e6d1699c60296b66ab337941724f9bd06ac279d893eda89601fc4b2a"
)

func loadWorkflowDoc(t *testing.T, relPath string) (*yaml.Node, string) {
	t.Helper()
	b, err := os.ReadFile(relPath)
	if err != nil {
		t.Fatalf("read %s: %v", relPath, err)
	}
	var root yaml.Node
	if err := yaml.Unmarshal(b, &root); err != nil {
		t.Fatalf("parse %s: %v", relPath, err)
	}
	if root.Kind != yaml.DocumentNode || len(root.Content) != 1 || root.Content[0].Kind != yaml.MappingNode {
		t.Fatalf("%s: expected top-level YAML mapping", relPath)
	}
	return root.Content[0], strings.ReplaceAll(string(b), "\r\n", "\n")
}

func checkJobStepsUsePinnedActions(t *testing.T, file string, job *yaml.Node, allowed map[string]string) {
	t.Helper()
	steps := mapVal(job, "steps")
	if steps == nil || steps.Kind != yaml.SequenceNode || len(steps.Content) == 0 {
		t.Fatalf("%s: job missing steps", file)
	}
	for _, step := range steps.Content {
		uses := scalarVal(mapVal(step, "uses"))
		if uses == "" {
			continue
		}
		if !rePinned.MatchString(uses) {
			t.Errorf("%s line %d: action %q must be pinned to 40-hex SHA", file, step.Line, uses)
		}
		action, _, _ := strings.Cut(uses, "@")
		if want, ok := allowed[action]; ok && uses != want {
			t.Errorf("%s line %d: action %q = %q, want %q", file, step.Line, action, uses, want)
		}
		if action == "actions/checkout" {
			if got := scalarVal(mapVal(mapVal(step, "with"), "persist-credentials")); got != "false" {
				t.Errorf("%s line %d: checkout persist-credentials = %q, want false", file, step.Line, got)
			}
		}
	}
}

func jobNeedsList(job *yaml.Node) []string {
	n := mapVal(job, "needs")
	if n == nil {
		return nil
	}
	switch n.Kind {
	case yaml.ScalarNode:
		return []string{n.Value}
	case yaml.SequenceNode:
		var out []string
		for _, c := range n.Content {
			if c.Kind == yaml.ScalarNode {
				out = append(out, c.Value)
			}
		}
		return out
	default:
		return nil
	}
}

func jobRunText(job *yaml.Node) string {
	var parts []string
	steps := mapVal(job, "steps")
	if steps == nil || steps.Kind != yaml.SequenceNode {
		return ""
	}
	for _, step := range steps.Content {
		if run := scalarVal(mapVal(step, "run")); run != "" {
			parts = append(parts, run)
		}
	}
	return strings.Join(parts, "\n")
}

func TestReleaseWorkflowContract(t *testing.T) {
	path := filepath.Join("..", ".github", "workflows", "release.yml")
	doc, raw := loadWorkflowDoc(t, path)

	checkWorkflowNode(t, doc)

	// Triggers: tag push v* and workflow_dispatch with version input.
	on := mapVal(doc, "on")
	if on == nil || on.Kind != yaml.MappingNode {
		t.Fatal("release.yml: missing on mapping")
	}
	tags := mapVal(mapVal(on, "push"), "tags")
	if !seqContains(tags, "v*") {
		t.Errorf("release.yml: on.push.tags must include v*")
	}
	dispatch := mapVal(on, "workflow_dispatch")
	if dispatch == nil {
		t.Fatal("release.yml: missing on.workflow_dispatch")
	}
	if mapVal(mapVal(dispatch, "inputs"), "version") == nil {
		t.Error("release.yml: on.workflow_dispatch.inputs.version missing")
	}

	// Environment pins matching waiterbin.GoVersion and govulncheck.
	envNode := mapVal(doc, "env")
	wantGo := strings.TrimPrefix(waiterbin.GoVersion, "go")
	if got := scalarVal(mapVal(envNode, "GO_VERSION")); got != wantGo {
		t.Errorf("release.yml: env.GO_VERSION = %q, want %q", got, wantGo)
	}
	if got := scalarVal(mapVal(envNode, "GOVULNCHECK_VERSION")); got != "v1.9.0" {
		t.Errorf("release.yml: env.GOVULNCHECK_VERSION = %q, want v1.9.0", got)
	}
	if !strings.Contains(raw, pinnedCosignImg) {
		t.Errorf("release.yml missing pinned cosign image %s", pinnedCosignImg)
	}
	if !strings.Contains(raw, pinnedSyftImg) {
		t.Errorf("release.yml missing pinned syft image %s", pinnedSyftImg)
	}

	allowedActions := map[string]string{
		"actions/checkout":                pinnedCheckout,
		"actions/setup-go":                pinnedSetupGo,
		"actions/upload-artifact":         pinnedUploadArt,
		"actions/download-artifact":       pinnedDownloadArt,
		"actions/attest-build-provenance": pinnedAttestProv,
	}

	jobs := mapVal(doc, "jobs")
	for _, jname := range []string{"build-a", "build-b", "vulncheck", "sign", "verify-linux", "verify-macos", "publish"} {
		j := mapVal(jobs, jname)
		if j == nil {
			t.Fatalf("release.yml: missing job %q", jname)
		}
		checkJobStepsUsePinnedActions(t, "release.yml", j, allowedActions)
	}

	// Dual independent builds (build-a, build-b) across all 4 targets with reproducible flags.
	for _, bname := range []string{"build-a", "build-b"} {
		bj := mapVal(jobs, bname)
		if got := scalarVal(mapVal(bj, "runs-on")); got != "ubuntu-latest" {
			t.Errorf("release.yml: %s runs-on = %q, want ubuntu-latest", bname, got)
		}
		if len(jobNeedsList(bj)) != 0 {
			t.Errorf("release.yml: %s must run independently without needs", bname)
		}
		run := jobRunText(bj)
		for _, req := range []string{
			"linux", "darwin", "amd64", "arm64",
			"CGO_ENABLED=0",
			"-trimpath",
			"-buildvcs=false",
			"-mod=vendor",
			"-buildid=",
			"-X main.version=",
			"SOURCE_DATE_EPOCH",
			"--sort=name",
			"--mtime=@",
			"--numeric-owner",
			"gzip -n",
			"SHA256SUMS",
		} {
			if !strings.Contains(run, req) {
				t.Errorf("release.yml %s: missing %q", bname, req)
			}
		}
	}

	// govulncheck job.
	vj := mapVal(jobs, "vulncheck")
	vrun := jobRunText(vj)
	if !strings.Contains(vrun, "golang.org/x/vuln/cmd/govulncheck") || !strings.Contains(vrun, "./...") {
		t.Error("release.yml vulncheck: must run govulncheck ./...")
	}

	// sign job: compare build-a vs build-b, Syft SBOM, Cosign keyless bundle, SLSA provenance.
	sj := mapVal(jobs, "sign")
	sNeeds := jobNeedsList(sj)
	for _, dep := range []string{"build-a", "build-b", "vulncheck"} {
		if !slices.Contains(sNeeds, dep) {
			t.Errorf("release.yml sign.needs missing %q (got %v)", dep, sNeeds)
		}
	}
	sPerms := mapVal(sj, "permissions")
	if scalarVal(mapVal(sPerms, "id-token")) != "write" || scalarVal(mapVal(sPerms, "attestations")) != "write" {
		t.Error("release.yml sign job must grant id-token: write and attestations: write")
	}
	sRun := jobRunText(sj)
	for _, req := range []string{
		"cmp", "diff -u", "SHA256SUMS",
		"siegekit-sbom.cdx.json", "cyclonedx-json",
		"sign-blob", ".sigstore.json",
	} {
		if !strings.Contains(sRun, req) {
			t.Errorf("release.yml sign: missing %q", req)
		}
	}
	sawAttest := false
	for _, step := range mapVal(sj, "steps").Content {
		if scalarVal(mapVal(step, "uses")) == pinnedAttestProv {
			sawAttest = true
		}
	}
	if !sawAttest {
		t.Error("release.yml sign: missing actions/attest-build-provenance step")
	}

	// Clean-machine verification on ubuntu-latest and macos-latest before publish.
	vLinux := mapVal(jobs, "verify-linux")
	if scalarVal(mapVal(vLinux, "runs-on")) != "ubuntu-latest" {
		t.Errorf("release.yml verify-linux runs-on = %q, want ubuntu-latest", scalarVal(mapVal(vLinux, "runs-on")))
	}
	if !slices.Contains(jobNeedsList(vLinux), "sign") {
		t.Error("release.yml verify-linux must depend on sign")
	}
	vlRun := jobRunText(vLinux)
	for _, req := range []string{"SHA256SUMS", "verify-blob", ".sigstore.json", "gh attestation verify", "siegekit version", "scan --profile quick", "release-bins", "scan --yes --update --fail-on info --no-save"} {
		if !strings.Contains(vlRun, req) {
			t.Errorf("release.yml verify-linux: missing %q", req)
		}
	}

	vMac := mapVal(jobs, "verify-macos")
	if scalarVal(mapVal(vMac, "runs-on")) != "macos-latest" {
		t.Errorf("release.yml verify-macos runs-on = %q, want macos-latest", scalarVal(mapVal(vMac, "runs-on")))
	}
	if !slices.Contains(jobNeedsList(vMac), "sign") {
		t.Error("release.yml verify-macos must depend on sign")
	}
	vmRun := jobRunText(vMac)
	for _, req := range []string{"shasum -a 256 -c", "SHA256SUMS", "gh attestation verify", "siegekit version", "scan --profile quick"} {
		if !strings.Contains(vmRun, req) {
			t.Errorf("release.yml verify-macos: missing %q", req)
		}
	}

	// publish job runs after verify-linux and verify-macos, only on tag push, with prerelease handling.
	pj := mapVal(jobs, "publish")
	pNeeds := jobNeedsList(pj)
	for _, dep := range []string{"sign", "verify-linux", "verify-macos"} {
		if !slices.Contains(pNeeds, dep) {
			t.Errorf("release.yml publish.needs missing %q (got %v)", dep, pNeeds)
		}
	}
	pPerms := mapVal(pj, "permissions")
	if scalarVal(mapVal(pPerms, "contents")) != "write" {
		t.Error("release.yml publish job must set permissions.contents: write")
	}
	pIf := scalarVal(mapVal(pj, "if"))
	if !strings.Contains(pIf, "refs/tags/v") || !strings.Contains(pIf, "push") {
		t.Errorf("release.yml publish.if = %q, must gate on push refs/tags/v", pIf)
	}
	pRun := jobRunText(pj)
	for _, req := range []string{"gh release create", "--prerelease", "-rc.", "-dryrun", "siegekit-sbom.cdx.json", "SHA256SUMS"} {
		if !strings.Contains(pRun, req) {
			t.Errorf("release.yml publish: missing %q", req)
		}
	}
}

func TestRCSoakWorkflowContract(t *testing.T) {
	path := filepath.Join("..", ".github", "workflows", "rc-soak.yml")
	doc, raw := loadWorkflowDoc(t, path)

	checkWorkflowNode(t, doc)

	on := mapVal(doc, "on")
	if on == nil || on.Kind != yaml.MappingNode {
		t.Fatal("rc-soak.yml: missing on mapping")
	}
	if _, ok := mapKey(on, "workflow_dispatch"); !ok {
		t.Error("rc-soak.yml: missing on.workflow_dispatch")
	}
	sched := mapVal(on, "schedule")
	if sched == nil || sched.Kind != yaml.SequenceNode || len(sched.Content) == 0 || scalarVal(mapVal(sched.Content[0], "cron")) == "" {
		t.Error("rc-soak.yml: missing on.schedule cron")
	}

	if !strings.Contains(raw, pinnedCosignImg) {
		t.Errorf("rc-soak.yml missing pinned cosign image %s", pinnedCosignImg)
	}

	allowedActions := map[string]string{
		"actions/checkout": pinnedCheckout,
	}

	jobs := mapVal(doc, "jobs")
	tg := mapVal(jobs, "trigger-gate")
	if tg == nil {
		t.Fatal("rc-soak.yml: missing job trigger-gate")
	}
	checkJobStepsUsePinnedActions(t, "rc-soak.yml", tg, allowedActions)
	if scalarVal(mapVal(mapVal(tg, "permissions"), "actions")) != "write" {
		t.Error("rc-soak.yml trigger-gate job must set permissions.actions: write")
	}
	tgRun := jobRunText(tg)
	if !strings.Contains(tgRun, "gate.yml") || !strings.Contains(tgRun, "gh workflow run") {
		t.Error("rc-soak.yml trigger-gate must invoke gate.yml via gh workflow run")
	}
	if strings.Contains(tgRun, "--jq --arg") {
		t.Error("rc-soak.yml trigger-gate must not pass --arg to gh --jq (use jq instead)")
	}
	if !strings.Contains(tgRun, "gh run view") {
		t.Error("rc-soak.yml trigger-gate must poll run status via gh run view")
	}

	vr := mapVal(jobs, "verify-rc-release")
	if vr == nil {
		t.Fatal("rc-soak.yml: missing job verify-rc-release")
	}
	checkJobStepsUsePinnedActions(t, "rc-soak.yml", vr, allowedActions)
	vrRun := jobRunText(vr)
	for _, req := range []string{"-rc.", "gh release", "verify-blob", "scan --profile quick"} {
		if !strings.Contains(vrRun, req) {
			t.Errorf("rc-soak.yml verify-rc-release: missing %q", req)
		}
	}
}

func TestReleaseDocsAndADR0120(t *testing.T) {
	reForbidden := regexp.MustCompile(`(?i)\b(se` + `cure|sa` + `fe|pas` + `sed|all cl` + `ear)\b`)

	files := []string{
		filepath.Join("..", ".github", "workflows", "release.yml"),
		filepath.Join("..", ".github", "workflows", "rc-soak.yml"),
		"release.md",
		filepath.Join("adr", "0120-reproducible-signed-releases.md"),
	}
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatalf("read %s: %v", f, err)
		}
		if m := reForbidden.FindString(string(b)); m != "" {
			t.Errorf("%s contains ADR 0009 forbidden wording %q", f, m)
		}
	}

	relDocBytes, _ := os.ReadFile("release.md")
	relDoc := string(relDocBytes)
	for _, req := range []string{
		"SOURCE_DATE_EPOCH",
		"cosign verify-blob",
		"gh attestation verify",
		"siegekit-sbom.cdx.json",
		"v0.99.0-dryrun",
		"rc-soak.yml",
		"docs/coverage.md",
		"Rollback",
	} {
		if !strings.Contains(relDoc, req) {
			t.Errorf("docs/release.md missing %q", req)
		}
	}

	adrBytes, _ := os.ReadFile(filepath.Join("adr", "0120-reproducible-signed-releases.md"))
	adr := string(adrBytes)
	for _, req := range []string{
		"0120.",
		"Accepted",
		"0008",
		"0009",
		"DoD 4",
		"DoD 6",
		"SOURCE_DATE_EPOCH",
		"build-a",
		"build-b",
		"siegekit-sbom.cdx.json",
		"rc-soak.yml",
	} {
		if !strings.Contains(adr, req) {
			t.Errorf("docs/adr/0120-reproducible-signed-releases.md missing %q", req)
		}
	}
}

func TestShippedLegalDocsBannerContract(t *testing.T) {
	for _, relPath := range []string{
		filepath.Join("..", "DISCLAIMER.md"),
		filepath.Join("..", "ACCEPTABLE_USE.md"),
	} {
		b, err := os.ReadFile(relPath)
		if err != nil {
			t.Fatalf("read %s: %v", relPath, err)
		}
		text := string(b)
		for _, forbidden := range []string{
			"template prepared without legal review",
			"Have a qualified lawyer review",
		} {
			if strings.Contains(text, forbidden) {
				t.Errorf("%s still contains pre-waiver draft phrase %q", relPath, forbidden)
			}
		}
		for _, required := range []string{
			"not legal advice",
			"Apache License 2.0",
		} {
			if !strings.Contains(text, required) {
				t.Errorf("%s missing required notice %q", relPath, required)
			}
		}
	}
}
