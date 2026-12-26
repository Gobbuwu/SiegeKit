package docs_test

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"unicode"
	"unicode/utf8"

	"go.yaml.in/yaml/v3"
)

type fuzzTargetID struct {
	pkg  string
	name string
}

func TestFuzzAuditWorkflow(t *testing.T) {
	wfPath := filepath.Join("..", ".github", "workflows", "fuzz-audit.yml")
	raw, err := os.ReadFile(wfPath)
	if err != nil {
		t.Fatalf("read %s: %v", wfPath, err)
	}

	forbiddenWords := []string{"sec" + "ure", "sa" + "fe", "pass" + "ed", "all cl" + "ear"}
	reForbidden := regexp.MustCompile(`(?i)\b(` + strings.Join(forbiddenWords, "|") + `)\b`)
	if m := reForbidden.FindString(string(raw)); m != "" {
		t.Errorf("fuzz-audit.yml contains ADR 0009 forbidden word %q", m)
	}

	var root yaml.Node
	if err := yaml.Unmarshal(raw, &root); err != nil {
		t.Fatalf("parse fuzz-audit.yml: %v", err)
	}
	if root.Kind != yaml.DocumentNode || len(root.Content) != 1 || root.Content[0].Kind != yaml.MappingNode {
		t.Fatalf("fuzz-audit.yml: expected top-level YAML mapping")
	}
	doc := root.Content[0]

	onNode := mapVal(doc, "on")
	wdNode := mapVal(onNode, "workflow_dispatch")
	if wdNode == nil {
		t.Errorf("fuzz-audit.yml: missing on.workflow_dispatch")
	} else {
		inputs := mapVal(wdNode, "inputs")
		if mapVal(inputs, "shard") == nil || mapVal(inputs, "target") == nil {
			t.Errorf("fuzz-audit.yml: on.workflow_dispatch.inputs must define optional shard and target inputs")
		}
	}

	conc := mapVal(doc, "concurrency")
	if got := scalarVal(mapVal(conc, "group")); !strings.Contains(got, "fuzz-audit-") {
		t.Errorf("fuzz-audit.yml: concurrency.group = %q, want fuzz-audit- prefix", got)
	}

	jobs := mapVal(doc, "jobs")
	if jobs == nil || jobs.Kind != yaml.MappingNode || len(jobs.Content) < 2 {
		t.Fatal("fuzz-audit.yml: missing jobs")
	}
	job := jobs.Content[1]
	if jobIf := scalarVal(mapVal(job, "if")); strings.Contains(jobIf, "matrix.") {
		t.Errorf("fuzz-audit.yml: job-level if (%q) must not reference matrix (unavailable before strategy expansion)", jobIf)
	}
	if got := scalarVal(mapVal(job, "runs-on")); got != "ubuntu-latest" {
		t.Errorf("fuzz-audit.yml: runs-on = %q, want ubuntu-latest", got)
	}
	var timeoutMin int
	if tn := mapVal(job, "timeout-minutes"); tn == nil || tn.Decode(&timeoutMin) != nil || timeoutMin != 180 {
		t.Errorf("fuzz-audit.yml: timeout-minutes = %v, want 180", tn)
	}
	strategy := mapVal(job, "strategy")
	if got := scalarVal(mapVal(strategy, "fail-fast")); got != "false" {
		t.Errorf("fuzz-audit.yml: strategy.fail-fast = %q, want false", got)
	}
	matrix := mapVal(strategy, "matrix")
	include := mapVal(matrix, "include")
	if include == nil || include.Kind != yaml.SequenceNode || len(include.Content) == 0 {
		t.Fatal("fuzz-audit.yml: missing strategy.matrix.include shards")
	}

	steps := mapVal(job, "steps")
	if steps == nil || steps.Kind != yaml.SequenceNode {
		t.Fatal("fuzz-audit.yml: missing job steps")
	}
	var foundGo, foundFuzzRun, foundSummary bool
	for _, st := range steps.Content {
		uses := scalarVal(mapVal(st, "uses"))
		if strings.HasPrefix(uses, "actions/setup-go@") {
			foundGo = true
			if got := scalarVal(mapVal(mapVal(st, "with"), "go-version")); got != "1.27.5" {
				t.Errorf("fuzz-audit.yml: setup-go go-version = %q, want 1.27.5", got)
			}
		}
		if run := scalarVal(mapVal(st, "run")); run != "" {
			if strings.Contains(run, "-fuzztime=1h") && strings.Contains(run, "go test") {
				foundFuzzRun = true
			}
			if strings.Contains(run, "GITHUB_STEP_SUMMARY") {
				foundSummary = true
			}
		}
	}
	if !foundGo || !foundFuzzRun || !foundSummary {
		t.Errorf("fuzz-audit.yml missing expected step fields: setup-go=%v fuzzRun=%v summary=%v", foundGo, foundFuzzRun, foundSummary)
	}

	covered := map[fuzzTargetID]int{}
	for _, item := range include.Content {
		targetsStr := scalarVal(mapVal(item, "targets"))
		fields := strings.Fields(targetsStr)
		if len(fields) == 0 || len(fields) > 2 {
			t.Errorf("shard %q has %d targets, want 1..2 so 1h runs fit inside 180m timeout", scalarVal(mapVal(item, "shard")), len(fields))
		}
		for _, spec := range fields {
			pkg, target, ok := strings.Cut(spec, ":")
			if !ok || !strings.HasPrefix(pkg, "./") || !strings.HasPrefix(target, "Fuzz") {
				t.Fatalf("invalid target spec %q in fuzz-audit.yml", spec)
			}
			id := fuzzTargetID{pkg: pkg, name: target}
			covered[id]++
			if covered[id] > 1 {
				t.Errorf("duplicate target %+v in fuzz-audit.yml", id)
			}
		}
	}

	repoTargets := collectRepoFuzzTargets(t, "..")
	for _, id := range repoTargets {
		if covered[id] == 0 {
			t.Errorf("fuzz-audit.yml missing repo fuzz target %s %s", id.pkg, id.name)
		}
	}
	for id := range covered {
		if !slices.Contains(repoTargets, id) {
			t.Errorf("fuzz-audit.yml lists unknown fuzz target %s %s", id.pkg, id.name)
		}
	}
}

func collectRepoFuzzTargets(t *testing.T, repoRoot string) []fuzzTargetID {
	t.Helper()
	var out []fuzzTargetID
	fset := token.NewFileSet()
	err := filepath.WalkDir(repoRoot, func(p string, d fs.DirEntry, werr error) error {
		if werr != nil {
			return werr
		}
		if d.IsDir() {
			switch d.Name() {
			case ".git", "vendor", "testdata":
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(d.Name(), "_test.go") {
			return nil
		}
		f, err := parser.ParseFile(fset, p, nil, 0)
		if err != nil {
			return err
		}
		testingAliases := map[string]bool{}
		for _, imp := range f.Imports {
			if imp.Path.Value == `"testing"` {
				alias := "testing"
				if imp.Name != nil {
					alias = imp.Name.Name
				}
				if alias != "_" && alias != "." {
					testingAliases[alias] = true
				}
			}
		}
		if len(testingAliases) == 0 {
			return nil
		}
		relDir, err := filepath.Rel(repoRoot, filepath.Dir(p))
		if err != nil {
			return err
		}
		pkg := "."
		if relDir != "." {
			pkg = "./" + filepath.ToSlash(relDir)
		}
		for _, decl := range f.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || fn.Recv != nil || fn.Type.Results != nil {
				continue
			}
			if !isExportedFuzzTestName(fn.Name.Name) {
				continue
			}
			params := fn.Type.Params
			if params == nil || params.NumFields() != 1 || len(params.List) != 1 || len(params.List[0].Names) > 1 {
				continue
			}
			star, ok := params.List[0].Type.(*ast.StarExpr)
			if !ok {
				continue
			}
			sel, ok := star.X.(*ast.SelectorExpr)
			if !ok || sel.Sel.Name != "F" {
				continue
			}
			ident, ok := sel.X.(*ast.Ident)
			if !ok || !testingAliases[ident.Name] {
				continue
			}
			out = append(out, fuzzTargetID{pkg: pkg, name: fn.Name.Name})
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func isExportedFuzzTestName(name string) bool {
	if !strings.HasPrefix(name, "Fuzz") {
		return false
	}
	rest := name[len("Fuzz"):]
	if rest == "" {
		return true
	}
	r, _ := utf8.DecodeRuneInString(rest)
	return r != utf8.RuneError && !unicode.IsLower(r)
}
