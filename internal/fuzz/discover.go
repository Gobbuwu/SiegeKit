// Package fuzz discovers Go, Atheris, and cargo-fuzz harnesses in a source
// repository, stages regular files into an isolated scratch workspace without
// following symlinks, and parses fuzz runner output into SiegeKit findings
// (ADR 0114).
package fuzz

import (
	"bytes"
	"context"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/Gobbuwu/SiegeKit/internal/checks"
	"github.com/Gobbuwu/SiegeKit/internal/report"
)

// MaxFuzzTargets caps discovered fuzz targets per plugin in one scan so a
// large monorepo cannot queue unbounded container runs.
const MaxFuzzTargets = 64

// Target identifies one discovered fuzz harness in a repository.
type Target struct {
	Dir     string // slash-separated working directory relative to repo root ("." for root)
	Pkg     string // Go package pattern relative to Dir (Go only)
	Name    string // fuzz function name, Python script relpath, or cargo-fuzz bin name
	Display string // human-readable identifier recorded in report input
}

func walkSourceFiles(ctx context.Context, root string, extraSkip func(rel, name string) bool, want func(rel string) bool, fn func(rel string, data []byte) error) ([]report.Gap, error) {
	srcRoot, err := os.OpenRoot(root)
	if err != nil {
		return nil, err
	}
	defer srcRoot.Close()

	var gaps []report.Gap
	seen := 0
	err = filepath.WalkDir(root, func(p string, d fs.DirEntry, werr error) error {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if werr != nil {
			return werr
		}
		rel, err := filepath.Rel(root, p)
		if err != nil {
			return err
		}
		rel = filepath.ToSlash(rel)
		if rel == "." {
			return nil
		}
		seen++
		if seen > checks.MaxFiles {
			return checks.ErrTooManyFiles
		}
		if d.Type()&os.ModeSymlink != 0 {
			gaps = append(gaps, report.Gap{
				Cause:  report.GapSymlink,
				Path:   rel,
				Detail: "symlink skipped while discovering fuzz targets",
			})
			return nil
		}
		if d.IsDir() {
			name := d.Name()
			if checks.SkipDir(name) || (extraSkip != nil && extraSkip(rel, name)) {
				return filepath.SkipDir
			}
			return nil
		}
		if !d.Type().IsRegular() || !want(rel) {
			return nil
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		if info.Size() > checks.MaxFileSize {
			gaps = append(gaps, report.Gap{
				Cause:  report.GapTooLarge,
				Path:   rel,
				Detail: fmt.Sprintf("exceeds %d MiB discovery limit", checks.MaxFileSize>>20),
			})
			return nil
		}
		f, err := srcRoot.Open(filepath.FromSlash(rel))
		if err != nil {
			return err
		}
		defer f.Close()
		data, err := io.ReadAll(io.LimitReader(f, checks.MaxFileSize+1))
		if err != nil {
			return err
		}
		if len(data) > checks.MaxFileSize {
			gaps = append(gaps, report.Gap{
				Cause:  report.GapTooLarge,
				Path:   rel,
				Detail: fmt.Sprintf("exceeds %d MiB discovery limit", checks.MaxFileSize>>20),
			})
			return nil
		}
		return fn(rel, data)
	})
	return gaps, err
}

func capAndSortTargets(targets []Target, gaps []report.Gap) ([]Target, []report.Gap) {
	sort.Slice(targets, func(i, j int) bool {
		if targets[i].Dir != targets[j].Dir {
			return targets[i].Dir < targets[j].Dir
		}
		if targets[i].Pkg != targets[j].Pkg {
			return targets[i].Pkg < targets[j].Pkg
		}
		return targets[i].Name < targets[j].Name
	})
	if len(targets) > MaxFuzzTargets {
		for _, extra := range targets[MaxFuzzTargets:] {
			gaps = append(gaps, report.Gap{
				Cause:  report.GapOverLimit,
				Path:   extra.Display,
				Detail: fmt.Sprintf("exceeds per-plugin limit of %d fuzz targets", MaxFuzzTargets),
			})
		}
		targets = targets[:MaxFuzzTargets]
	}
	return targets, gaps
}

// DiscoverGo finds Go native fuzz functions (func Fuzz*(f *testing.F)) inside
// go.mod modules under root.
func DiscoverGo(ctx context.Context, root string) ([]Target, []report.Gap, error) {
	modDirs := map[string]bool{}
	type cand struct {
		relFile string
		fn      string
	}
	var cands []cand
	skipTestdata := func(_, name string) bool { return name == "testdata" }

	gaps, err := walkSourceFiles(ctx, root, skipTestdata, func(rel string) bool {
		base := path.Base(rel)
		return base == "go.mod" || strings.HasSuffix(base, "_test.go")
	}, func(rel string, data []byte) error {
		if path.Base(rel) == "go.mod" {
			modDirs[path.Dir(rel)] = true
			return nil
		}
		for _, fn := range goFuzzFuncsFromBytes(rel, data) {
			cands = append(cands, cand{relFile: rel, fn: fn})
		}
		return nil
	})
	if err != nil {
		return nil, gaps, err
	}

	var targets []Target
	for _, c := range cands {
		pkgDir := path.Dir(c.relFile)
		modDir := findEnclosingMod(pkgDir, modDirs)
		if modDir == "" {
			gaps = append(gaps, report.Gap{
				Cause:  report.GapNotRun,
				Path:   c.relFile,
				Detail: "Go fuzz target outside any go.mod module",
			})
			continue
		}
		pkg := "."
		if pkgDir != modDir {
			sub := strings.TrimPrefix(pkgDir, modDir+"/")
			if modDir == "." {
				sub = pkgDir
			}
			pkg = "./" + sub
		}
		targets = append(targets, Target{
			Dir:     modDir,
			Pkg:     pkg,
			Name:    c.fn,
			Display: c.relFile + ":" + c.fn,
		})
	}
	targets, gaps = capAndSortTargets(targets, gaps)
	return targets, gaps, nil
}

func findEnclosingMod(dir string, modDirs map[string]bool) string {
	cur := dir
	for {
		if modDirs[cur] {
			return cur
		}
		if cur == "." || cur == "/" || cur == "" {
			return ""
		}
		cur = path.Dir(cur)
	}
}

func goFuzzFuncsFromBytes(name string, src []byte) []string {
	if !bytes.Contains(src, []byte("Fuzz")) || !bytes.Contains(src, []byte("*")) {
		return nil
	}
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, name, src, 0)
	if err != nil {
		return nil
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
	var out []string
	for _, d := range f.Decls {
		fn, ok := d.(*ast.FuncDecl)
		if !ok || fn.Recv != nil || fn.Type.Results != nil {
			continue
		}
		if !isExportedFuzzName(fn.Name.Name) {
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
		pkg, ok := sel.X.(*ast.Ident)
		if !ok || !testingAliases[pkg.Name] {
			continue
		}
		out = append(out, fn.Name.Name)
	}
	return out
}

func isExportedFuzzName(name string) bool {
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

var (
	rePyImportAtheris = regexp.MustCompile(`(?m)^\s*(import\s+atheris\b|from\s+atheris\s+import\b)`)
	rePySetupCall     = regexp.MustCompile(`\batheris\.Setup\(`)
	rePyFuzzCall      = regexp.MustCompile(`\batheris\.Fuzz\(`)
)

func hasLeadingDashComponent(rel string) bool {
	for _, part := range strings.Split(rel, "/") {
		if strings.HasPrefix(part, "-") {
			return true
		}
	}
	return false
}

// DiscoverAtheris finds Python Atheris fuzz harnesses under root.
func DiscoverAtheris(ctx context.Context, root string) ([]Target, []report.Gap, error) {
	var targets []Target
	skipDirs := func(_, name string) bool { return name == "testdata" || strings.HasPrefix(name, "-") }
	gaps, err := walkSourceFiles(ctx, root, skipDirs, func(rel string) bool {
		return strings.HasSuffix(rel, ".py") && !hasLeadingDashComponent(rel)
	}, func(rel string, data []byte) error {
		stripped := stripHashComments(string(data))
		if rePyImportAtheris.MatchString(stripped) && rePySetupCall.MatchString(stripped) && rePyFuzzCall.MatchString(stripped) {
			targets = append(targets, Target{
				Dir:     ".",
				Name:    rel,
				Display: rel,
			})
		}
		return nil
	})
	if err != nil {
		return nil, gaps, err
	}
	targets, gaps = capAndSortTargets(targets, gaps)
	return targets, gaps, nil
}

// DiscoverCargoFuzz finds cargo-fuzz [[bin]] targets in Cargo.toml manifests
// carrying package.metadata cargo-fuzz = true.
func DiscoverCargoFuzz(ctx context.Context, root string) ([]Target, []report.Gap, error) {
	srcRoot, err := os.OpenRoot(root)
	if err != nil {
		return nil, nil, err
	}
	defer srcRoot.Close()

	var targets []Target
	skipRustDirs := func(_, name string) bool {
		return name == "target" || name == "testdata" || strings.HasPrefix(name, "-")
	}
	gaps, err := walkSourceFiles(ctx, root, skipRustDirs, func(rel string) bool {
		return path.Base(rel) == "Cargo.toml" && !hasLeadingDashComponent(path.Dir(rel))
	}, func(rel string, data []byte) error {
		isFuzz, bins := parseCargoFuzzTOML(string(data))
		if !isFuzz {
			return nil
		}
		dir := path.Dir(rel)
		if hasLeadingDashComponent(dir) {
			return nil
		}
		if len(bins) == 0 {
			ftRel := filepath.FromSlash(path.Join(dir, "fuzz_targets"))
			if f, oerr := srcRoot.Open(ftRel); oerr == nil {
				if entries, rerr := f.ReadDir(-1); rerr == nil {
					for _, e := range entries {
						if e.Type().IsRegular() && strings.HasSuffix(e.Name(), ".rs") {
							name := strings.TrimSuffix(e.Name(), ".rs")
							if !strings.HasPrefix(name, "-") {
								bins = append(bins, name)
							}
						}
					}
				}
				_ = f.Close()
			}
		}
		slices.Sort(bins)
		bins = slices.Compact(bins)
		for _, b := range bins {
			if b == "" || strings.HasPrefix(b, "-") {
				continue
			}
			disp := path.Join(dir, b)
			if dir == "." {
				disp = b
			}
			targets = append(targets, Target{
				Dir:     dir,
				Name:    b,
				Display: disp,
			})
		}
		return nil
	})
	if err != nil {
		return nil, gaps, err
	}
	targets, gaps = capAndSortTargets(targets, gaps)
	return targets, gaps, nil
}

var (
	reCargoMetaTrue   = regexp.MustCompile(`(?:^|\s)cargo-fuzz\s*=\s*true\b`)
	reCargoInlineMeta = regexp.MustCompile(`package\.metadata\s*=\s*\{[^}]*cargo-fuzz\s*=\s*true`)
	reTOMLSection     = regexp.MustCompile(`^\[([^\[\]]+)\]$`)
	reTOMLArrayTable  = regexp.MustCompile(`^\[\[([^\[\]]+)\]\]$`)
	reTOMLName        = regexp.MustCompile(`^name\s*=\s*["']([A-Za-z0-9_][A-Za-z0-9._-]*)["']`)
)

func parseCargoFuzzTOML(raw string) (bool, []string) {
	cleaned := stripHashComments(raw)
	isFuzz := reCargoInlineMeta.MatchString(cleaned)
	var bins []string
	section := ""
	inBin := false
	for _, line := range strings.Split(cleaned, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		if m := reTOMLArrayTable.FindStringSubmatch(line); len(m) == 2 {
			section = strings.TrimSpace(m[1])
			inBin = section == "bin"
			continue
		}
		if m := reTOMLSection.FindStringSubmatch(line); len(m) == 2 {
			section = strings.TrimSpace(m[1])
			inBin = false
			if section == "package.metadata.cargo-fuzz" {
				isFuzz = true
			}
			continue
		}
		if (section == "package.metadata" || section == "package.metadata.cargo-fuzz") && reCargoMetaTrue.MatchString(line) {
			isFuzz = true
		}
		if inBin {
			if m := reTOMLName.FindStringSubmatch(line); len(m) == 2 {
				bins = append(bins, m[1])
			}
		}
	}
	return isFuzz, bins
}

func stripHashComments(s string) string {
	lines := strings.Split(strings.ReplaceAll(s, "\r\n", "\n"), "\n")
	for i, line := range lines {
		if idx := strings.IndexByte(line, '#'); idx >= 0 {
			lines[i] = line[:idx]
		}
	}
	return strings.Join(lines, "\n")
}
