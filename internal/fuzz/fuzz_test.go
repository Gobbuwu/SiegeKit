package fuzz

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/Gobbuwu/SiegeKit/internal/findings"
	"github.com/Gobbuwu/SiegeKit/internal/report"
)

func writeFile(t *testing.T, root, rel, body string, mode os.FileMode) {
	t.Helper()
	p := filepath.Join(root, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(body), mode); err != nil {
		t.Fatal(err)
	}
}

func TestDiscoverGo(t *testing.T) {
	root := t.TempDir()
	writeFile(t, root, "go.mod", "module example.test/root\n\ngo 1.24\n", 0o644)
	writeFile(t, root, "root_test.go", `package root
import "testing"
func Fuzz(f *testing.F) {}
func Fuzzlowercase(f *testing.F) {}
func Fuzzä(f *testing.F) {}
func FuzzTwoParams(f *testing.F, x int) {}
func FuzzWrongParam(t *testing.T) {}
func TestRegular(t *testing.T) {}
`, 0o644)
	writeFile(t, root, "pkg/parse_test.go", `package pkg
import "testing"
func FuzzParsePacket(f *testing.F) {}
`, 0o644)
	// Nested sub-module gets its own go -C fuzzdir.
	writeFile(t, root, "sub/go.mod", "module example.test/sub\n\ngo 1.24\n", 0o644)
	writeFile(t, root, "sub/deep/deep_test.go", `package deep
import "testing"
func FuzzDeep(f *testing.F) {}
`, 0o644)
	// Excluded vendor and testdata folders must be ignored.
	writeFile(t, root, "vendor/dep_test.go", "package dep\nimport \"testing\"\nfunc FuzzVendored(f *testing.F) {}\n", 0o644)
	writeFile(t, root, "testdata/sample_test.go", "package sample\nimport \"testing\"\nfunc FuzzSample(f *testing.F) {}\n", 0o644)

	targets, gaps, err := DiscoverGo(context.Background(), root)
	if err != nil {
		t.Fatal(err)
	}
	if len(gaps) != 0 {
		t.Errorf("unexpected gaps: %+v", gaps)
	}
	want := []Target{
		{Dir: ".", Pkg: ".", Name: "Fuzz", Display: "root_test.go:Fuzz"},
		{Dir: ".", Pkg: "./pkg", Name: "FuzzParsePacket", Display: "pkg/parse_test.go:FuzzParsePacket"},
		{Dir: "sub", Pkg: "./deep", Name: "FuzzDeep", Display: "sub/deep/deep_test.go:FuzzDeep"},
	}
	if !slices.Equal(targets, want) {
		t.Fatalf("got %+v\nwant %+v", targets, want)
	}

	// An orphaned fuzz test with no enclosing go.mod is reported as GapNotRun.
	noMod := t.TempDir()
	writeFile(t, noMod, "orphan_test.go", "package x\nimport \"testing\"\nfunc FuzzOrphan(f *testing.F) {}\n", 0o644)
	targets, gaps, err = DiscoverGo(context.Background(), noMod)
	if err != nil {
		t.Fatal(err)
	}
	if len(targets) != 0 || len(gaps) != 1 || gaps[0].Cause != report.GapNotRun || gaps[0].Path != "orphan_test.go" {
		t.Fatalf("orphan: targets=%+v gaps=%+v", targets, gaps)
	}
}

func TestDiscoverAtheris(t *testing.T) {
	root := t.TempDir()
	writeFile(t, root, "fuzz_codec.py", `import sys
import atheris

with atheris.instrument_imports():
    import codec

def TestOneInput(data):
    codec.decode(data)

atheris.Setup(sys.argv, TestOneInput)
atheris.Fuzz()
`, 0o644)
	writeFile(t, root, "sub/from_import.py", `from atheris import Setup, Fuzz
import atheris
atheris.Setup([], lambda d: None)
atheris.Fuzz()
`, 0o644)
	// Comments or non-fuzzer Python files must be ignored.
	writeFile(t, root, "codec.py", "# atheris.Setup(sys.argv, f)\n# atheris.Fuzz()\ndef decode(x): return x\n", 0o644)
	writeFile(t, root, ".venv/lib/site.py", "import atheris\natheris.Setup([], f)\natheris.Fuzz()\n", 0o644)

	targets, gaps, err := DiscoverAtheris(context.Background(), root)
	if err != nil || len(gaps) != 0 {
		t.Fatalf("targets=%+v gaps=%+v err=%v", targets, gaps, err)
	}
	want := []Target{
		{Dir: ".", Name: "fuzz_codec.py", Display: "fuzz_codec.py"},
		{Dir: ".", Name: "sub/from_import.py", Display: "sub/from_import.py"},
	}
	if !slices.Equal(targets, want) {
		t.Fatalf("got %+v\nwant %+v", targets, want)
	}
}

func TestDiscoverCargoFuzz(t *testing.T) {
	root := t.TempDir()
	writeFile(t, root, "Cargo.toml", "[package]\nname = \"app\"\nversion = \"0.1.0\"\n[[bin]]\nname = \"app\"\n", 0o644)
	writeFile(t, root, "fuzz/Cargo.toml", `[package]
name = "app-fuzz"
version = "0.0.0"

[package.metadata]
cargo-fuzz = true

[[bin]]
name = "fuzz_decode"
path = "fuzz_targets/fuzz_decode.rs"

[[bin]]
name = "fuzz_default_path"
`, 0o644)
	writeFile(t, root, "fuzz/fuzz_targets/fuzz_default_path.rs", "#![no_main]\n", 0o644)
	writeFile(t, root, "crates/inner/fuzz/Cargo.toml", "[package]\nname = \"inner-fuzz\"\npackage.metadata = { cargo-fuzz = true }\n", 0o644)
	writeFile(t, root, "crates/inner/fuzz/fuzz_targets/fuzz_inner.rs", "#![no_main]\n", 0o644)
	writeFile(t, root, "target/fuzz/Cargo.toml", "[package.metadata]\ncargo-fuzz = true\n[[bin]]\nname = \"ignored\"\n", 0o644)

	targets, gaps, err := DiscoverCargoFuzz(context.Background(), root)
	if err != nil || len(gaps) != 0 {
		t.Fatalf("targets=%+v gaps=%+v err=%v", targets, gaps, err)
	}
	want := []Target{
		{Dir: "crates/inner/fuzz", Name: "fuzz_inner", Display: "crates/inner/fuzz/fuzz_inner"},
		{Dir: "fuzz", Name: "fuzz_decode", Display: "fuzz/fuzz_decode"},
		{Dir: "fuzz", Name: "fuzz_default_path", Display: "fuzz/fuzz_default_path"},
	}
	if !slices.Equal(targets, want) {
		t.Fatalf("got %+v\nwant %+v", targets, want)
	}

	// Symlinked fuzz_targets directory must not be traversed outside root.
	symRoot := t.TempDir()
	extTargets := filepath.Join(t.TempDir(), "ext_targets")
	writeFile(t, extTargets, "fuzz_escaped.rs", "#![no_main]\n", 0o644)
	writeFile(t, symRoot, "fuzz/Cargo.toml", "[package]\nname = \"sym-fuzz\"\n[package.metadata]\ncargo-fuzz = true\n", 0o644)
	if err := os.Symlink(extTargets, filepath.Join(symRoot, "fuzz", "fuzz_targets")); err != nil {
		t.Fatal(err)
	}
	symTargets, symGaps, err := DiscoverCargoFuzz(context.Background(), symRoot)
	if err != nil {
		t.Fatal(err)
	}
	if len(symTargets) != 0 {
		t.Fatalf("symlinked fuzz_targets leaked targets: %+v", symTargets)
	}
	if !slices.ContainsFunc(symGaps, func(g report.Gap) bool { return g.Cause == report.GapSymlink && g.Path == "fuzz/fuzz_targets" }) {
		t.Errorf("expected GapSymlink for fuzz/fuzz_targets, got %+v", symGaps)
	}
}

func TestStageRepoRefusesSymlinksAndBounds(t *testing.T) {
	src := t.TempDir()
	dst := filepath.Join(t.TempDir(), "staged")
	writeFile(t, src, ".git/config", "[core]\n", 0o644)
	writeFile(t, src, "run.sh", "#!/bin/sh\n", 0o755)
	writeFile(t, src, "sub/a.txt", "hello\n", 0o644)
	outside := filepath.Join(t.TempDir(), "secret.txt")
	if err := os.WriteFile(outside, []byte("secret"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(src, "link.txt")); err != nil {
		t.Fatal(err)
	}

	gaps, err := StageRepo(context.Background(), src, dst)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dst, ".git")); !os.IsNotExist(err) {
		t.Errorf(".git must not be staged, got err=%v", err)
	}
	if _, err := os.Lstat(filepath.Join(dst, "link.txt")); !os.IsNotExist(err) {
		t.Errorf("symlink must not be staged, got err=%v", err)
	}
	if st, err := os.Stat(filepath.Join(dst, "run.sh")); err != nil || st.Mode().Perm()&0o111 == 0 {
		t.Errorf("executable bit not preserved: st=%+v err=%v", st, err)
	}
	if b, err := os.ReadFile(filepath.Join(dst, "sub", "a.txt")); err != nil || string(b) != "hello\n" {
		t.Errorf("sub/a.txt = %q err=%v", b, err)
	}
	if len(gaps) != 1 || gaps[0].Cause != report.GapSymlink || gaps[0].Path != "link.txt" {
		t.Errorf("gaps = %+v, want GapSymlink link.txt", gaps)
	}
}

func TestParseGoFuzz(t *testing.T) {
	t.Run("clean", func(t *testing.T) {
		out := `fuzz: elapsed: 0s, gathering baseline coverage: 0/1 completed
fuzz: elapsed: 2s, execs: 120000 (60000/sec), new interesting: 3 (total: 4)
PASS
ok  	example.test/app	2.104s
`
		res := ParseGoFuzz(strings.NewReader(out), ParseOptions{
			Plugin: "go-fuzz", Family: "fuzz",
			Target: Target{Dir: ".", Pkg: ".", Name: "FuzzParsePacket", Display: "parse_test.go:FuzzParsePacket"},
		})
		if res.Problem != "" || len(res.Findings) != 0 {
			t.Fatalf("unexpected problem or findings: %+v", res)
		}
		if !strings.Contains(res.Summary, "120000") {
			t.Errorf("summary %q missing execs count", res.Summary)
		}
	})

	t.Run("crash", func(t *testing.T) {
		out := `fuzz: elapsed: 0s, gathering baseline coverage: 0/1 completed
--- FAIL: FuzzParsePacket (0.12s)
    --- FAIL: FuzzParsePacket (0.00s)
        testing.go:1591: race detected or panic: runtime error: index out of range [5] with length 4
        
        goroutine 22 [running]:
        example.test/app.Parse(...)
        	/siegekit/scratch/repo/pkg/parse.go:18 +0x44
    Failing input written to testdata/fuzz/FuzzParsePacket/abcdef0123456789
    To re-run:
    go test -run=FuzzParsePacket/abcdef0123456789
FAIL
exit status 1
FAIL	example.test/app	0.234s
`
		res := ParseGoFuzz(strings.NewReader(out), ParseOptions{
			Plugin: "go-fuzz", Family: "fuzz", MountPath: "/siegekit/scratch/repo",
			Target: Target{Dir: ".", Pkg: "./pkg", Name: "FuzzParsePacket", Display: "pkg/parse_test.go:FuzzParsePacket"},
		})
		if res.Problem != "" || len(res.Findings) != 1 {
			t.Fatalf("got findings=%d problem=%q: %+v", len(res.Findings), res.Problem, res)
		}
		f := res.Findings[0]
		if f.RuleID != "go-fuzz-crash" || f.Severity != findings.High || f.Verdict != findings.Tool {
			t.Errorf("unexpected finding metadata: %+v", f)
		}
		if f.Location.URI != "pkg/parse.go" || f.Location.StartLine != 18 {
			t.Errorf("location = %+v, want pkg/parse.go:18", f.Location)
		}
		if f.Variant != "FuzzParsePacket" {
			t.Errorf("variant = %q, want FuzzParsePacket", f.Variant)
		}
		if strings.Contains(f.Message+f.Location.URI, "/siegekit/scratch") {
			t.Errorf("container path leaked: %+v", f)
		}
	})

	t.Run("build failure marks problem", func(t *testing.T) {
		out := `# example.test/app [example.test/app.test]
pkg/parse.go:3:8: cannot find module providing package example.test/dep: lookup example.test/dep: GOPROXY=off
FAIL	example.test/app [build failed]
`
		res := ParseGoFuzz(strings.NewReader(out), ParseOptions{
			Plugin: "go-fuzz", Family: "fuzz",
			Target: Target{Dir: ".", Pkg: ".", Name: "FuzzParsePacket", Display: "pkg/parse_test.go:FuzzParsePacket"},
		})
		if res.Problem == "" || len(res.Findings) != 0 {
			t.Fatalf("want problem and 0 findings, got %+v", res)
		}
	})

	t.Run("no tests to run on exit 0 marks problem", func(t *testing.T) {
		out := "testing: warning: no tests to run\nPASS\nok  \texample.test/app\t0.002s\n"
		res := ParseGoFuzz(strings.NewReader(out), ParseOptions{
			Plugin: "go-fuzz", Family: "fuzz", ExitCode: 0,
			Target: Target{Dir: ".", Pkg: ".", Name: "FuzzGated", Display: "gated_test.go:FuzzGated"},
		})
		if res.Problem == "" || len(res.Findings) != 0 {
			t.Fatalf("want problem on exit-0 no-tests-to-run, got %+v", res)
		}
	})

	t.Run("problem truncates cleanly on UTF-8 rune boundaries", func(t *testing.T) {
		long := "error: " + strings.Repeat("é", 260)
		res := ParseGoFuzz(strings.NewReader(long), ParseOptions{
			Plugin: "go-fuzz", Family: "fuzz", ExitCode: 2,
			Target: Target{Dir: ".", Pkg: ".", Name: "FuzzX", Display: "x_test.go:FuzzX"},
		})
		if !utf8.ValidString(res.Problem) {
			t.Fatalf("truncated Problem is not valid UTF-8: %q", res.Problem)
		}
	})
}

func TestParseAtheris(t *testing.T) {
	t.Run("uncaught python exception", func(t *testing.T) {
		out := `INFO: Instrumenting codec
INFO: Using built-in libfuzzer
#2	INITED cov: 2 ft: 2 corp: 1/1b exec/s: 0 rss: 46Mb

 === Uncaught Python exception: ===
ValueError: seeded crash triggered for "secret-token-value"
Traceback (most recent call last):
  File "/siegekit/scratch/repo/fuzz_codec.py", line 9, in TestOneInput
    codec.decode(data)
  File "/siegekit/scratch/repo/codec.py", line 5, in decode
    raise ValueError('bad')
==1== ERROR: libFuzzer: fuzz target exited
SUMMARY: libFuzzer: fuzz target exited
artifact_prefix='/out/crash-'; Test unit written to /out/crash-2deb1bb4344e
Base64: Qk9PTQ==
`
		res := ParseAtheris(strings.NewReader(out), ParseOptions{
			Plugin: "atheris", Family: "fuzz", MountPath: "/siegekit/scratch/repo",
			Target: Target{Dir: ".", Name: "fuzz_codec.py", Display: "fuzz_codec.py"},
		})
		if res.Problem != "" || len(res.Findings) != 1 {
			t.Fatalf("got findings=%d problem=%q: %+v", len(res.Findings), res.Problem, res)
		}
		f := res.Findings[0]
		if f.RuleID != "atheris-crash" || f.Severity != findings.High || f.Verdict != findings.Tool {
			t.Errorf("metadata: %+v", f)
		}
		if f.Location.URI != "codec.py" || f.Location.StartLine != 5 {
			t.Errorf("location = %+v, want codec.py:5", f.Location)
		}
		if strings.Contains(f.Message, "Qk9PTQ==") || strings.Contains(f.Message, "/siegekit/scratch") {
			t.Errorf("raw payload or container path leaked: %+v", f)
		}
	})

	t.Run("uninstrumented exit marks problem", func(t *testing.T) {
		out := `INFO: Using built-in libfuzzer
#2	INITED exec/s: 0 rss: 46Mb
ERROR: no interesting inputs were found. Is the code instrumented for coverage? Exiting.
`
		res := ParseAtheris(strings.NewReader(out), ParseOptions{
			Plugin: "atheris", Family: "fuzz", ExitCode: 1,
			Target: Target{Dir: ".", Name: "fuzz_codec.py", Display: "fuzz_codec.py"},
		})
		if res.Problem == "" || len(res.Findings) != 0 {
			t.Fatalf("want problem on uninstrumented failure, got %+v", res)
		}
	})

	t.Run("import error marks problem", func(t *testing.T) {
		out := `Traceback (most recent call last):
  File "/siegekit/scratch/repo/fuzz_codec.py", line 2, in <module>
    import missing_pkg
ModuleNotFoundError: No module named 'missing_pkg'
`
		res := ParseAtheris(strings.NewReader(out), ParseOptions{
			Plugin: "atheris", Family: "fuzz", ExitCode: 1,
			Target: Target{Dir: ".", Name: "fuzz_codec.py", Display: "fuzz_codec.py"},
		})
		if res.Problem == "" || len(res.Findings) != 0 {
			t.Fatalf("want problem on ModuleNotFoundError, got %+v", res)
		}
	})

	t.Run("clean done", func(t *testing.T) {
		out := `INFO: Using built-in libfuzzer
Done 412000 in 2 second(s)
`
		res := ParseAtheris(strings.NewReader(out), ParseOptions{
			Plugin: "atheris", Family: "fuzz",
			Target: Target{Dir: ".", Name: "fuzz_codec.py", Display: "fuzz_codec.py"},
		})
		if res.Problem != "" || len(res.Findings) != 0 {
			t.Fatalf("clean run: %+v", res)
		}
	})
}

func TestParseCargoFuzz(t *testing.T) {
	t.Run("panic crash", func(t *testing.T) {
		out := `    Finished release profile [optimized + debuginfo] target(s) in 4.2s
     Running /siegekit/scratch/cargo-target/x86_64-unknown-linux-gnu/release/fuzz_decode -artifact_prefix=/out/crash- -max_total_time=15
INFO: Seed: 42
thread '<unnamed>' panicked at /siegekit/scratch/repo/src/lib.rs:14:9:
seeded crash triggered
note: run with RUST_BACKTRACE=1 environment variable to display a backtrace
artifact_prefix='/out/crash-'; Test unit written to /out/crash-deadbeef
Base64: UEFOSUM=
`
		res := ParseCargoFuzz(strings.NewReader(out), ParseOptions{
			Plugin: "cargo-fuzz", Family: "fuzz", MountPath: "/siegekit/scratch/repo", ExitCode: 1,
			Target: Target{Dir: "fuzz", Name: "fuzz_decode", Display: "fuzz/fuzz_decode"},
		})
		if res.Problem != "" || len(res.Findings) != 1 {
			t.Fatalf("got findings=%d problem=%q: %+v", len(res.Findings), res.Problem, res)
		}
		f := res.Findings[0]
		if f.RuleID != "cargo-fuzz-crash" || f.Severity != findings.High || f.Verdict != findings.Tool {
			t.Errorf("metadata: %+v", f)
		}
		if f.Location.URI != "src/lib.rs" || f.Location.StartLine != 14 {
			t.Errorf("location = %+v, want src/lib.rs:14", f.Location)
		}
		if strings.Contains(f.Message, "UEFOSUM=") || strings.Contains(f.Message, "/siegekit/scratch") {
			t.Errorf("raw payload or container path leaked: %+v", f)
		}
	})

	t.Run("offline crate missing marks problem", func(t *testing.T) {
		out := `error: no matching package named serde_json found
location searched: /siegekit/files/cargo-fuzz/vendor
`
		res := ParseCargoFuzz(strings.NewReader(out), ParseOptions{
			Plugin: "cargo-fuzz", Family: "fuzz", ExitCode: 101,
			Target: Target{Dir: "fuzz", Name: "fuzz_decode", Display: "fuzz/fuzz_decode"},
		})
		if res.Problem == "" || len(res.Findings) != 0 {
			t.Fatalf("want problem, got %+v", res)
		}
	})

	t.Run("consecutive dots in filename allowed while parent traversal falls back", func(t *testing.T) {
		dots := ParseCargoFuzz(strings.NewReader("thread '<unnamed>' panicked at /siegekit/scratch/repo/src/li..00:9:5:\nboom\n"), ParseOptions{
			Plugin: "cargo-fuzz", Family: "fuzz", MountPath: "/siegekit/scratch/repo", ExitCode: 101,
			Target: Target{Dir: "fuzz", Name: "fuzz_decode", Display: "fuzz/fuzz_decode"},
		})
		if len(dots.Findings) != 1 || dots.Findings[0].Location.URI != "src/li..00" {
			t.Fatalf("got %+v, want Location.URI=src/li..00", dots)
		}
		trav := ParseCargoFuzz(strings.NewReader("thread '<unnamed>' panicked at /siegekit/scratch/repo/../../etc/passwd:9:5:\nboom\n"), ParseOptions{
			Plugin: "cargo-fuzz", Family: "fuzz", MountPath: "/siegekit/scratch/repo", ExitCode: 101,
			Target: Target{Dir: "fuzz", Name: "fuzz_decode", Display: "fuzz/fuzz_decode"},
		})
		if len(trav.Findings) != 1 || trav.Findings[0].Location.URI != "fuzz/fuzz_decode.rs" {
			t.Fatalf("got %+v, want fallback URI fuzz/fuzz_decode.rs", trav)
		}
	})
}

func hasTraversalURI(u string) bool {
	return u == "" || strings.HasPrefix(u, "/") || strings.Contains(u, `\`) || slices.Contains(strings.Split(u, "/"), "..")
}

func FuzzParseGoFuzz(f *testing.F) {
	f.Add("--- FAIL: FuzzX (0.01s)\n\t/siegekit/scratch/repo/a.go:5 +0x1\nFAIL\n")
	f.Add("--- FAIL: FuzzX (0.01s)\n\t/siegekit/scratch/repo/src/a..b.go:5 +0x1\nFAIL\n")
	f.Add("--- FAIL: FuzzX (0.01s)\n\t/siegekit/scratch/repo/../../etc/passwd.go:5 +0x1\nFAIL\n")
	f.Add("PASS\nok example.test 1.0s\n")
	f.Fuzz(func(t *testing.T, s string) {
		res := ParseGoFuzz(strings.NewReader(s), ParseOptions{
			Plugin: "go-fuzz", Family: "fuzz", MountPath: "/siegekit/scratch/repo",
			Target: Target{Dir: ".", Pkg: ".", Name: "FuzzX", Display: "a_test.go:FuzzX"},
		})
		if strings.Contains(res.Problem, "\r") {
			t.Errorf("CR in problem: %q", res.Problem)
		}
		for _, x := range res.Findings {
			if hasTraversalURI(x.Location.URI) {
				t.Errorf("traversal in URI: %q", x.Location.URI)
			}
		}
		_ = res.Summary
	})
}

func FuzzParseAtheris(f *testing.F) {
	f.Add("\n === Uncaught Python exception: ===\nValueError: x\n  File \"/siegekit/scratch/repo/a.py\", line 3, in f\n")
	f.Add("\n === Uncaught Python exception: ===\nValueError: x\n  File \"/siegekit/scratch/repo/src/a..b.py\", line 3, in f\n")
	f.Add("\n === Uncaught Python exception: ===\nValueError: x\n  File \"/siegekit/scratch/repo/../../etc/passwd.py\", line 3, in f\n")
	f.Add("Done 10 in 1 second(s)\n")
	f.Fuzz(func(t *testing.T, s string) {
		res := ParseAtheris(strings.NewReader(s), ParseOptions{
			Plugin: "atheris", Family: "fuzz", MountPath: "/siegekit/scratch/repo", ExitCode: 77,
			Target: Target{Dir: ".", Name: "f.py", Display: "f.py"},
		})
		for _, x := range res.Findings {
			if hasTraversalURI(x.Location.URI) {
				t.Errorf("traversal in URI: %q", x.Location.URI)
			}
		}
	})
}

func FuzzParseCargoFuzz(f *testing.F) {
	f.Add("thread '<unnamed>' panicked at /siegekit/scratch/repo/src/lib.rs:9:5:\nboom\n")
	f.Add("thread '<unnamed>' panicked at /siegekit/scratch/repo/src/li..00:9:5:\nboom\n")
	f.Add("thread '<unnamed>' panicked at /siegekit/scratch/repo/../../etc/passwd:9:5:\nboom\n")
	f.Add("Done 100 runs in 1 second(s)\n")
	f.Fuzz(func(t *testing.T, s string) {
		res := ParseCargoFuzz(strings.NewReader(s), ParseOptions{
			Plugin: "cargo-fuzz", Family: "fuzz", MountPath: "/siegekit/scratch/repo", ExitCode: 1,
			Target: Target{Dir: "fuzz", Name: "f", Display: "fuzz/f"},
		})
		for _, x := range res.Findings {
			if hasTraversalURI(x.Location.URI) {
				t.Errorf("traversal in URI: %q", x.Location.URI)
			}
		}
	})
}

func FuzzDiscoverGo(f *testing.F) {
	f.Add([]byte("package x\nimport \"testing\"\nfunc FuzzOne(f *testing.F) {}\n"))
	f.Add([]byte("not valid go"))
	f.Fuzz(func(t *testing.T, data []byte) {
		_ = goFuzzFuncsFromBytes("x_test.go", data)
	})
}
