package fuzz

import (
	"context"
	"slices"
	"testing"
)

func TestDiscoverRejectsLeadingDash(t *testing.T) {
	root := t.TempDir()

	// Cargo-fuzz: -evil TOML bin, -evil.rs default target, and -dir/Cargo.toml.
	writeFile(t, root, "fuzz/Cargo.toml", `[package]
name = "app-fuzz"
version = "0.0.0"

[package.metadata]
cargo-fuzz = true

[[bin]]
name = "-evil"

[[bin]]
name = "good_toml"
`, 0o644)
	writeFile(t, root, "fuzz_default/Cargo.toml", `[package]
name = "default-fuzz"
[package.metadata]
cargo-fuzz = true
`, 0o644)
	writeFile(t, root, "fuzz_default/fuzz_targets/-evil.rs", "#![no_main]\n", 0o644)
	writeFile(t, root, "fuzz_default/fuzz_targets/good_rs.rs", "#![no_main]\n", 0o644)
	writeFile(t, root, "-dir/Cargo.toml", `[package]
name = "evil-dir-fuzz"
[package.metadata]
cargo-fuzz = true
[[bin]]
name = "inside_dash_dir"
`, 0o644)

	cargoTargets, gaps, err := DiscoverCargoFuzz(context.Background(), root)
	if err != nil || len(gaps) != 0 {
		t.Fatalf("DiscoverCargoFuzz: targets=%+v gaps=%+v err=%v", cargoTargets, gaps, err)
	}
	wantCargo := []Target{
		{Dir: "fuzz", Name: "good_toml", Display: "fuzz/good_toml"},
		{Dir: "fuzz_default", Name: "good_rs", Display: "fuzz_default/good_rs"},
	}
	if !slices.Equal(cargoTargets, wantCargo) {
		t.Fatalf("DiscoverCargoFuzz got %+v, want %+v", cargoTargets, wantCargo)
	}

	// Atheris: -evil.py and -dir/good.py must be skipped.
	pyBody := "import atheris\natheris.Setup([], lambda d: None)\natheris.Fuzz()\n"
	writeFile(t, root, "-evil.py", pyBody, 0o644)
	writeFile(t, root, "sub/-evil.py", pyBody, 0o644)
	writeFile(t, root, "-pydir/good.py", pyBody, 0o644)
	writeFile(t, root, "good.py", pyBody, 0o644)

	atherisTargets, gaps, err := DiscoverAtheris(context.Background(), root)
	if err != nil || len(gaps) != 0 {
		t.Fatalf("DiscoverAtheris: targets=%+v gaps=%+v err=%v", atherisTargets, gaps, err)
	}
	wantAtheris := []Target{
		{Dir: ".", Name: "good.py", Display: "good.py"},
	}
	if !slices.Equal(atherisTargets, wantAtheris) {
		t.Fatalf("DiscoverAtheris got %+v, want %+v", atherisTargets, wantAtheris)
	}
}
