package main

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/Gobbuwu/SiegeKit/internal/deps"
	"github.com/Gobbuwu/SiegeKit/internal/findings"
	"github.com/Gobbuwu/SiegeKit/internal/hashcat"
	"github.com/Gobbuwu/SiegeKit/internal/runner"
	"github.com/Gobbuwu/SiegeKit/internal/sandbox"
	"github.com/Gobbuwu/SiegeKit/plugins"
)

type hashfileScan struct {
	only            []string
	skip            []string
	threshold       findings.Severity
	reportDir       string
	noSave          bool
	yes             bool
	noInstall       bool
	requireAll      bool
	requireComplete bool
	hashMode        int
	explicitMode    bool
	egress          sandbox.Egress
}

func scanHashfile(rawTarget string, o hashfileScan, stdout, stderr io.Writer) int {
	fail := func(err error) int {
		fmt.Fprintf(stderr, "siegekit scan: %v\n", err)
		return exitInvalid
	}

	st, err := os.Lstat(rawTarget)
	if err != nil {
		return fail(err)
	}
	if st.Mode()&os.ModeSymlink != 0 {
		return fail(fmt.Errorf("hashfile %q must not be a symbolic link", rawTarget))
	}
	if !st.Mode().IsRegular() {
		return fail(fmt.Errorf("hashfile %q must be a regular file", rawTarget))
	}
	if st.Size() == 0 {
		return fail(fmt.Errorf("hashfile %q is empty", rawTarget))
	}
	if st.Size() > hashcat.MaxInputBytes {
		return fail(fmt.Errorf("hashfile %q exceeds %d MiB limit", rawTarget, hashcat.MaxInputBytes>>20))
	}
	abs, err := filepath.Abs(rawTarget)
	if err != nil {
		return fail(err)
	}

	// Validate hashes before checking or pulling container dependencies (ADR 0117).
	if _, err := hashcat.ReadInputFile(abs, hashcat.ParseInputOptions{
		ExplicitMode: o.explicitMode,
		Mode:         o.hashMode,
	}); err != nil {
		return fail(err)
	}

	all, err := plugins.Builtin()
	if err != nil {
		return fail(err)
	}
	selected, _, err := runner.Select(all, nil, "hashfile", o.only, o.skip)
	if err != nil {
		return fail(err)
	}

	var roots deps.Roots
	dir, dirErr := dataDir()
	if dirErr == nil {
		roots = rootsIn(dir)
	} else if !o.noSave {
		return fail(fmt.Errorf("%w (or use --no-save)", dirErr))
	}
	roots.Egress = o.egress

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	in := bufio.NewReader(stdin)
	ex, unavailable, _, notes, err := prepare(ctx, selected, roots, consent{yes: o.yes, none: o.noInstall, in: in}, stdout)
	if err != nil {
		return fail(err)
	}

	env := runner.Environment(ctx, ex)
	fmt.Fprintf(stdout, "Environment: %s\n", env)
	fmt.Fprintf(stdout, "Scanning %s with %d check(s).\n", abs, len(selected))
	run, err := runner.RunHashfile(ctx, ex, selected, runner.HashfileOptions{
		Version:      version,
		Target:       abs,
		HashPath:     abs,
		HashMode:     o.hashMode,
		ExplicitMode: o.explicitMode,
		FilesRoot:    roots.Files,
		Unavailable:  unavailable,
		Notes:        notes,
		Environment:  env,
	})
	if errors.Is(err, context.Canceled) {
		return fail(errors.New("interrupted; no report written"))
	}
	if err != nil {
		return fail(err)
	}

	return finish(run, o.reportDir, o.noSave, hashfileStoreName(abs), o.threshold, o.requireAll, o.requireComplete, stdout, stderr)
}

func hashfileStoreName(absPath string) string {
	base := strings.Map(func(r rune) rune {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' || r == '.' {
			return r
		}
		return '-'
	}, filepath.Base(absPath))
	if base == "" {
		return "hashfile"
	}
	return "hashfile-" + base
}
