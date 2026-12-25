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
	"github.com/Gobbuwu/SiegeKit/internal/mobsf"
	"github.com/Gobbuwu/SiegeKit/internal/runner"
	"github.com/Gobbuwu/SiegeKit/internal/sandbox"
	"github.com/Gobbuwu/SiegeKit/plugins"
)

type mobileScan struct {
	only            []string
	skip            []string
	threshold       findings.Severity
	reportDir       string
	noSave          bool
	yes             bool
	noInstall       bool
	requireAll      bool
	requireComplete bool
	egress          sandbox.Egress
}

func hasMobileExt(p string) bool {
	return runner.IsMobileArchivePath(p)
}

func scanMobile(rawTarget string, o mobileScan, stdout, stderr io.Writer) int {
	fail := func(err error) int {
		fmt.Fprintf(stderr, "siegekit scan: %v\n", err)
		return exitInvalid
	}

	st, err := os.Lstat(rawTarget)
	if err != nil {
		return fail(err)
	}
	if st.Mode()&os.ModeSymlink != 0 {
		return fail(fmt.Errorf("mobile archive %q must not be a symbolic link", rawTarget))
	}
	if !st.Mode().IsRegular() {
		return fail(fmt.Errorf("mobile archive %q must be a regular file", rawTarget))
	}
	if st.Size() == 0 {
		return fail(fmt.Errorf("mobile archive %q is empty", rawTarget))
	}
	if st.Size() > runner.MaxMobileArchiveBytes {
		return fail(fmt.Errorf("mobile archive %q exceeds %d MiB limit", rawTarget, runner.MaxMobileArchiveBytes>>20))
	}
	abs, err := filepath.Abs(rawTarget)
	if err != nil {
		return fail(err)
	}

	// Refuse FairPlay-encrypted App Store .ipa archives before checking or
	// pulling container dependencies (ADR 0033, ADR 0116).
	if strings.EqualFold(filepath.Ext(abs), ".ipa") {
		if err := mobsf.CheckUnencryptedIPA(abs); err != nil {
			return fail(err)
		}
	}

	all, err := plugins.Builtin()
	if err != nil {
		return fail(err)
	}
	selected, _, err := runner.Select(all, nil, "mobile", o.only, o.skip)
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
	run, err := runner.RunMobile(ctx, ex, selected, runner.MobileOptions{
		Version:     version,
		Target:      abs,
		AppPath:     abs,
		DataRoot:    roots.Data,
		FilesRoot:   roots.Files,
		Unavailable: unavailable,
		Notes:       notes,
		Environment: env,
	})
	if errors.Is(err, context.Canceled) {
		return fail(errors.New("interrupted; no report written"))
	}
	if err != nil {
		return fail(err)
	}

	return finish(run, o.reportDir, o.noSave, mobileStoreName(abs), o.threshold, o.requireAll, o.requireComplete, stdout, stderr)
}

func mobileStoreName(absPath string) string {
	base := strings.Map(func(r rune) rune {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' || r == '.' {
			return r
		}
		return '-'
	}, filepath.Base(absPath))
	if base == "" {
		return "mobile"
	}
	return "mobile-" + base
}
