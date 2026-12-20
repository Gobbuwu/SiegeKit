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
	"slices"
	"strings"
	"syscall"

	"github.com/Gobbuwu/SiegeKit/internal/deps"
	"github.com/Gobbuwu/SiegeKit/internal/findings"
	"github.com/Gobbuwu/SiegeKit/internal/manifest"
	"github.com/Gobbuwu/SiegeKit/internal/runner"
	"github.com/Gobbuwu/SiegeKit/internal/sandbox"
	"github.com/Gobbuwu/SiegeKit/plugins"
)

type imageScan struct {
	only            []string
	skip            []string
	threshold       findings.Severity
	reportDir       string
	noSave          bool
	doUpdate        bool
	yes             bool
	noInstall       bool
	requireAll      bool
	requireComplete bool
	egress          sandbox.Egress
}

func scanImage(rawTarget string, o imageScan, stdout, stderr io.Writer) int {
	fail := func(err error) int {
		fmt.Fprintf(stderr, "siegekit scan: %v\n", err)
		return exitInvalid
	}

	var isTarFile bool
	var archivePath string
	var targetLabel string
	hasTarSuffix := strings.HasSuffix(strings.ToLower(rawTarget), ".tar")
	st, statErr := os.Stat(rawTarget)
	switch {
	case statErr == nil:
		if st.IsDir() {
			return fail(fmt.Errorf("%q is a directory; give a container image reference or .tar archive", rawTarget))
		}
		abs, err := filepath.Abs(rawTarget)
		if err != nil {
			return fail(err)
		}
		isTarFile = true
		archivePath = abs
		targetLabel = "image " + abs
	case hasTarSuffix || !errors.Is(statErr, os.ErrNotExist):
		return fail(statErr)
	default:
		if err := sandbox.CheckImageRef(rawTarget); err != nil {
			return fail(err)
		}
		targetLabel = "image " + rawTarget
	}

	all, err := plugins.Builtin()
	if err != nil {
		return fail(err)
	}
	selected, _, err := runner.Select(all, nil, "image", o.only, o.skip)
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
	ex, unavailable, fetched, notes, err := prepare(ctx, selected, roots, consent{yes: o.yes, none: o.noInstall, in: in}, stdout)
	if err != nil {
		return fail(err)
	}
	if o.doUpdate && ex != nil {
		if err := refreshSelectedData(ctx, ex, selected, unavailable, fetched, roots.Data, o.egress, stdout); err != nil {
			return fail(err)
		}
	}

	if !isTarFile && ex != nil {
		hasRunnable := slices.ContainsFunc(selected, func(m *manifest.Manifest) bool {
			_, ok := unavailable[m.ID]
			return !ok
		})
		if hasRunnable {
			present, err := ex.HasAnyImage(ctx, rawTarget)
			if err != nil {
				return fail(err)
			}
			if !present {
				switch {
				case o.yes:
					fmt.Fprintf(stdout, "Pulling target image %s...\n", rawTarget)
					if err := ex.PullRef(ctx, rawTarget); err != nil {
						return fail(err)
					}
				case o.noInstall:
					return fail(fmt.Errorf("target image %q is not present locally (--no-install)", rawTarget))
				case !stdinIsTerminal():
					return fail(fmt.Errorf("target image %q is not present locally (no terminal to ask; pull it first or pass --yes)", rawTarget))
				default:
					fmt.Fprintf(stdout, "Target image %s is not present locally. Pull it now? [y/N]: ", rawTarget)
					line, rerr := in.ReadString('\n')
					if rerr != nil && len(strings.TrimSpace(line)) == 0 {
						return fail(fmt.Errorf("read confirmation: %w", rerr))
					}
					ans := strings.ToLower(strings.TrimSpace(line))
					if ans != "y" && ans != "yes" {
						return fail(fmt.Errorf("target image %q was not pulled", rawTarget))
					}
					fmt.Fprintf(stdout, "Pulling target image %s...\n", rawTarget)
					if err := ex.PullRef(ctx, rawTarget); err != nil {
						return fail(err)
					}
				}
			}
			saveDir, err := sandbox.MkdirTemp("", "siegekit-imgsave-")
			if err != nil {
				return fail(err)
			}
			defer func() { _ = os.RemoveAll(saveDir) }()
			archivePath = filepath.Join(saveDir, "target.tar")
			if err := ex.SaveImage(ctx, rawTarget, archivePath); err != nil {
				return fail(err)
			}
		}
	}

	env := runner.Environment(ctx, ex)
	fmt.Fprintf(stdout, "Environment: %s\n", env)
	fmt.Fprintf(stdout, "Scanning %s with %d check(s).\n", targetLabel, len(selected))
	run, err := runner.RunImage(ctx, ex, selected, runner.ImageOptions{
		Version:     version,
		Target:      targetLabel,
		ArchivePath: archivePath,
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

	return finish(run, o.reportDir, o.noSave, imageStoreName(rawTarget, isTarFile), o.threshold, o.requireAll, o.requireComplete, stdout, stderr)
}

func imageStoreName(rawTarget string, isTarFile bool) string {
	if isTarFile {
		return "image-" + filepath.Base(rawTarget)
	}
	base := rawTarget
	if i := strings.LastIndex(base, "/"); i >= 0 {
		base = base[i+1:]
	}
	base = strings.Map(func(r rune) rune {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' || r == '.' {
			return r
		}
		return '-'
	}, base)
	if base == "" {
		return "image"
	}
	return "image-" + base
}
