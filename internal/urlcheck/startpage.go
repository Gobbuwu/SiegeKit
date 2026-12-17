package urlcheck

import (
	"context"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/Gobbuwu/SiegeKit/internal/coderoutes"
	"github.com/Gobbuwu/SiegeKit/internal/egress"
	"github.com/Gobbuwu/SiegeKit/internal/errkind"
	"github.com/Gobbuwu/SiegeKit/internal/findings"
	"github.com/Gobbuwu/SiegeKit/internal/manifest"
	"github.com/Gobbuwu/SiegeKit/internal/publicmaps"
	"github.com/Gobbuwu/SiegeKit/internal/ratelimit"
	"github.com/Gobbuwu/SiegeKit/internal/report"
	"github.com/Gobbuwu/SiegeKit/internal/runner"
	"github.com/Gobbuwu/SiegeKit/internal/sandbox"
	"github.com/Gobbuwu/SiegeKit/internal/served"
)

// The checks that read the start page and the files it links, fetched once
// under one watch (ADR 0032, ADR 0071): served-secrets, backend-live,
// storage-write and public-maps.

// collected is the start page and the files it links.
type collected struct {
	work, files string
	res         served.Result
	tally       errkind.Tally // the fetch's requests
	err         error
	// block is set when the host stopped serving the app while the files
	// were fetched (ADR 0071): every check that reads them is stopped.
	block *egress.Block
}

// startPage fetches the start page and its files the first time a check
// needs them. It returns ErrInterrupted when the fetch was interrupted.
func (s *Scan) startPage(ctx context.Context) (*collected, error) {
	s.used = StartPage
	if s.col == nil {
		w := s.Watch.Begin(ctx)
		if b := w.Block(); b != nil {
			s.col = &collected{err: &egress.BlockedError{Block: b}, block: b}
		} else {
			cfg := s.config()
			cfg.ReadOnly, cfg.Watch = true, w
			s.col = s.collect(ctx, cfg)
			s.col.block = w.End(ctx)
		}
		if ctx.Err() != nil {
			return nil, ErrInterrupted
		}
	}
	return s.col, nil
}

// chargeStartPage returns the start-page fetch's tally the first time a
// check that ran asks, and none after: the fetches count once, in the row
// of the first check in run order that used them.
func (s *Scan) chargeStartPage() errkind.Tally {
	if s.charged {
		return errkind.Tally{}
	}
	s.charged = true
	return s.col.tally
}

// collect fetches the served files into a private directory. cfg allows
// only GET and HEAD.
func (s *Scan) collect(ctx context.Context, cfg egress.Config) *collected {
	c := &collected{}
	if c.work, c.err = sandbox.MkdirTemp("", "siegekit-served-"); c.err != nil {
		return c
	}
	// The tool runs as another user when SiegeKit runs as root (ADR 0021),
	// so the directory it reads must be readable by others.
	c.files = filepath.Join(c.work, "files")
	if c.err = os.Mkdir(c.files, 0o700); c.err != nil {
		return c
	}
	if c.err = os.Chmod(c.files, 0o755); c.err != nil { // #nosec G302 -- read by the tool's user; the parent is private
		return c
	}
	sess := s.sharedSession(cfg)
	c.res, c.err = s.Collect(ctx, sess, s.Limits.Rate, c.files, s.namedPages())
	c.tally = sess.Tally()
	return c
}

// namedPages are the form pages the person named, read with the start
// page (ADR 0088): --login-page, --reset-page, --signup-page and
// unauthenticated --code-page.
func (s *Scan) namedPages() []string {
	var out []string
	if s.Login != nil && s.Login.Page {
		out = append(out, s.Login.URL)
	}
	for _, p := range ratelimit.Pages {
		if e := s.Pages[p]; e != nil && e.Form && (p != ratelimit.Code || len(s.CodeSession) == 0 && len(e.Session) == 0) {
			out = append(out, e.URL)
		}
	}
	return out
}

func (c *collected) cleanup() {
	if c != nil && c.work != "" {
		os.RemoveAll(c.work) // #nosec G104 -- best effort: a temporary copy of the served files
	}
}

// appFiles returns the fetched files by name, read once for every check
// that reads the app's scripts.
func (s *Scan) appFiles() (map[string][]byte, error) {
	if !s.filesRead {
		s.filesRead = true
		s.files = map[string][]byte{}
		for _, f := range s.col.res.Files {
			b, err := os.ReadFile(filepath.Join(s.col.files, f.Name)) // #nosec G304 -- names chosen by served.Collect in SiegeKit's own directory
			if err != nil {
				s.files, s.filesErr = nil, err
				break
			}
			s.files[f.Name] = b
		}
	}
	return s.files, s.filesErr
}

var servedCheck = &Check{
	ID: served.ID, Name: served.Name, Family: served.Family, Watch: StartPage, Tool: servedTool,
	NotTested:   "The served-secrets check scans for keys only the start page, the pages named by --login-page, --reset-page, --signup-page and unauthenticated --code-page, up to 20 same-origin pages these link (not those whose path names an action, such as /logout or /signup), and the same-origin scripts, styles, JSON files and source maps all of them link (at most 200 requests, 10 MiB each), with Gitleaks' rules: scripts loaded later by other scripts, pages reached only through JavaScript or a form, files on other origins such as CDNs, inline source maps and files behind a login are not scanned.",
	unavailable: func(_ context.Context, s *Scan) (report.Unavailable, bool) { return s.platform() },
	plan: func(s *Scan, w io.Writer) {
		fmt.Fprintf(w, "  %-20s %s %s: GET the start page, the pages named by flags, up to %d same-origin pages they link, and the same-origin scripts, styles, JSON files and source maps of these pages (at most %d requests), then scan them for secrets\n",
			served.ID, s.Gitleaks.Tool.Name, s.Gitleaks.Tool.Version, served.MaxPages, served.MaxRequests)
	},
	finish: func(s *Scan) *report.Finish {
		return report.NewFinish(served.ID, served.Family, s.Gitleaks.Tool.Name, s.Gitleaks.Tool.Version)
	},
	run: func(ctx context.Context, s *Scan, f *report.Finish, w io.Writer) (*report.Finish, []findings.Finding, error) {
		col, err := s.startPage(ctx)
		if err != nil {
			return nil, nil, err
		}
		fmt.Fprintf(w, "%s: scanning the start page, the pages it links and their files.\n", served.ID)
		s.chargeStartPage() // runServed counts the fetches
		f, fs := runServed(ctx, s.Executor, s.Gitleaks, s.Target.String(), col, s.FilesRoot, s.Version, f)
		if col.block != nil {
			fs = runner.HostBlocked(f, col.block, fs)
		}
		if ctx.Err() != nil {
			return nil, nil, ErrInterrupted
		}
		return f, fs, nil
	},
}

// servedTool is the plugin that reads the served files (ADR 0032).
const servedTool = "gitleaks"

// runServed runs Gitleaks over the fetched files like a source directory,
// then places the findings at the URLs the files came from (ADR 0032).
func runServed(ctx context.Context, ex runner.Executor, gl *manifest.Manifest, start string, c *collected, filesRoot, version string, f *report.Finish) (*report.Finish, []findings.Finding) {
	input := "the start page " + start + ", the pages it links and their files"
	f.SetInput(input)
	f.AddTally(c.tally)
	f.AddGaps(c.res.Gaps...)
	if c.err != nil {
		if !egress.IsBlocked(c.err) || c.block == nil {
			// A block is the caller's fact, added once by HostBlocked
			// (ADR 0075).
			f.Fail("", c.err.Error())
		}
		return f, nil
	}
	f.SetResult(c.res.Summary())
	run, err := runner.Run(ctx, ex, []*manifest.Manifest{gl}, runner.Options{Version: version, TargetDir: c.files, WorkDir: c.work, FilesRoot: filesRoot})
	if err != nil {
		f.Fail("", err.Error())
		return f, nil
	}
	// Gitleaks' finish whole, a run cut short included: only what names
	// this check is its own (ADR 0075).
	out, ok := run.Plugins[0].Reopen()
	if !ok { // runner.Run's lines always hold their facts; said, not a panic
		f.Fail("", "SiegeKit bug: the gitleaks run's line has no facts")
		return f, nil
	}
	out.Rename(served.ID, served.Family)
	// SiegeKit's own URL checks stay not-proven when no gap is named:
	// served-secrets cannot see scripts loaded later (ADR 0087 decision 4).
	out.Unproven()
	out.MapGaps(func(p string) (string, bool) { return served.GapPath(p, start, c.res) })
	out.SetInput(input)
	out.SetResult(c.res.Summary())
	out.AddTally(c.tally)
	out.AddGaps(c.res.Gaps...)
	fs := served.Findings(run.Findings, c.res)
	out.Keep(len(fs))
	return out, fs
}

var mapsCheck = &Check{
	ID: publicmaps.ID, Name: publicmaps.Name, Family: publicmaps.Family, Watch: StartPage,
	NotTested:   "The public-maps check looks for an API spec only at 11 common paths (a spec elsewhere, Swagger UI mounted elsewhere than /api-docs and GraphQL schemas are not found) and for the source maps of the files the start page and the pages served-secrets reads link.",
	unavailable: func(_ context.Context, s *Scan) (report.Unavailable, bool) { return s.platform() },
	plan: func(s *Scan, w io.Writer) {
		fmt.Fprintf(w, "  %-20s siegekit %s: GET %d paths where API specs are often served, and the source maps of the scripts and styles of the start page and its linked pages; report each one served\n",
			publicmaps.ID, s.Version, len(publicmaps.Paths()))
	},
	run: func(ctx context.Context, s *Scan, f *report.Finish, w io.Writer) (*report.Finish, []findings.Finding, error) {
		col, err := s.startPage(ctx)
		if err != nil {
			return nil, nil, err
		}
		fmt.Fprintf(w, "%s: looking for served API specs and source maps.\n", publicmaps.ID)
		p, err := s.ProbeSpecs(ctx)()
		if ctx.Err() != nil {
			return nil, nil, ErrInterrupted
		}
		f.SetInput(fmt.Sprintf("%d spec path(s) on %s, and the source maps of the files the start page %s and its linked pages link", len(publicmaps.Paths()), s.Target.Origin(), s.Target))
		f.AddTally(s.probeTally)
		p.Note(f)
		// A script or style not fetched may name a source map (ADR 0087).
		f.AddGaps(col.res.Gaps...)
		f.AddTally(s.chargeStartPage())
		var fs []findings.Finding
		switch {
		case s.probeBlock != nil:
			runner.HostBlocked(f, s.probeBlock, nil)
		case col.block != nil:
			runner.HostBlocked(f, col.block, nil)
		case err != nil:
			f.Fail("", err.Error())
		case col.err != nil:
			f.Fail("", "source maps not checked: "+col.err.Error())
		default:
			fs = publicmaps.Findings(p, col.res)
			f.SetResult(publicmaps.Summary(p, col.res))
			f.Ran(len(fs))
		}
		return f, fs, nil
	},
}

// ProbeSpecs returns the function that probes the spec paths once, for the
// checks that use a spec and for public-maps (ADR 0046). A host that stops
// serving the app during the probe ends it with a block (ProbeBlock).
func (s *Scan) ProbeSpecs(ctx context.Context) func() (publicmaps.Probe, error) {
	return func() (publicmaps.Probe, error) {
		if s.probe == nil {
			w := s.Watch.Begin(ctx)
			p, err := publicmaps.Probe{}, error(nil)
			if s.probeBlock = w.Block(); s.probeBlock == nil {
				cfg := s.config()
				cfg.ReadOnly, cfg.Watch = true, w
				sess := egress.NewSession(cfg, egress.Hooks{Send: s.SpecSend})
				p, err = publicmaps.ProbeSpecs(ctx, sess, s.Limits.Rate)
				s.probeTally = sess.Tally()
				s.probeBlock = w.End(ctx)
			}
			if s.probeBlock != nil {
				p, err = publicmaps.Probe{}, &egress.BlockedError{Block: s.probeBlock}
			}
			s.probe, s.probeErr = &p, err
		}
		return *s.probe, s.probeErr
	}
}

// ProbeBlock is the block that ended the spec probe, or nil.
func (s *Scan) ProbeBlock() *egress.Block { return s.probeBlock }

// MaxSeedURLs caps how many same-origin GET URLs from the start page and its
// scripts are passed to ZAP plugins (ADR 0104). Excess URLs are reported as
// GapOverLimit gaps on each ZAP plugin.
const MaxSeedURLs = 200

// SeedURLs returns the same-origin GET URLs extracted during Run when
// WantSeedURLs was set, and any gaps for URLs past MaxSeedURLs.
func (s *Scan) SeedURLs() ([]string, []report.Gap) {
	return slices.Clone(s.seedURLs), slices.Clone(s.seedGaps)
}

func (s *Scan) buildSeedURLs(ctx context.Context) error {
	if s.col == nil {
		if _, err := s.startPage(ctx); err != nil {
			return err
		}
	}
	if s.col == nil || s.col.block != nil || s.col.err != nil {
		return nil
	}
	readFile := func(name string) ([]byte, error) {
		if s.filesRead && s.files != nil {
			if b, ok := s.files[name]; ok {
				return b, nil
			}
		}
		return os.ReadFile(filepath.Join(s.col.files, name)) // #nosec G304 -- names chosen by served.Collect in SiegeKit's own directory
	}
	origin := s.Target.Origin()
	targetURL := s.Target.String()
	var paths []string
	addRaw := func(raw string) {
		if p, ok := coderoutes.CleanSeedPath(raw, origin); ok {
			paths = append(paths, p)
		}
	}
	for _, f := range s.col.res.Files {
		switch f.Kind {
		case served.Page:
			addRaw(f.URL)
			body, err := readFile(f.Name)
			if err != nil {
				s.seedGaps = append(s.seedGaps, report.URLGap(report.GapNotParsed, seedFileGapPath(f.URL), "served file could not be read for routes: "+err.Error()))
				continue
			}
			base, err := url.Parse(f.URL)
			if err != nil || base.Scheme == "" {
				base = nil
			}
			links, _ := served.Links(body)
			for _, lk := range links {
				if lk.Kind != served.Page {
					continue
				}
				ref := lk.Ref
				if base != nil {
					if u, err := base.Parse(ref); err == nil {
						ref = u.String()
					}
				}
				addRaw(ref)
			}
			for _, inl := range served.InlineScripts(body) {
				paths = append(paths, coderoutes.ScriptPaths(inl, origin)...)
			}
		case served.Script:
			body, err := readFile(f.Name)
			if err != nil {
				s.seedGaps = append(s.seedGaps, report.URLGap(report.GapNotParsed, seedFileGapPath(f.URL), "served file could not be read for routes: "+err.Error()))
				continue
			}
			paths = append(paths, coderoutes.ScriptPaths(body, origin)...)
		}
	}
	deduped := coderoutes.DedupeSeedPaths(paths)
	filtered := make([]string, 0, len(deduped))
	for _, p := range deduped {
		if origin+p == targetURL {
			continue
		}
		filtered = append(filtered, p)
	}
	if len(filtered) > MaxSeedURLs {
		for _, p := range filtered[MaxSeedURLs:] {
			s.seedGaps = append(s.seedGaps, report.URLGap(report.GapOverLimit, p, fmt.Sprintf("GET not sent to ZAP: over the %d-URL limit on extracted routes", MaxSeedURLs)))
		}
		filtered = filtered[:MaxSeedURLs]
	}
	if len(filtered) == 0 {
		return nil
	}
	s.seedURLs = make([]string, len(filtered))
	for i, p := range filtered {
		s.seedURLs[i] = origin + p
	}
	return nil
}

func seedFileGapPath(raw string) string {
	if u, err := url.Parse(raw); err == nil && u.EscapedPath() != "" {
		return u.EscapedPath()
	}
	if strings.HasPrefix(raw, "/") {
		return raw
	}
	return "/"
}
