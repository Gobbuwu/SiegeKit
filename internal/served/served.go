// Package served fetches the files a web app serves, for the secrets check
// of ADR 0010 and ADR 0032: the start page, the pages the person names and
// up to MaxPages same-origin pages they link (ADR 0088), and the
// same-origin scripts, styles, JSON files and source maps those pages
// link. Gitleaks then reads them like a source directory.
package served

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"mime"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"strings"
	"time"

	"github.com/Gobbuwu/SiegeKit/internal/authz"
	"github.com/Gobbuwu/SiegeKit/internal/egress"
	"github.com/Gobbuwu/SiegeKit/internal/errkind"
	"github.com/Gobbuwu/SiegeKit/internal/findings"
	"github.com/Gobbuwu/SiegeKit/internal/report"
	"github.com/Gobbuwu/SiegeKit/internal/target"
)

// ID, Name and Family describe the check in plans and reports.
const (
	ID     = "served-secrets"
	Name   = "Secrets in served files"
	Family = "secrets"
)

// Limits of ADR 0032 (owner decision 2026-11-20): at most 200 GET requests
// sent, redirects included, and at most 10 MiB per answer. At most
// MaxPages linked pages are read, breadth first, besides the start page
// and the pages the person names (ADR 0088, owner pick 2026-11-25).
const (
	MaxRequests  = 200
	MaxFileSize  = 10 << 20
	MaxPages     = 20
	maxRedirects = 5
)

// Kind is what a fetched file is.
type Kind string

// The kinds of fetched files.
const (
	Page      Kind = "page"
	Script    Kind = "script"
	Style     Kind = "style"
	JSON      Kind = "JSON"
	SourceMap Kind = "source map"
)

var ext = map[Kind]string{Page: ".html", Script: ".js", Style: ".css", JSON: ".json", SourceMap: ".map"}

// File is one fetched file.
type File struct {
	Name string // file name in the scanned directory
	URL  string // origin and path, without the query
	Kind Kind
	// Map is true for a source map whose content is one (IsSourceMap).
	Map bool
	// Size is the file's length; it was answered with 200, as every
	// fetched file was. Its findings carry both, so a stopped run drops
	// them when they match a block page (F2, ADR 0071).
	Size int64
}

// Result is what Collect fetched and left out.
type Result struct {
	Files       []File
	OtherOrigin int // links to another origin, not fetched (ADR 0005)
	BadPath     int // links whose path does not start with a single /, not fetched (ADR 0042)
	Failed      int // answered with a status other than 200, did not answer, or redirected elsewhere
	TooLarge    int // answers larger than MaxFileSize
	OverLimit   int // links not fetched because MaxRequests was reached
	TooLong     int // links longer than maxRef characters, not followed
	// Page links not read (ADR 0088): Action names an action in its path
	// or query (ADR 0048), by design; NotHTML was answered with something
	// other than HTML; OverPages was over the MaxPages cap (a gap).
	Action, NotHTML, OverPages int
	// Probed counts the "<file>.map" GETs sent for scripts and styles
	// that name no source map (ADR 0046); NotMap those whose answer was
	// not a source map, which are left out.
	Probed, NotMap int
	// Gaps names each file the fetch left out for one of its caps (ADR
	// 0087), by its URL path with no query: over MaxRequests, larger than
	// MaxFileSize, or linked with a reference too long to follow. Every
	// check that reads the fetched files lists them.
	Gaps []report.Gap
}

// Summary says what was scanned in one line, for reports.
func (r Result) Summary() string {
	n := map[Kind]int{}
	for _, f := range r.Files {
		n[f.Kind]++
	}
	var parts []string
	for _, k := range []Kind{Page, Script, Style, JSON, SourceMap} {
		if n[k] > 0 {
			parts = append(parts, fmt.Sprintf("%d %s", n[k], plural(k, n[k])))
		}
	}
	s := fmt.Sprintf("scanned %d file(s): %s", len(r.Files), strings.Join(parts, ", "))
	var left []string
	for _, x := range []struct {
		n    int
		what string
	}{
		{r.OtherOrigin, "on another origin"},
		{r.BadPath, "with a path that does not start with a single /"},
		{r.Failed, "not answered with 200"},
		{r.TooLarge, "larger than 10 MiB"},
		{r.OverLimit, fmt.Sprintf("over the %d-request limit", MaxRequests)},
		{r.TooLong, fmt.Sprintf("linked with a reference over %d characters", maxRef)},
		{r.OverPages, fmt.Sprintf("linked page(s) over the %d-page limit", MaxPages)},
		{r.Action, "linked page(s) whose path or query names an action (ADR 0048)"},
		{r.NotHTML, "linked page(s) not answered with HTML"},
	} {
		if x.n > 0 {
			left = append(left, fmt.Sprintf("%d %s", x.n, x.what))
		}
	}
	if len(left) > 0 {
		s += "; not scanned: " + strings.Join(left, ", ")
	}
	if r.Probed > 0 {
		s += fmt.Sprintf("; tried <file>.map for %d file(s) naming no source map, %d not one", r.Probed, r.NotMap)
	}
	return s
}

func plural(k Kind, n int) string {
	if n == 1 || k == JSON {
		return string(k)
	}
	return string(k) + "s"
}

type collector struct {
	ctx      context.Context
	sess     *egress.Session
	interval time.Duration
	dir      string
	sent     int // requests sent, answered or not: at most MaxRequests
	res      Result
	seen     map[string]bool
	// pages holds the path, with no query, of each page queued or read:
	// a page is read once, whatever its query (ADR 0088).
	pages   map[string]bool
	actions map[string]bool // page links (path and query) that name an action
	linked  int             // linked pages queued, at most MaxPages
}

var (
	errLimit  = errors.New("request limit reached")
	errAction = errors.New("redirected to a path that names an action")
)

// Collect fetches the start page of the session's target, the named pages
// (absolute URLs on the target's origin, such as --login-page), up to
// MaxPages same-origin pages these pages link, breadth first, and the
// files all of them link, into dir, which must exist, with GET requests
// only, at most rate per second. A named page is read even when its path
// names an action (ADR 0088). It fails only when the start page cannot be
// fetched or a file cannot be written.
func Collect(ctx context.Context, sess *egress.Session, rate float64, dir string, named []string) (Result, error) {
	cfg := sess.Config()
	c := &collector{ctx: ctx, sess: sess, dir: dir, seen: map[string]bool{}, pages: map[string]bool{}, actions: map[string]bool{}}
	if rate > 0 {
		c.interval = time.Duration(float64(time.Second) / rate)
	}
	start, err := url.Parse(cfg.Target.Origin() + cfg.Target.Path)
	if err != nil {
		return c.res, err
	}
	a, page, _, err := c.get(start, false)
	switch {
	case ctx.Err() != nil:
		return c.res, ctx.Err()
	case err != nil:
		return c.res, fmt.Errorf("the start page could not be fetched: %w", err)
	case a.Status != http.StatusOK:
		return c.res, fmt.Errorf("the start page answered %d, not 200", a.Status)
	}
	if err := c.save(page, Page, a.Body); err != nil {
		return c.res, err
	}
	type item struct {
		u     *url.URL
		kind  Kind
		probe bool // a guessed "<file>.map", kept only if it is a source map
	}
	var queue []item
	// queuePage queues a page not read yet, once whatever its query.
	queuePage := func(u *url.URL) {
		c.claimPage(u)
		c.seen[requestPath(u)] = true
		queue = append(queue, item{u, Page, false})
	}
	add := func(base *url.URL, ref string, kind Kind, probe bool) {
		if len(ref) > maxRef {
			if !probe {
				c.longRef(base, ref[:maxRef], kind)
			}
			return
		}
		u, ok := c.resolve(base, ref, kind)
		if !ok {
			return
		}
		if kind == Page {
			// A linked page (ADR 0088): read once whatever its query,
			// never when it names an action, and at most MaxPages.
			switch {
			case c.pages[u.EscapedPath()]:
			case authz.ActionReason(requestPath(u)) != "":
				// The path stays readable through a link without the
				// action.
				c.action(u)
			case c.linked == MaxPages:
				c.claimPage(u) // counted once
				c.res.OverPages++
				c.gap(report.GapOverLimit, u, fmt.Sprintf("a linked page, not read: over the %d-page limit", MaxPages))
			default:
				c.linked++
				queuePage(u)
			}
			return
		}
		key := requestPath(u)
		if !c.seen[key] {
			c.seen[key] = true
			queue = append(queue, item{u, kind, probe})
			if probe {
				c.res.Probed++
			}
		}
	}
	c.seen[requestPath(page)] = true
	c.claimPage(page)
	// The pages the person named come first, outside the cap and the
	// action words: they are the pages they asked SiegeKit to test.
	for _, n := range named {
		u, err := url.Parse(n)
		if err != nil || !c.sameOrigin(u) || c.pages[u.EscapedPath()] {
			continue
		}
		u.Fragment, u.RawFragment = "", ""
		queuePage(u)
	}
	links := func(base *url.URL, body []byte) {
		ls, long := Links(body)
		for _, l := range long {
			c.longRef(base, l.Ref, l.Kind)
		}
		for _, l := range ls {
			add(base, l.Ref, l.Kind, false)
		}
	}
	links(page, a.Body)
	for i := 0; i < len(queue); i++ {
		it := queue[i]
		a, u, o, err := c.get(it.u, it.kind == Page)
		// The answer is decided once, by errkind.OutcomeOf (ADR 0076);
		// a status is read only from a request it found answered.
		switch {
		case ctx.Err() != nil:
			return c.res, ctx.Err()
		case errors.Is(err, errLimit):
			c.res.OverLimit += len(queue) - i
			over := fmt.Sprintf("over the %d-request limit", MaxRequests)
			for _, left := range queue[i:] {
				what := "not fetched: " + over
				if left.probe {
					what = "a guessed source map, not tried: " + over
				}
				c.gap(report.GapOverLimit, left.u, what)
			}
			return c.res, nil
		case errors.Is(err, errAction):
			// A linked page redirected to an action (ADR 0048): not read.
			c.action(u)
			continue
		case egress.IsBlocked(err):
			// The host stopped serving the app: the watch reports it, and
			// the files fetched so far are kept (ADR 0071).
			return c.res, nil
		case o == errkind.TooLarge:
			c.res.TooLarge++
			c.gap(report.GapTooLarge, u, fmt.Sprintf("an answer over %d MiB, not scanned", MaxFileSize>>20))
			continue
		case it.probe && (o != errkind.Answered || a.Status != http.StatusOK || !IsSourceMap(a.Body)):
			// Most sites answer a missing file with an error or their
			// start page (Juice Shop answers 200 with HTML, measured
			// 2026-11-21): no source map is served there.
			c.res.NotMap++
			continue
		case o != errkind.Answered || a.Status != http.StatusOK:
			c.res.Failed++
			continue
		}
		if it.kind == Page {
			// A page redirected to one already read (a login page, often)
			// is not read again; an answer that is not HTML is no page.
			if !c.claimPage(u) && u.EscapedPath() != it.u.EscapedPath() {
				continue
			}
			if !isHTML(a.Header.Get("Content-Type")) {
				c.res.NotHTML++
				continue
			}
			if err := c.save(u, Page, a.Body); err != nil {
				return c.res, err
			}
			links(u, a.Body)
			continue
		}
		if err := c.save(u, it.kind, a.Body); err != nil {
			return c.res, err
		}
		// A script's or style's source map counts as part of it.
		if it.kind == Script || it.kind == Style {
			ref := a.Header.Get("SourceMap")
			if ref == "" {
				ref = a.Header.Get("X-SourceMap")
			}
			if ref == "" {
				var long bool
				if ref, long = SourceMapRef(a.Body); long {
					c.longRef(u, ref, SourceMap)
					ref = ""
				}
			}
			if ref != "" {
				add(u, ref, SourceMap, false)
			} else if u.RawQuery == "" && !strings.HasSuffix(u.Path, "/") {
				// Build tools can write a map without naming it in the
				// file (webpack's hidden-source-map), next to it with
				// ".map" added (ADR 0046).
				add(u, (&url.URL{Path: path.Base(u.Path) + ".map"}).String(), SourceMap, true)
			}
		}
	}
	return c.res, nil
}

// isHTML reports whether a Content-Type is an HTML page's.
func isHTML(ct string) bool {
	mt, _, err := mime.ParseMediaType(ct)
	return err == nil && (mt == "text/html" || mt == "application/xhtml+xml")
}

// resolve resolves ref against base and keeps it only on the target's
// origin. A file elsewhere is counted, not fetched (ADR 0005); data:,
// javascript: and similar are ignored.
func (c *collector) resolve(base *url.URL, ref string, k Kind) (*url.URL, bool) {
	r, err := url.Parse(ref)
	if err != nil {
		return nil, false
	}
	u := base.ResolveReference(r)
	if u.Scheme != "http" && u.Scheme != "https" {
		return nil, false
	}
	if u.User != nil || !c.sameOrigin(u) {
		if k != Page { // a link to another site is no file left out
			c.res.OtherOrigin++
		}
		return nil, false
	}
	u.Fragment, u.RawFragment = "", ""
	if !target.SendablePath(requestPath(u)) {
		c.res.BadPath++
		return nil, false
	}
	return u, true
}

// gap names u's path, with no query, as left out for cause.
func (c *collector) gap(cause report.GapCause, u *url.URL, detail string) {
	c.res.Gaps = append(c.res.Gaps, report.Gap{Cause: cause, Path: report.URLPath(u), Detail: detail})
}

// longRef counts a reference in the file at base that is too long to
// follow, of which head is the first maxRef bytes, when it would have been
// followed: its scheme and host come first, so head decides that as
// resolve does. A data: reference or one to another origin is left out by
// design (ADR 0005), long or short, and is no gap (ADR 0087).
func (c *collector) longRef(base *url.URL, head string, k Kind) {
	if i := strings.LastIndexByte(head, '%'); i >= 0 && i > len(head)-3 {
		head = head[:i] // an escape cut short would not parse
	}
	if _, ok := c.resolve(base, head, k); ok {
		c.res.TooLong++
		what := "file"
		if k == Page {
			what = "page"
		}
		c.gap(report.GapTooLarge, base, fmt.Sprintf("links a %s with a reference over %d characters, not followed", what, maxRef))
	}
}

// claimPage marks u's path, with no query, as a page queued or read, and
// reports whether it was not one yet (ADR 0088).
func (c *collector) claimPage(u *url.URL) bool {
	p := u.EscapedPath()
	if c.pages[p] {
		return false
	}
	c.pages[p] = true
	return true
}

// action counts a page link, by path and query, that names an action
// (ADR 0048), once.
func (c *collector) action(u *url.URL) {
	if rp := requestPath(u); !c.actions[rp] {
		c.actions[rp] = true
		c.res.Action++
	}
}

func (c *collector) sameOrigin(u *url.URL) bool {
	t, err := target.Parse(u.Scheme + "://" + u.Host + "/")
	return err == nil && t.Origin() == c.sess.Config().Target.Origin()
}

func requestPath(u *url.URL) string {
	p := u.EscapedPath()
	if p == "" {
		p = "/"
	}
	if u.RawQuery != "" {
		p += "?" + u.RawQuery
	}
	return p
}

// get fetches u, following same-origin redirects, and returns the answer,
// the final URL and the last request's outcome. A request not sent (the
// cap, or an interrupt while pacing) is errkind.NotSent. For a page, a
// redirect to a path or query that names an action is not followed: get
// returns errAction with that URL (ADR 0048).
func (c *collector) get(u *url.URL, page bool) (*egress.Answer, *url.URL, errkind.Outcome, error) {
	for hops := 0; ; hops++ {
		if c.sent >= MaxRequests {
			return nil, u, errkind.NotSent, errLimit
		}
		if err := c.sess.Pace(c.ctx, c.interval); err != nil {
			return nil, u, errkind.NotSent, err
		}
		c.sent++
		a, o, err := c.sess.Send(c.ctx, http.MethodGet, requestPath(u), nil, nil, MaxFileSize)
		if err != nil {
			return a, u, o, err
		}
		switch a.Status {
		case http.StatusMovedPermanently, http.StatusFound, http.StatusSeeOther, http.StatusTemporaryRedirect, http.StatusPermanentRedirect:
		default:
			return a, u, o, nil
		}
		if hops == maxRedirects {
			return a, u, o, nil
		}
		loc, err := url.Parse(a.Header.Get("Location"))
		if err != nil || a.Header.Get("Location") == "" {
			return a, u, o, nil
		}
		next := u.ResolveReference(loc)
		if (next.Scheme != "http" && next.Scheme != "https") || next.User != nil || !c.sameOrigin(next) {
			return a, u, o, nil // not followed: another origin
		}
		next.Fragment, next.RawFragment = "", ""
		if page && authz.ActionReason(requestPath(next)) != "" {
			return a, next, errkind.NotSent, errAction
		}
		u = next
	}
}

// save writes one fetched file, readable by the tool's user (ADR 0021).
func (c *collector) save(u *url.URL, k Kind, body []byte) error {
	name := fmt.Sprintf("%03d-%s%s", len(c.res.Files)+1, strings.ReplaceAll(string(k), " ", "-"), ext[k])
	// #nosec G306 -- the tool runs as another user and must read the file
	if err := os.WriteFile(filepath.Join(c.dir, name), body, 0o644); err != nil {
		return err
	}
	c.res.Files = append(c.res.Files, File{Name: name, URL: c.sess.Config().Target.Origin() + u.EscapedPath(), Kind: k, Map: k == SourceMap && IsSourceMap(body), Size: int64(len(body))})
	return nil
}

// Findings places the tool's findings at the URL each file came from, and
// names this check as their source.
func Findings(fs []findings.Finding, r Result) []findings.Finding {
	byName := map[string]File{}
	for _, f := range r.Files {
		byName[f.Name] = f
	}
	out := make([]findings.Finding, 0, len(fs))
	for _, f := range fs {
		file, ok := byName[servedFileName(f.Location.URI)]
		if !ok {
			continue // not one of the fetched files; cannot happen with Gitleaks
		}
		f.Location.URI = file.URL
		f.Answers = []findings.Answer{{Status: http.StatusOK, Length: file.Size}}
		f.Message = strings.TrimSpace(f.Message) + fmt.Sprintf(" Found in the %s served at %s: anyone who opens the site can read it.", file.Kind, file.URL)
		f.Sources = append([]findings.Source(nil), f.Sources...)
		for i := range f.Sources {
			f.Sources[i].Plugin = ID
		}
		f.ComputeFingerprint()
		out = append(out, f)
	}
	return out
}

// GapPath maps a file path reported by Gitleaks inside the temporary served
// files directory (such as "002-script.js", "002-script.js!inner", or ".") to
// the URL path it came from, as report.URLPath formats it (ADR 0087).
func GapPath(path, start string, r Result) (string, bool) {
	if path == "." {
		if u, err := url.Parse(start); err == nil {
			return report.URLPath(u), true
		}
		return "/", true
	}
	name := servedFileName(path)
	for _, f := range r.Files {
		if f.Name == name {
			if u, err := url.Parse(f.URL); err == nil {
				return report.URLPath(u), true
			}
			return "/", true
		}
	}
	return "", false
}

// servedFileName extracts the top-level temporary filename from a Gitleaks
// path, stripping any archive inner path separated by "!" or "/".
func servedFileName(p string) string {
	if i := strings.IndexAny(p, "/!"); i >= 0 {
		return p[:i]
	}
	return p
}

// IsSourceMap reports whether b is a source map: a JSON object with
// "version": 3 and a "mappings" string, or an index map with a "sections"
// array (ECMA-426, Source map format specification). The ")]}'" line that
// the specification lets servers put first is skipped.
func IsSourceMap(b []byte) bool {
	b = bytes.TrimPrefix(b, []byte("\xef\xbb\xbf"))
	if bytes.HasPrefix(b, []byte(")]}'")) {
		_, b, _ = bytes.Cut(b, []byte("\n"))
	}
	var m struct {
		Version  json.RawMessage `json:"version"`
		Mappings json.RawMessage `json:"mappings"`
		Sections json.RawMessage `json:"sections"`
	}
	if json.Unmarshal(b, &m) != nil || string(m.Version) != "3" {
		return false
	}
	return bytes.HasPrefix(m.Mappings, []byte(`"`)) || bytes.HasPrefix(m.Sections, []byte("["))
}
