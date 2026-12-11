package urlcheck

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/Gobbuwu/SiegeKit/internal/egress"
	"github.com/Gobbuwu/SiegeKit/internal/report"
	"github.com/Gobbuwu/SiegeKit/internal/served"
)

func TestSeedURLsExtractedWithoutURLChecks(t *testing.T) {
	var calls int
	res := served.Result{
		Files: []served.File{
			{Name: "001-page.html", URL: "http://localhost:3000/", Kind: served.Page},
			{Name: "002-about.html", URL: "http://localhost:3000/about", Kind: served.Page},
			{Name: "003-main.js", URL: "http://localhost:3000/static/main.js", Kind: served.Script},
		},
	}
	content := map[string]string{
		"001-page.html": `<html><body>
			<a href="/catalog">Catalog</a>
			<a href="/logout">Logout</a>
			<a href="/assets/logo.png">Logo</a>
			<a href="https://other.example/x">Offsite</a>
			<script>const p = "/api/inline";</script>
		</body></html>`,
		"002-about.html": `<html><body><a href="/docs?lang=en">Docs</a></body></html>`,
		"003-main.js":    "fetch(`/rest/products/search?q=${q}`); fetch(`/rest/user/change-password?c=${c}`); fetch('/api/items', {method: 'POST'});",
	}
	fetch := collect(res, content, nil)
	s := newScan(t, Inputs{}, Deps{Collect: func(ctx context.Context, sess *egress.Session, rate float64, dir string, named []string) (served.Result, error) {
		calls++
		return fetch(ctx, sess, rate, dir, named)
	}})
	s.WantSeedURLs = true
	o := run(t, s)
	if o.err != nil {
		t.Fatalf("run error: %v", o.err)
	}
	if calls != 1 {
		t.Fatalf("Collect called %d times, want 1", calls)
	}
	urls, gaps := s.SeedURLs()
	want := []string{
		"http://localhost:3000/about",
		"http://localhost:3000/api/inline",
		"http://localhost:3000/catalog",
		"http://localhost:3000/docs?lang=en",
		"http://localhost:3000/rest/products/search?q=",
	}
	if !slices.Equal(urls, want) || len(gaps) != 0 {
		t.Errorf("SeedURLs = %v, gaps = %+v; want %v", urls, gaps, want)
	}
	if s.files != nil {
		t.Errorf("s.files retained after Run (%d entries)", len(s.files))
	}
}

func TestSeedURLsSharesStartPageFetch(t *testing.T) {
	var calls int
	res := served.Result{
		Files: []served.File{
			{Name: "001-page.html", URL: "http://localhost:3000/app", Kind: served.Page},
			{Name: "002-main.js", URL: "http://localhost:3000/main.js", Kind: served.Script},
		},
	}
	content := map[string]string{
		"001-page.html": `<html><body><a href="/app">Self</a><a href="/items">Items</a></body></html>`,
		"002-main.js":   "fetch(`/rest/catalog/search?q=${q}`);",
	}
	fetch := collect(res, content, nil)
	s := newScan(t, Inputs{Target: mustURL(t, "http://localhost:3000/app")}, Deps{Collect: func(ctx context.Context, sess *egress.Session, rate float64, dir string, named []string) (served.Result, error) {
		calls++
		return fetch(ctx, sess, rate, dir, named)
	}}, served.ID, "public-maps")
	gitleaks(t, s, noLeaks)
	s.WantSeedURLs = true
	o := run(t, s)
	if o.err != nil {
		t.Fatalf("run error: %v", o.err)
	}
	if calls != 1 {
		t.Fatalf("Collect called %d times, want 1", calls)
	}
	urls, gaps := s.SeedURLs()
	// Start page itself (/app) is excluded; only additional routes remain.
	want := []string{
		"http://localhost:3000/items",
		"http://localhost:3000/rest/catalog/search?q=",
	}
	if !slices.Equal(urls, want) || len(gaps) != 0 {
		t.Errorf("SeedURLs = %v, gaps = %+v; want %v", urls, gaps, want)
	}
	if s.files != nil {
		t.Errorf("s.files retained after Run (%d entries)", len(s.files))
	}
}

func TestSeedURLsSkipsNonPageScriptFiles(t *testing.T) {
	// Missing style/map files must not be read, a single unreadable script
	// must not discard routes from readable files, and s.files must not be
	// populated or retained after Run.
	res := served.Result{
		Files: []served.File{
			{Name: "001-style.css", URL: "http://localhost:3000/app.css", Kind: served.Style},
			{Name: "002-app.js.map", URL: "http://localhost:3000/app.js.map", Kind: served.SourceMap},
			{Name: "003-missing.js", URL: "http://localhost:3000/missing.js", Kind: served.Script},
			{Name: "004-main.js", URL: "http://localhost:3000/main.js", Kind: served.Script},
		},
	}
	s := newScan(t, Inputs{}, Deps{Collect: func(_ context.Context, sess *egress.Session, _ float64, dir string, _ []string) (served.Result, error) {
		// Write only 004-main.js; style, source map, and 003-missing.js are absent on disk.
		if err := os.WriteFile(filepath.Join(dir, "004-main.js"), []byte("fetch('/api/only-script');"), 0o644); err != nil {
			return served.Result{}, err
		}
		sendOn(sess, 1)
		return res, nil
	}})
	s.WantSeedURLs = true
	o := run(t, s)
	if o.err != nil {
		t.Fatalf("run error: %v", o.err)
	}
	urls, gaps := s.SeedURLs()
	if !slices.Equal(urls, []string{"http://localhost:3000/api/only-script"}) {
		t.Errorf("SeedURLs = %v; want [http://localhost:3000/api/only-script]", urls)
	}
	if len(gaps) != 1 || gaps[0].Cause != report.GapNotParsed || gaps[0].Path != "/missing.js" || !strings.Contains(gaps[0].Detail, "served file could not be read for routes:") {
		t.Errorf("gaps = %+v; want 1 GapNotParsed for /missing.js", gaps)
	}
	if s.files != nil {
		t.Errorf("s.files retained after Run (%d entries)", len(s.files))
	}
}

func TestSeedURLsCapsAtMaxSeedURLs(t *testing.T) {
	if MaxSeedURLs != 200 {
		t.Fatalf("MaxSeedURLs = %d, want 200", MaxSeedURLs)
	}
	var js strings.Builder
	for i := range MaxSeedURLs + 3 {
		fmt.Fprintf(&js, "fetch('/api/r%03d?k=1');\n", i)
	}
	res := served.Result{
		Files: []served.File{
			{Name: "001-main.js", URL: "http://localhost:3000/main.js", Kind: served.Script},
		},
	}
	s := newScan(t, Inputs{}, Deps{Collect: collect(res, map[string]string{"001-main.js": js.String()}, nil)})
	s.WantSeedURLs = true
	o := run(t, s)
	if o.err != nil {
		t.Fatalf("run error: %v", o.err)
	}
	urls, gaps := s.SeedURLs()
	if len(urls) != MaxSeedURLs {
		t.Fatalf("len(urls) = %d, want %d", len(urls), MaxSeedURLs)
	}
	if len(gaps) != 3 {
		t.Fatalf("len(gaps) = %d, want 3", len(gaps))
	}
	wantGap := report.Gap{
		Cause:  report.GapOverLimit,
		Path:   "/api/r200",
		Detail: "GET not sent to ZAP: over the 200-URL limit on extracted routes",
	}
	if gaps[0] != wantGap {
		t.Errorf("gaps[0] = %+v, want %+v", gaps[0], wantGap)
	}
}

func TestSeedURLsHostBlockAndFetchError(t *testing.T) {
	t.Run("host blocked", func(t *testing.T) {
		var h *hostPage
		res := served.Result{Files: []served.File{{Name: "001-main.js", URL: "http://localhost:3000/main.js", Kind: served.Script}}}
		fetch := collect(res, map[string]string{"001-main.js": "fetch('/api/items');"}, nil)
		s := newScan(t, Inputs{}, Deps{Collect: func(ctx context.Context, sess *egress.Session, rate float64, dir string, named []string) (served.Result, error) {
			h.blocked.Store(true)
			return fetch(ctx, sess, rate, dir, named)
		}})
		h = watchHost(t, s)
		s.WantSeedURLs = true
		o := run(t, s)
		if o.err != nil {
			t.Fatalf("run error: %v", o.err)
		}
		if urls, gaps := s.SeedURLs(); len(urls) != 0 || len(gaps) != 0 {
			t.Errorf("host blocked: urls=%v gaps=%+v, want empty", urls, gaps)
		}
	})
	t.Run("fetch error", func(t *testing.T) {
		s := newScan(t, Inputs{}, Deps{Collect: func(context.Context, *egress.Session, float64, string, []string) (served.Result, error) {
			return served.Result{}, errors.New("connection reset")
		}})
		s.WantSeedURLs = true
		o := run(t, s)
		if o.err != nil {
			t.Fatalf("run error: %v", o.err)
		}
		if urls, gaps := s.SeedURLs(); len(urls) != 0 || len(gaps) != 0 {
			t.Errorf("fetch error: urls=%v gaps=%+v, want empty", urls, gaps)
		}
	})
}
