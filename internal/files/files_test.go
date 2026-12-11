package files

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Gobbuwu/SiegeKit/internal/manifest"
)

type entry struct {
	name string
	typ  byte
	mode int64
	body string
	link string
}

func tgz(t *testing.T, es ...entry) []byte {
	t.Helper()
	var b bytes.Buffer
	gz := gzip.NewWriter(&b)
	tw := tar.NewWriter(gz)
	for _, e := range es {
		h := &tar.Header{Name: e.name, Typeflag: e.typ, Mode: e.mode, Size: int64(len(e.body)), Linkname: e.link}
		if e.typ != tar.TypeReg {
			h.Size = 0
		}
		if err := tw.WriteHeader(h); err != nil {
			t.Fatal(err)
		}
		if e.typ == tar.TypeReg {
			tw.Write([]byte(e.body))
		}
	}
	tw.Close()
	gz.Close()
	return b.Bytes()
}

func zipOf(t *testing.T, es ...entry) []byte {
	t.Helper()
	var b bytes.Buffer
	zw := zip.NewWriter(&b)
	for _, e := range es {
		h := &zip.FileHeader{Name: e.name}
		mode := os.FileMode(e.mode)
		if e.typ == tar.TypeSymlink {
			mode |= os.ModeSymlink
		}
		h.SetMode(mode)
		w, err := zw.CreateHeader(h)
		if err != nil {
			t.Fatal(err)
		}
		w.Write([]byte(e.body + e.link))
	}
	zw.Close()
	return b.Bytes()
}

func TestUnpack(t *testing.T) {
	good := []entry{{"tool-1.0/", tar.TypeDir, 0o755, "", ""}, {"tool-1.0/bin/tool", tar.TypeReg, 0o755, "#!", ""}, {"tool-1.0/README", tar.TypeReg, 0o600, "hi", ""}}
	for name, tc := range map[string]struct {
		body []byte
		file string
		kind string
		want string // error substring; "" for success
	}{
		"tar.gz":               {tgz(t, good...), "t.tar.gz", "archive", ""},
		"zip":                  {zipOf(t, entry{"tool-1.0/bin/tool", tar.TypeReg, 0o755, "#!", ""}, entry{"tool-1.0/README", tar.TypeReg, 0o644, "hi", ""}), "t.zip", "archive", ""},
		"binary":               {[]byte("ELF"), "tool", "binary", ""},
		"tar symlink":          {tgz(t, entry{"evil", tar.TypeSymlink, 0o777, "", "/etc/passwd"}), "t.tgz", "archive", "not a regular file"},
		"tar hard link":        {tgz(t, entry{"evil", tar.TypeLink, 0o644, "", "x"}), "t.tgz", "archive", "not a regular file"},
		"tar parent":           {tgz(t, entry{"../evil", tar.TypeReg, 0o644, "x", ""}), "t.tgz", "archive", "leaves the archive"},
		"tar inner parent":     {tgz(t, entry{"a/../../evil", tar.TypeReg, 0o644, "x", ""}), "t.tgz", "archive", "leaves the archive"},
		"tar absolute":         {tgz(t, entry{"/etc/evil", tar.TypeReg, 0o644, "x", ""}), "t.tgz", "archive", "leaves the archive"},
		"tar duplicate":        {tgz(t, entry{"a", tar.TypeReg, 0o644, "x", ""}, entry{"a", tar.TypeReg, 0o644, "y", ""}), "t.tgz", "archive", "exists"},
		"tar file then dir":    {tgz(t, entry{"a", tar.TypeReg, 0o644, "x", ""}, entry{"a/", tar.TypeDir, 0o755, "", ""}), "t.tgz", "archive", "not a directory"},
		"tar file then nested": {tgz(t, entry{"a", tar.TypeReg, 0o644, "x", ""}, entry{"a/b", tar.TypeReg, 0o644, "y", ""}), "t.tgz", "archive", "not a directory"},
		"zip slip":             {zipOf(t, entry{"../../evil", tar.TypeReg, 0o644, "x", ""}), "t.zip", "archive", "leaves the archive"},
		"zip backslash":        {zipOf(t, entry{"..\\evil", tar.TypeReg, 0o644, "x", ""}), "t.zip", "archive", "leaves the archive"},
		"zip symlink":          {zipOf(t, entry{"evil", tar.TypeSymlink, 0o777, "", "/etc/passwd"}), "t.zip", "archive", "not a regular file"},
		"other format":         {[]byte("x"), "t.rar", "archive", "not a .tar.gz"},
		"binary path":          {[]byte("x"), "..", "binary", "not allowed"},
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			err := Unpack(tc.body, "/r/"+tc.file, tc.kind, dir)
			if tc.want != "" {
				if err == nil || !strings.Contains(err.Error(), tc.want) {
					t.Fatalf("got %v, want %q", err, tc.want)
				}
				if _, err := os.Lstat(filepath.Join(filepath.Dir(dir), "evil")); err == nil {
					t.Fatal("wrote outside the directory")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if tc.kind == "binary" {
				st, err := os.Stat(filepath.Join(dir, "tool"))
				if err != nil || st.Mode().Perm() != 0o755 {
					t.Fatalf("binary %v %v", st, err)
				}
				return
			}
			st, err := os.Stat(filepath.Join(dir, "tool-1.0", "bin", "tool"))
			if err != nil || st.Mode().Perm() != 0o755 {
				t.Fatalf("executable %v %v", st, err)
			}
			st, err = os.Stat(filepath.Join(dir, "tool-1.0", "README"))
			if err != nil || st.Mode().Perm() != 0o644 {
				t.Fatalf("readme %v %v", st, err)
			}
		})
	}
}

// server serves body at /owner/tool/releases/download/v1/<file> as if it
// were github.com, plus a redirect to another host.
func server(t *testing.T, file string, body []byte) *http.Client {
	t.Helper()
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/redirect":
			http.Redirect(w, r, "https://evil.example/x.tar.gz", http.StatusFound)
		case r.URL.Path == "/hop":
			http.Redirect(w, r, "https://objects.githubusercontent.com/owner/tool/releases/download/v1/"+file, http.StatusFound)
		case strings.HasSuffix(r.URL.Path, "/"+file):
			w.Write(body)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	tr := srv.Client().Transport.(*http.Transport).Clone()
	tr.TLSClientConfig.ServerName = "example.com" // httptest's certificate name
	tr.DialContext = func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, srv.Listener.Addr().String())
	}
	c := Client()
	c.Transport = tr
	return c
}

func pin(body []byte, ref string) manifest.Artifact {
	s := sha256.Sum256(body)
	return manifest.Artifact{Platform: "any", Kind: "archive", Ref: ref, SHA256: hex.EncodeToString(s[:]), Size: int64(len(body)), Mount: "/siegekit/files/tool"}
}

func TestFetch(t *testing.T) {
	body := tgz(t, entry{"tool", tar.TypeReg, 0o755, "#!", ""})
	ref := "https://github.com/owner/tool/releases/download/v1/tool.tar.gz"
	c := server(t, "tool.tar.gz", body)
	root := t.TempDir()
	a := pin(body, ref)
	if Installed(root, a) {
		t.Fatal("installed before download")
	}
	if err := Fetch(context.Background(), c, root, a); err != nil {
		t.Fatal(err)
	}
	if !Installed(root, a) {
		t.Fatal("not installed after download")
	}
	if b, err := os.ReadFile(filepath.Join(Dir(root, a), "tool")); err != nil || string(b) != "#!" {
		t.Fatalf("unpacked %q %v", b, err)
	}
	// An allowed redirect is followed.
	hop := a
	hop.Ref = "https://github.com/hop"
	if err := Fetch(context.Background(), c, t.TempDir(), hop); err == nil || !strings.Contains(err.Error(), "unpack ") {
		// /hop has no archive suffix, so it fails only after the download
		// and checks passed.
		t.Errorf("hop: %v", err)
	}

	for name, tc := range map[string]struct {
		edit func(*manifest.Artifact)
		want string
	}{
		"wrong checksum":   {func(a *manifest.Artifact) { a.SHA256 = strings.Repeat("0", 64) }, "does not match the pin"},
		"bigger than pin":  {func(a *manifest.Artifact) { a.Size-- }, "the pin says"},
		"smaller than pin": {func(a *manifest.Artifact) { a.Size++ }, "the pin says"},
		"other host":       {func(a *manifest.Artifact) { a.Ref = "https://example.com/tool.tar.gz" }, "refused"},
		"plain http":       {func(a *manifest.Artifact) { a.Ref = "http://github.com/x/tool.tar.gz" }, "refused"},
		"bad redirect":     {func(a *manifest.Artifact) { a.Ref = "https://github.com/redirect" }, "refused"},
		"not found":        {func(a *manifest.Artifact) { a.Ref = "https://github.com/missing.tar.gz" }, "404"},
	} {
		t.Run(name, func(t *testing.T) {
			b := a
			tc.edit(&b)
			root := t.TempDir()
			err := Fetch(context.Background(), c, root, b)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("got %v, want %q", err, tc.want)
			}
			if Installed(root, b) {
				t.Fatal("installed after a failed check")
			}
			if es, _ := os.ReadDir(root); len(es) != 0 {
				t.Fatalf("left files behind: %v", es)
			}
		})
	}
}

func TestFetchBinaryWithFile(t *testing.T) {
	body := []byte("#!/bin/sh\necho ok\n")
	sum := sha256.Sum256(body)
	c := server(t, "opengrep_linux_x86", body)
	root := t.TempDir()
	a := manifest.Artifact{
		Platform: "linux/amd64",
		Kind:     "binary",
		Ref:      "https://github.com/opengrep/opengrep/releases/download/v2.1.0/opengrep_linux_x86",
		SHA256:   hex.EncodeToString(sum[:]),
		Size:     int64(len(body)),
		Mount:    "/siegekit/files/opengrep",
		File:     "opengrep",
	}
	if err := Fetch(context.Background(), c, root, a); err != nil {
		t.Fatalf("Fetch: %v", err)
	}
	st, err := os.Stat(filepath.Join(Dir(root, a), "opengrep"))
	if err != nil || st.Mode().Perm() != 0o755 {
		t.Fatalf("unpacked opengrep: %v %v", st, err)
	}
	if _, err := os.Stat(filepath.Join(Dir(root, a), "opengrep_linux_x86")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("original asset name should not exist, err=%v", err)
	}
	// Dir must separate caches when the same SHA-256 uses a different File name.
	noFile := a
	noFile.File = ""
	otherFile := a
	otherFile.File = "other"
	if Dir(root, a) == Dir(root, noFile) || Dir(root, a) == Dir(root, otherFile) {
		t.Fatalf("Dir collision: %q %q %q", Dir(root, a), Dir(root, noFile), Dir(root, otherFile))
	}
	// Fetch must reject invalid File names or File on archives even if called directly.
	for name, bad := range map[string]manifest.Artifact{
		"traversal": {Platform: "linux/amd64", Kind: "binary", Ref: a.Ref, SHA256: a.SHA256, Size: a.Size, Mount: a.Mount, File: "../evil"},
		"slash":     {Platform: "linux/amd64", Kind: "binary", Ref: a.Ref, SHA256: a.SHA256, Size: a.Size, Mount: a.Mount, File: "bin/evil"},
		"archive":   {Platform: "any", Kind: "archive", Ref: "https://github.com/org/repo/releases/download/v1/t.tar.gz", SHA256: a.SHA256, Size: a.Size, Mount: a.Mount, File: "tool"},
	} {
		if err := Fetch(context.Background(), c, t.TempDir(), bad); err == nil {
			t.Errorf("%s: expected error for bad File %q", name, bad.File)
		}
	}
	// Binary Unpack must refuse an existing symlink (O_EXCL).
	dir := t.TempDir()
	outside := filepath.Join(t.TempDir(), "victim")
	if err := os.WriteFile(outside, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(dir, "opengrep")); err != nil {
		t.Fatal(err)
	}
	if err := Unpack(body, "opengrep", "binary", dir); err == nil {
		t.Fatal("Unpack followed existing symlink")
	}
	if got, _ := os.ReadFile(outside); string(got) != "keep" {
		t.Fatalf("symlink target modified: %q", got)
	}
}

// flaky serves, as if it were github.com, a file whose first fails requests
// at path get answer (a status, or "drop" to close the connection, or "cut"
// to end the body early) and later ones get body; and a redirect with a
// token in its query to /asset. It counts requests per path.
type flaky struct {
	mu    sync.Mutex
	count map[string]int
}

func (f *flaky) n(path string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.count[path]
}

func flakyServer(t *testing.T, body []byte, fails int, answer string) (*http.Client, *flaky) {
	t.Helper()
	f := &flaky{count: map[string]int{}}
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		f.count[r.URL.Path]++
		n := f.count[r.URL.Path]
		f.mu.Unlock()
		switch r.URL.Path {
		case "/hop/tool.tar.gz":
			http.Redirect(w, r, "https://objects.githubusercontent.com/asset/tool.tar.gz?jwt=secret-token", http.StatusFound)
			return
		case "/badloc/tool.tar.gz":
			// Not a URL (a bad escape), with a token in it.
			w.Header().Set("Location", "https://objects.githubusercontent.com/asset/%zz/tool.tar.gz?jwt=secret-token")
			w.WriteHeader(http.StatusFound)
			return
		case "/loop/tool.tar.gz":
			http.Redirect(w, r, "/loop/tool.tar.gz", http.StatusFound)
			return
		case "/away/tool.tar.gz":
			http.Redirect(w, r, "https://evil.example/x.tar.gz?jwt=secret-token", http.StatusFound)
			return
		}
		if n > fails {
			w.Write(body)
			return
		}
		switch answer {
		case "drop":
			c, _, err := w.(http.Hijacker).Hijack()
			if err == nil {
				c.Close()
			}
		case "cut":
			w.Header().Set("Content-Length", fmt.Sprint(len(body)))
			w.Write(body[:len(body)/2])
			c, _, err := w.(http.Hijacker).Hijack()
			if err == nil {
				c.Close()
			}
		default:
			code, _ := strconv.Atoi(answer)
			w.WriteHeader(code)
		}
	}))
	t.Cleanup(srv.Close)
	tr := srv.Client().Transport.(*http.Transport).Clone()
	tr.TLSClientConfig.ServerName = "example.com"
	tr.DialContext = func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, srv.Listener.Addr().String())
	}
	c := Client()
	c.Transport = tr
	return c, f
}

// fastRetries replaces the waits between attempts for one test.
func fastRetries(t *testing.T, w time.Duration) {
	old := retryWaits
	retryWaits = []time.Duration{w, w, w}
	t.Cleanup(func() { retryWaits = old })
}

// TestFetchRetries: GitHub's asset host intermittently answers "618
// jwt:expired" (ADR 0079); a fresh request succeeds. Answers that another
// attempt cannot change are not repeated, and the pin still gates the bytes.
func TestFetchRetries(t *testing.T) {
	fastRetries(t, time.Millisecond)
	body := tgz(t, entry{"tool", tar.TypeReg, 0o755, "#!", ""})
	const path = "/owner/tool/releases/download/v1/tool.tar.gz"
	for name, tc := range map[string]struct {
		path     string
		fails    int
		answer   string
		requests int    // at path
		want     string // "" for success
		wantAlso string
	}{
		"618 then 200":         {path, 1, "618", 2, "", ""},
		"618 three times":      {path, 3, "618", 4, "", ""},
		"always 618":           {path, 99, "618", 4, "618", "from github.com (attempt 4 of 4)"},
		"500 then 200":         {path, 1, "500", 2, "", ""},
		"connection dropped":   {path, 1, "drop", 2, "", ""},
		"body cut short":       {path, 2, "cut", 3, "", ""},
		"always dropped":       {path, 99, "drop", 4, "get from github.com: EOF", "(attempt 4 of 4)"},
		"404 is not retried":   {path, 99, "404", 1, "404 Not Found from github.com", ""},
		"403 is not retried":   {path, 99, "403", 1, "403 Forbidden from github.com", ""},
		"618 after a redirect": {"/hop/tool.tar.gz", 99, "618", 4, "618", "from objects.githubusercontent.com (attempt 4 of 4)"},
		"unreadable Location":  {"/badloc/tool.tar.gz", 0, "", 4, "302 Found from github.com with a Location that is not a URL", "(attempt 4 of 4)"},
		"redirect loop":        {"/loop/tool.tar.gz", 0, "", 6, "more than 5 redirects", ""},
		"refused redirect":     {"/away/tool.tar.gz", 0, "", 1, "refused", "https://evil.example/x.tar.gz refused"},
	} {
		t.Run(name, func(t *testing.T) {
			c, f := flakyServer(t, body, tc.fails, tc.answer)
			a := pin(body, "https://github.com"+tc.path)
			root := t.TempDir()
			err := Fetch(context.Background(), c, root, a)
			if got := f.n(tc.path); got != tc.requests {
				t.Errorf("%d requests, want %d", got, tc.requests)
			}
			if tc.want == "" {
				if err != nil || !Installed(root, a) {
					t.Fatalf("not installed: %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.want) || !strings.Contains(err.Error(), tc.wantAlso) {
				t.Fatalf("got %v, want %q and %q", err, tc.want, tc.wantAlso)
			}
			if strings.Contains(err.Error(), "secret-token") {
				t.Fatalf("error shows the redirect's token: %v", err)
			}
			if Installed(root, a) {
				t.Fatal("installed after a failure")
			}
		})
	}

	// A retry never installs bytes the pin does not match.
	t.Run("wrong bytes after a retry", func(t *testing.T) {
		c, f := flakyServer(t, body, 1, "618")
		a := pin(body, "https://github.com"+path)
		a.SHA256 = strings.Repeat("0", 64)
		err := Fetch(context.Background(), c, t.TempDir(), a)
		if err == nil || !strings.Contains(err.Error(), "does not match the pin") || f.n(path) != 2 {
			t.Fatalf("got %v after %d requests", err, f.n(path))
		}
	})
}

// cancelling cancels its download's context before or after each request.
type cancelling struct {
	next   http.RoundTripper
	before bool
	cancel context.CancelFunc
}

func (c cancelling) RoundTrip(r *http.Request) (*http.Response, error) {
	if c.before {
		c.cancel()
	}
	resp, err := c.next.RoundTrip(r)
	c.cancel()
	return resp, err
}

// TestFetchRetryStops: a cancelled download is not retried and does not
// wait for its next attempt.
func TestFetchRetryStops(t *testing.T) {
	fastRetries(t, time.Hour)
	body := tgz(t, entry{"tool", tar.TypeReg, 0o755, "#!", ""})
	const path = "/owner/tool/releases/download/v1/tool.tar.gz"
	for name, before := range map[string]bool{"during the wait": false, "during the request": true} {
		t.Run(name, func(t *testing.T) {
			c, f := flakyServer(t, body, 99, "618")
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			c.Transport = cancelling{c.Transport, before, cancel}
			start := time.Now()
			err := Fetch(ctx, c, t.TempDir(), pin(body, "https://github.com"+path))
			if err == nil || !errors.Is(err, context.Canceled) {
				t.Fatalf("got %v", err)
			}
			if !before && !strings.Contains(err.Error(), "618") {
				t.Fatalf("got %v, want the 618 it would have retried", err)
			}
			if d := time.Since(start); d > time.Minute || f.n(path) > 1 {
				t.Fatalf("took %s, %d requests", d, f.n(path))
			}
		})
	}
}
