// Package files downloads a plugin's pinned files (ADR 0024): a release
// archive or binary from the publisher's GitHub releases, checked against
// its size and SHA-256 before anything is unpacked, and kept in SiegeKit's
// data directory under the checksum.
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
	"io"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/Gobbuwu/SiegeKit/internal/errkind"
	"github.com/Gobbuwu/SiegeKit/internal/manifest"
)

// Limits on what an archive may unpack to.
const (
	MaxUnpacked = 2 << 30 // bytes
	MaxEntries  = 200000
)

// Hosts are the only hosts a download, or a redirect it follows, may reach:
// GitHub, where every pinned file is published, and the hosts GitHub
// redirects release downloads and source archives to.
var Hosts = []string{"github.com", "objects.githubusercontent.com", "release-assets.githubusercontent.com", "codeload.github.com"}

// Dir is where the file a is kept under root. Binaries that specify an
// explicit unpacked File name (ADR 0100) get their own cache directory so the
// same download SHA-256 never collides across different unpacked names.
func Dir(root string, a manifest.Artifact) string {
	if a.File != "" {
		return filepath.Join(root, a.SHA256+"-"+a.File)
	}
	return filepath.Join(root, a.SHA256)
}

// Installed reports whether a was downloaded and unpacked completely.
func Installed(root string, a manifest.Artifact) bool {
	if a.File != "" && (a.Kind != "binary" || !validName(a.File)) {
		return false
	}
	st, err := os.Lstat(Dir(root, a))
	if err != nil || !st.IsDir() {
		return false
	}
	_, err = os.Lstat(Dir(root, a) + ".ok")
	return err == nil
}

// Client returns the HTTP client for downloads, with the proxy from the
// environment. Fetch uses only its Transport: it follows redirects itself,
// to Hosts over https only, and bounds the time.
func Client() *http.Client {
	return &http.Client{}
}

// maxRedirects is how many redirects one attempt follows.
const maxRedirects = 5

// DownloadTimeout bounds one file's download, all attempts included.
const DownloadTimeout = 30 * time.Minute

// retryWaits are the waits before the second, third and fourth attempts
// (ADR 0079): curl --retry's default shape, one second then doubling. A
// variable so tests need not wait.
var retryWaits = []time.Duration{time.Second, 2 * time.Second, 4 * time.Second}

func checkURL(u *url.URL) error {
	if u.Scheme != "https" || u.User != nil || !slices.Contains(Hosts, strings.ToLower(u.Hostname())) || (u.Port() != "" && u.Port() != "443") {
		// No user info or query: a redirect's query can hold a signed token.
		shown := url.URL{Scheme: u.Scheme, Host: u.Host, Path: u.Path}
		return fmt.Errorf("download from %s refused: only https from %s", shown.String(), strings.Join(Hosts, ", "))
	}
	return nil
}

// Fetch downloads a with c, checks its size and SHA-256, and unpacks it into
// Dir(root, a): an archive (.tar.gz, .tgz or .zip) as its regular files and
// directories, a binary as one executable file named a.File when set or the
// URL's last path element otherwise (ADR 0100). Nothing is kept if any check
// fails.
func Fetch(ctx context.Context, c *http.Client, root string, a manifest.Artifact) error {
	if a.File != "" {
		if a.Kind != "binary" {
			return fmt.Errorf("artifact %s: file %q is only allowed for binaries", a.Ref, a.File)
		}
		if !validName(a.File) {
			return fmt.Errorf("artifact %s: binary name %q is not allowed", a.Ref, a.File)
		}
	}
	u, err := url.Parse(a.Ref)
	if err != nil {
		return err
	}
	if err := checkURL(u); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, DownloadTimeout)
	defer cancel()
	body, err := download(ctx, c, a)
	if err != nil {
		return err
	}
	if int64(len(body)) != a.Size {
		return fmt.Errorf("download %s: got %d bytes or more, the pin says %d", a.Ref, len(body), a.Size)
	}
	sum := sha256.Sum256(body)
	if got := hex.EncodeToString(sum[:]); got != a.SHA256 {
		return fmt.Errorf("download %s: SHA-256 %s does not match the pin %s", a.Ref, got, a.SHA256)
	}
	if err := os.MkdirAll(root, 0o700); err != nil {
		return err
	}
	tmp, err := os.MkdirTemp(root, ".unpack-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)
	unpackPath := u.Path
	if a.File != "" {
		unpackPath = a.File
	}
	if err := Unpack(body, unpackPath, a.Kind, tmp); err != nil {
		return fmt.Errorf("unpack %s: %w", a.Ref, err)
	}
	dst := Dir(root, a)
	if err := os.RemoveAll(dst); err != nil {
		return err
	}
	if err := os.Chmod(tmp, 0o755); err != nil { // #nosec G302 -- read by the container user; root is private
		return err
	}
	if err := os.Rename(tmp, dst); err != nil {
		return err
	}
	return os.WriteFile(dst+".ok", []byte(a.Ref+"\n"), 0o600)
}

// download gets a's bytes, at most a.Size+1 of them. An attempt that fails
// in a way another attempt can change (a transport or read error, or any
// status but 200, 403 and 404) is repeated after retryWaits, each time from
// a.Ref, so GitHub signs a fresh redirect: its asset host intermittently
// answers "618 jwt:expired" to one request and 200 to the next (ADR 0079).
// The pin still decides what is installed.
func download(ctx context.Context, c *http.Client, a manifest.Artifact) ([]byte, error) {
	for i := 0; ; i++ {
		body, again, err := attempt(ctx, c, a)
		if err == nil {
			return body, nil
		}
		if i > 0 {
			err = fmt.Errorf("%w (attempt %d of %d)", err, i+1, len(retryWaits)+1)
		}
		if !again || i == len(retryWaits) {
			return nil, err
		}
		t := time.NewTimer(retryWaits[i])
		select {
		case <-ctx.Done():
			t.Stop()
			return nil, fmt.Errorf("%w; stopped before retrying: %w", err, context.Cause(ctx))
		case <-t.C:
		}
	}
}

// attempt makes one request for a, following redirects itself: http.Client
// would quote a Location header it cannot parse in its error, and a
// redirect's query holds a signed token. again reports whether another
// attempt could succeed. Errors name hosts, never a redirect's URL.
func attempt(ctx context.Context, c *http.Client, a manifest.Artifact) (body []byte, again bool, err error) {
	rt := c.Transport
	if rt == nil {
		rt = http.DefaultTransport
	}
	u, err := url.Parse(a.Ref)
	if err != nil {
		return nil, false, err
	}
	for hop := 0; ; hop++ {
		next, body, again, err := request(ctx, rt, u, a)
		if next == nil {
			return body, again, err
		}
		if hop == maxRedirects {
			return nil, false, fmt.Errorf("download %s: more than %d redirects", a.Ref, maxRedirects)
		}
		if err := checkURL(next); err != nil {
			return nil, false, fmt.Errorf("download %s: redirect not followed: %w", a.Ref, err)
		}
		u = next
	}
}

// request sends one GET for u. A redirect returns where it leads (next) and
// nothing else; any other answer returns a's bytes or why there are none.
func request(ctx context.Context, rt http.RoundTripper, u *url.URL, a manifest.Artifact) (next *url.URL, body []byte, again bool, err error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return nil, nil, false, fmt.Errorf("download %s: %w", a.Ref, err)
	}
	resp, err := rt.RoundTrip(req)
	if err != nil {
		return nil, nil, ctx.Err() == nil, fmt.Errorf("download %s: get from %s: %w", a.Ref, u.Host, err)
	}
	defer resp.Body.Close()
	switch st := errkind.Status(resp.StatusCode); st {
	case http.StatusMovedPermanently, http.StatusFound, http.StatusSeeOther, http.StatusTemporaryRedirect, http.StatusPermanentRedirect:
		loc := resp.Header.Get("Location")
		if loc == "" {
			return nil, nil, true, fmt.Errorf("download %s: %s from %s with no Location", a.Ref, resp.Status, u.Host)
		}
		next, perr := u.Parse(loc)
		if perr != nil {
			return nil, nil, true, fmt.Errorf("download %s: %s from %s with a Location that is not a URL", a.Ref, resp.Status, u.Host)
		}
		return next, nil, false, nil
	case http.StatusOK:
	default:
		again := st != http.StatusForbidden && st != http.StatusNotFound
		return nil, nil, again, fmt.Errorf("download %s: %s from %s", a.Ref, resp.Status, u.Host)
	}
	body, err = io.ReadAll(io.LimitReader(resp.Body, a.Size+1))
	if err != nil {
		return nil, nil, ctx.Err() == nil, fmt.Errorf("download %s: reading from %s: %w", a.Ref, u.Host, err)
	}
	return nil, body, false, nil
}

// Unpack writes body into dir according to kind and the file name in
// urlPath.
func Unpack(body []byte, urlPath, kind, dir string) error {
	name := path.Base(urlPath)
	switch {
	case kind == "binary":
		if !validName(name) {
			return fmt.Errorf("binary name %q is not allowed", name)
		}
		f, err := os.OpenFile(filepath.Join(dir, name), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o755) // #nosec G304,G302 -- validated plain name inside private unpack dir; executable run by container user; O_EXCL refuses symlinks
		if err != nil {
			return err
		}
		_, err = f.Write(body)
		if err == nil {
			err = f.Chmod(0o755) // #nosec G302 -- executable run by container user even under restrictive host umask
		}
		if cerr := f.Close(); err == nil {
			err = cerr
		}
		return err
	case strings.HasSuffix(name, ".zip"):
		return unzip(body, dir)
	case strings.HasSuffix(name, ".tar.gz"), strings.HasSuffix(name, ".tgz"):
		return untar(body, dir)
	}
	return fmt.Errorf("%q is not a .tar.gz, .tgz or .zip archive", name)
}

func validName(n string) bool {
	return n != "" && n != "." && n != ".." && !strings.ContainsAny(n, "/\\\x00")
}

// unpacker writes one archive's entries under dir, refusing anything that
// is not a regular file or directory, any path that leaves dir, and
// archives over the limits.
type unpacker struct {
	dir     string
	total   int64
	entries int
}

func (u *unpacker) target(name string) (string, error) {
	u.entries++
	if u.entries > MaxEntries {
		return "", fmt.Errorf("more than %d entries", MaxEntries)
	}
	n := strings.ReplaceAll(name, "\\", "/")
	c := path.Clean(n)
	if n == "" || strings.Contains(n, "\x00") || path.IsAbs(n) || c == ".." || strings.HasPrefix(c, "../") {
		return "", fmt.Errorf("entry %q leaves the archive", name)
	}
	return filepath.Join(u.dir, filepath.FromSlash(c)), nil
}

func (u *unpacker) file(name string, exec bool, r io.Reader) error {
	dst, err := u.target(name)
	if err != nil {
		return err
	}
	if err := u.mkdirAll(filepath.Dir(dst)); err != nil {
		return err
	}
	perm := os.FileMode(0o644)
	if exec {
		perm = 0o755
	}
	f, err := os.OpenFile(dst, os.O_CREATE|os.O_EXCL|os.O_WRONLY, perm) // #nosec G304 -- path checked to stay under dir
	if err != nil {
		return err
	}
	n, err := io.Copy(f, io.LimitReader(r, MaxUnpacked-u.total+1))
	u.total += n
	if err == nil {
		err = f.Chmod(perm) // #nosec G302 -- read/executed by container user even under restrictive host umask
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	if u.total > MaxUnpacked {
		return fmt.Errorf("unpacks to more than %d bytes", MaxUnpacked)
	}
	return nil
}

func (u *unpacker) mkdir(name string) error {
	dst, err := u.target(name)
	if err != nil {
		return err
	}
	return u.mkdirAll(dst)
}

// mkdirAll creates each directory component under u.dir with mode 0755 (even
// under a restrictive host umask) and refuses symlinks or non-directories.
func (u *unpacker) mkdirAll(dst string) error {
	rel, err := filepath.Rel(u.dir, dst)
	if err != nil {
		return err
	}
	if rel == "." {
		return nil
	}
	slash := filepath.ToSlash(rel)
	if slash == ".." || strings.HasPrefix(slash, "../") {
		return fmt.Errorf("directory %q leaves unpack directory", dst)
	}
	cur := u.dir
	for _, part := range strings.Split(slash, "/") {
		cur = filepath.Join(cur, part)
		if err := os.Mkdir(cur, 0o755); err != nil { // #nosec G301 -- read by the container user; root is private
			st, serr := os.Lstat(cur)
			if serr != nil {
				return err
			}
			if !st.IsDir() {
				return fmt.Errorf("mkdir %s: not a directory", cur)
			}
			continue
		}
		if err := os.Chmod(cur, 0o755); err != nil { // #nosec G302 -- read by the container user; root is private
			return err
		}
	}
	return nil
}

func untar(body []byte, dir string) error {
	gz, err := gzip.NewReader(bytes.NewReader(body))
	if err != nil {
		return err
	}
	tr := tar.NewReader(gz)
	u := &unpacker{dir: dir}
	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
		switch h.Typeflag {
		case tar.TypeReg:
			err = u.file(h.Name, h.Mode&0o111 != 0, tr)
		case tar.TypeDir:
			err = u.mkdir(h.Name)
		case tar.TypeXGlobalHeader:
			continue // GitHub's source archives carry the commit here
		default:
			err = fmt.Errorf("entry %q is not a regular file or directory", h.Name)
		}
		if err != nil {
			return err
		}
	}
}

func unzip(body []byte, dir string) error {
	zr, err := zip.NewReader(bytes.NewReader(body), int64(len(body)))
	if err != nil {
		return err
	}
	u := &unpacker{dir: dir}
	for _, f := range zr.File {
		m := f.Mode()
		switch {
		case m.IsDir():
			err = u.mkdir(f.Name)
		case m.IsRegular():
			var rc io.ReadCloser
			if rc, err = f.Open(); err == nil {
				err = u.file(f.Name, m&0o111 != 0, rc)
				if cerr := rc.Close(); err == nil {
					err = cerr
				}
			}
		default:
			err = fmt.Errorf("entry %q is not a regular file or directory", f.Name)
		}
		if err != nil {
			return err
		}
	}
	return nil
}
