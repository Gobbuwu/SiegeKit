package waiter

import (
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"unicode/utf8"
)

func TestParseStatus(t *testing.T) {
	good := `{"version":1,"exit":0,"cgroup":"v2","memoryKills":1,"processesRefused":0,"memoryPeak":10,"processesPeak":3,"samples":2,"openDataError":"chmod denied"}`
	st, err := ParseStatus([]byte(good))
	if err != nil || st.MemoryKills != 1 || st.Cgroup != "v2" || st.OpenDataError != "chmod denied" {
		t.Fatalf("%+v %v", st, err)
	}
	for name, bad := range map[string]string{
		"empty":          ``,
		"other version":  `{"version":2,"exit":0}`,
		"unknown field":  `{"version":1,"exit":0,"oomKilled":false}`,
		"negative":       `{"version":1,"exit":0,"memoryKills":-1}`,
		"exit range":     `{"version":1,"exit":300}`,
		"too large":      `{"version":1,"exit":0,"errors":["` + strings.Repeat("x", MaxStatusSize) + `"]}`,
		"big open error": `{"version":1,"exit":1,"openDataError":"` + strings.Repeat("x", 3000) + `"}`,
		"two values":     good + good,
	} {
		if _, err := ParseStatus([]byte(bad)); err == nil {
			t.Errorf("%s: accepted %.80q", name, bad)
		}
	}
}

func TestStatValue(t *testing.T) {
	p := filepath.Join(t.TempDir(), "memory.events")
	if err := os.WriteFile(p, []byte("low 0\nhigh 0\nmax 4\noom 2\noom_kill 1\noom_group_kill 0\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if v, err := statValue(p, "oom_kill"); err != nil || v != 1 {
		t.Fatalf("oom_kill %d %v", v, err)
	}
	if _, err := statValue(p, "anon"); err == nil {
		t.Fatal("a missing key must be an error, never 0")
	}
}

func TestOpenDataTree(t *testing.T) {
	root := t.TempDir()
	if err := os.Chmod(root, 0o700); err != nil {
		t.Fatal(err)
	}
	sub := filepath.Join(root, "osv-scalibr")
	if err := os.Mkdir(sub, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(sub, 0o750); err != nil {
		t.Fatal(err)
	}
	db := filepath.Join(sub, "npm.zip")
	if err := os.WriteFile(db, []byte("zip"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(db, 0o600); err != nil {
		t.Fatal(err)
	}
	outside := filepath.Join(t.TempDir(), "outside")
	if err := os.WriteFile(outside, []byte("secret"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(sub, "link")); err != nil {
		t.Fatal(err)
	}
	outDir := t.TempDir()
	outDirFile := filepath.Join(outDir, "nested-secret")
	if err := os.WriteFile(outDirFile, []byte("secret2"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outDir, filepath.Join(sub, "dirlink")); err != nil {
		t.Fatal(err)
	}
	locked := filepath.Join(sub, "locked")
	if err := os.Mkdir(locked, 0o700); err != nil {
		t.Fatal(err)
	}
	lockedFile := filepath.Join(locked, "data.bin")
	if err := os.WriteFile(lockedFile, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(locked, 0o500); err != nil {
		t.Fatal(err)
	}
	defer os.Chmod(locked, 0o755)
	if err := openDataTree(root); err != nil {
		t.Fatal(err)
	}
	if st, err := os.Stat(root); err != nil || st.Mode().Perm() != 0o700 {
		t.Errorf("root mode changed: %v %v", st, err)
	}
	if st, err := os.Stat(sub); err != nil || st.Mode().Perm() != 0o777 {
		t.Errorf("subdir mode = %v (%v), want 0777", st, err)
	}
	if st, err := os.Stat(db); err != nil || st.Mode().Perm() != 0o644 {
		t.Errorf("file mode = %v (%v), want 0644", st, err)
	}
	if st, err := os.Stat(locked); err != nil || st.Mode().Perm() != 0o777 {
		t.Errorf("locked subdir mode = %v (%v), want 0777", st, err)
	}
	if st, err := os.Stat(lockedFile); err != nil || st.Mode().Perm() != 0o644 {
		t.Errorf("locked file mode = %v (%v), want 0644", st, err)
	}
	if st, err := os.Stat(outside); err != nil || st.Mode().Perm() != 0o600 {
		t.Errorf("symlink target mode changed: %v %v", st, err)
	}
	if st, err := os.Stat(outDirFile); err != nil || st.Mode().Perm() != 0o600 {
		t.Errorf("dir-symlink target file mode changed: %v %v", st, err)
	}
}

func TestClipOpenDataErrorUTF8RoundTrip(t *testing.T) {
	cases := map[string]string{
		"2-byte rune at boundary": strings.Repeat("a", maxOpenDataError-1) + "é" + "tail",
		"3-byte rune at boundary": strings.Repeat("a", maxOpenDataError-2) + "☃" + "tail",
		"4-byte rune at boundary": strings.Repeat("a", maxOpenDataError-1) + "𝄞" + "tail",
		"invalid utf8 near limit": strings.Repeat("a", maxOpenDataError-4) + "\xff\xfe\xfd\xfc\xfb",
		"all invalid utf8":        strings.Repeat("\xff", maxOpenDataError+10),
	}
	for name, raw := range cases {
		t.Run(name, func(t *testing.T) {
			clipped := clipOpenDataError(errors.New(raw))
			if !utf8.ValidString(clipped) {
				t.Fatalf("clipped string is not valid UTF-8")
			}
			if len(clipped) > maxOpenDataError {
				t.Fatalf("len(clipped) = %d > %d", len(clipped), maxOpenDataError)
			}
			b, err := json.Marshal(Status{Version: StatusVersion, Exit: 1, OpenDataError: clipped})
			if err != nil {
				t.Fatalf("marshal: %v", err)
			}
			st, err := ParseStatus(b)
			if err != nil {
				t.Fatalf("ParseStatus rejected waiter's own status: %v", err)
			}
			if st.OpenDataError != clipped {
				t.Errorf("round-trip mismatch: len %d vs %d", len(st.OpenDataError), len(clipped))
			}
		})
	}
}

func TestMainOpenDataOnly(t *testing.T) {
	root := t.TempDir()
	sub := filepath.Join(root, "osv-scalibr")
	if err := os.Mkdir(sub, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(sub, 0o750); err != nil {
		t.Fatal(err)
	}
	statusPath := filepath.Join(t.TempDir(), "status.json")
	if code := Main([]string{"--open-data-only=" + root, statusPath}); code != 0 {
		t.Fatalf("Main valid = %d, want 0", code)
	}
	b, err := os.ReadFile(statusPath)
	if err != nil {
		t.Fatal(err)
	}
	st, err := ParseStatus(b)
	if err != nil || st.Exit != 0 || st.OpenDataError != "" {
		t.Fatalf("valid status = %+v (%v)", st, err)
	}
	if info, err := os.Stat(sub); err != nil || info.Mode().Perm() != 0o777 {
		t.Errorf("subdir mode = %v (%v), want 0777", info, err)
	}

	missing := filepath.Join(t.TempDir(), "does-not-exist")
	statusFail := filepath.Join(t.TempDir(), "status-fail.json")
	if code := Main([]string{"--open-data-only=" + missing, statusFail}); code != 1 {
		t.Fatalf("Main missing dir = %d, want 1", code)
	}
	bf, err := os.ReadFile(statusFail)
	if err != nil {
		t.Fatal(err)
	}
	stf, err := ParseStatus(bf)
	if err != nil || stf.Exit != 1 || stf.OpenDataError == "" {
		t.Fatalf("failure status = %+v (%v)", stf, err)
	}

	for _, bad := range [][]string{
		{"--open-data-only=", filepath.Join(t.TempDir(), "s1")},
		{"--open-data-only=" + root},
		{"--open-data-only=" + root, ""},
		{"--open-data-only=" + root, filepath.Join(t.TempDir(), "s2"), "extra"},
	} {
		if code := Main(bad); code != 127 {
			t.Errorf("Main(%q) = %d, want 127", bad, code)
		}
	}
}

func TestWaiterRelayLoopbackToUnixSocket(t *testing.T) {
	// Use a short directory under os.TempDir so the Unix socket path stays well
	// under UNIX_PATH_MAX on macOS and Linux runners.
	dir, err := os.MkdirTemp("", "sk-waiter-relay-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	sock := filepath.Join(dir, "proxy.sock")
	ul, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer ul.Close()
	go func() {
		for {
			c, err := ul.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				_, _ = io.Copy(c, c)
			}()
		}
	}()
	addr, stop, err := startRelay("127.0.0.1:0," + sock)
	if err != nil {
		t.Fatalf("startRelay: %v", err)
	}
	defer stop()
	conn, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatalf("dial relay %s: %v", addr, err)
	}
	defer conn.Close()
	if _, err := conn.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	if cw, ok := conn.(interface{ CloseWrite() error }); ok {
		_ = cw.CloseWrite()
	}
	got, err := io.ReadAll(conn)
	if err != nil || string(got) != "ping" {
		t.Fatalf("echo = %q (%v), want ping", got, err)
	}

	for _, bad := range []string{
		"",
		"127.0.0.1:8080",
		"0.0.0.0:8080," + sock,
		"localhost:8080," + sock,
		"127.0.0.1:8080,",
		"127.0.0.1:notaport," + sock,
	} {
		if _, _, err := startRelay(bad); err == nil {
			t.Errorf("startRelay(%q) succeeded, want error", bad)
		}
	}
	if code := Main([]string{"--relay=0.0.0.0:8080," + sock, filepath.Join(t.TempDir(), "s"), "true"}); code != 127 {
		t.Errorf("Main bad --relay = %d, want 127", code)
	}
}

// FuzzStatus feeds hostile status files to the parser: the tool can write
// the file, so it is untrusted (threat model T30).
func FuzzStatus(f *testing.F) {
	f.Add([]byte(`{"version":1,"exit":0,"cgroup":"v2","memoryKills":0,"processesRefused":0,"memoryPeak":1,"processesPeak":1,"samples":1}`))
	f.Add([]byte(`{"version":1,"exit":137,"errors":["pids.events: open: no such file"]}`))
	f.Fuzz(func(t *testing.T, b []byte) {
		st, err := ParseStatus(b)
		if err == nil && (st.Version != StatusVersion || st.Exit < 0 || st.Exit > 255 || st.MemoryKills < 0 || len(st.Errors) > 32 || len(st.OpenDataError) > maxOpenDataError) {
			t.Fatalf("accepted out-of-range status %+v", st)
		}
	})
}
