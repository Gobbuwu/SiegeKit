package main

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/binary"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Gobbuwu/SiegeKit/internal/report"
	"github.com/Gobbuwu/SiegeKit/internal/sandbox"
	"github.com/Gobbuwu/SiegeKit/internal/store"
)

func writeTestZip(t *testing.T, dst string, entries map[string][]byte) {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for name, data := range entries {
		w, err := zw.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write(data); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dst, buf.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
}

func minimalMachO64WithCryptID(cryptID uint32) []byte {
	buf := make([]byte, 56)
	le := binary.LittleEndian
	le.PutUint32(buf[0:], 0xfeedfacf) // MH_MAGIC_64
	le.PutUint32(buf[4:], 0x0100000c) // ARM64
	le.PutUint32(buf[12:], 2)         // MH_EXECUTE
	le.PutUint32(buf[16:], 1)         // ncmds
	le.PutUint32(buf[20:], 24)        // sizeofcmds
	le.PutUint32(buf[32:], 0x2c)      // LC_ENCRYPTION_INFO_64
	le.PutUint32(buf[36:], 24)        // cmdsize
	le.PutUint32(buf[48:], cryptID)   // cryptid
	return buf
}

func TestScanMobile(t *testing.T) {
	prevEngine := newEngine
	t.Cleanup(func() { newEngine = prevEngine })

	t.Run("scans APK AAB and unencrypted IPA offline and writes reports", func(t *testing.T) {
		tmp := t.TempDir()
		apk := filepath.Join(tmp, "demo.apk")
		writeTestZip(t, apk, map[string][]byte{"AndroidManifest.xml": []byte("stub")})
		aab := filepath.Join(tmp, "demo.aab")
		writeTestZip(t, aab, map[string][]byte{"BundleConfig.pb": []byte("stub")})
		ipa := filepath.Join(tmp, "demo.ipa")
		writeTestZip(t, ipa, map[string][]byte{"Payload/App.app/App": minimalMachO64WithCryptID(0)})

		for _, tc := range []struct {
			name, path, appType string
		}{
			{"apk", apk, "apk"},
			{"aab", aab, "aab"},
			{"ipa", ipa, "Swift"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				repDir := filepath.Join(tmp, "report-"+tc.name)
				t.Setenv("XDG_DATA_HOME", filepath.Join(tmp, "xdg-"+tc.name))
				newEngine = func(context.Context) (engine, error) {
					return &fakeEngine{run: fakeExec(func(s sandbox.Spec) (*sandbox.Result, error) {
						payload := `{"file_name":"app.` + tc.name + `","app_type":"` + tc.appType + `","package_name":"io.siegekit.demo","manifest_analysis":{"manifest_findings":[{"title":"Debuggable app","severity":"high","description":"debug"}]}}`
						if err := os.WriteFile(filepath.Join(s.OutDir, "mobsf.json"), []byte(payload), 0o600); err != nil {
							t.Fatal(err)
						}
						return &sandbox.Result{Status: sandbox.Completed}, nil
					})}, nil
				}

				var out, errOut bytes.Buffer
				code := run([]string{"scan", "--yes", "--report-dir", repDir, tc.path}, &out, &errOut)
				if code != report.ExitFindings {
					t.Fatalf("%s exit=%d want %d; stdout=%s stderr=%s", tc.name, code, report.ExitFindings, out.String(), errOut.String())
				}
				for _, name := range []string{"report.json", "report.html", "report.sarif"} {
					if _, err := os.Stat(filepath.Join(repDir, name)); err != nil {
						t.Errorf("%s missing report file %s: %v", tc.name, name, err)
					}
				}
				st := &store.Store{Dir: filepath.Join(tmp, "xdg-"+tc.name, "siegekit", "runs")}
				id, saved, err := st.Latest(tc.path)
				if err != nil || saved == nil || !strings.Contains(id, "mobile-demo-"+tc.name) {
					t.Errorf("%s saved run lookup: id=%q saved=%v err=%v", tc.name, id, saved != nil, err)
				}
			})
		}
	})

	t.Run("require-complete returns ExitIncomplete on SKIP_CLASS_PATH gap", func(t *testing.T) {
		tmp := t.TempDir()
		apk := filepath.Join(tmp, "skip.apk")
		writeTestZip(t, apk, map[string][]byte{"AndroidManifest.xml": []byte("stub")})
		repDir := filepath.Join(tmp, "rep")

		newEngine = func(context.Context) (engine, error) {
			return &fakeEngine{run: fakeExec(func(s sandbox.Spec) (*sandbox.Result, error) {
				payload := `{"file_name":"app.apk","app_type":"apk","package_name":"com.google.skippedapp"}`
				if err := os.WriteFile(filepath.Join(s.OutDir, "mobsf.json"), []byte(payload), 0o600); err != nil {
					t.Fatal(err)
				}
				return &sandbox.Result{Status: sandbox.Completed}, nil
			})}, nil
		}

		var out, errOut bytes.Buffer
		code := run([]string{"scan", "--yes", "--no-save", "--require-complete", "--report-dir", repDir, apk}, &out, &errOut)
		if code != report.ExitIncomplete {
			t.Fatalf("exit=%d want %d (report.ExitIncomplete); stdout=%s stderr=%s", code, report.ExitIncomplete, out.String(), errOut.String())
		}
	})

	t.Run("refuses encrypted IPA before touching container engine", func(t *testing.T) {
		tmp := t.TempDir()
		ipa := filepath.Join(tmp, "locked.ipa")
		writeTestZip(t, ipa, map[string][]byte{"Payload/App.app/App": minimalMachO64WithCryptID(1)})

		var engineCalled bool
		newEngine = func(context.Context) (engine, error) {
			engineCalled = true
			return nil, nil
		}

		var out, errOut bytes.Buffer
		code := run([]string{"scan", "--no-save", ipa}, &out, &errOut)
		if code != exitInvalid {
			t.Fatalf("exit=%d want %d; stderr=%s", code, exitInvalid, errOut.String())
		}
		if engineCalled {
			t.Fatal("engine initialized on encrypted IPA")
		}
		if !strings.Contains(strings.ToLower(errOut.String()), "encrypted") {
			t.Errorf("stderr = %q, want encrypted refusal", errOut.String())
		}
	})

	t.Run("rejects incompatible flags on mobile targets", func(t *testing.T) {
		tmp := t.TempDir()
		apk := filepath.Join(tmp, "demo.apk")
		writeTestZip(t, apk, map[string][]byte{"AndroidManifest.xml": []byte("stub")})

		for _, args := range [][]string{
			{"scan", "--fuzz", apk},
			{"scan", "--fuzz-time", "10s", apk},
			{"scan", "--update", apk},
			{"scan", "--accept-commons-clause", apk},
			{"scan", "--deployed", apk},
			{"scan", "--ca-file", "ca.pem", apk},
			{"scan", "--proxy", "http://127.0.0.1:8080", apk},
		} {
			var out, errOut bytes.Buffer
			code := run(args, &out, &errOut)
			if code != exitUsage {
				t.Errorf("args %v exit=%d want %d; stderr=%s", args, code, exitUsage, errOut.String())
			}
		}
	})
}
