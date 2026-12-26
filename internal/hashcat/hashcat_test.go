package hashcat

import (
	"bytes"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/Gobbuwu/SiegeKit/internal/findings"
	"github.com/Gobbuwu/SiegeKit/internal/report"
)

func TestParseInputAutoAndExplicitModes(t *testing.T) {
	input := strings.Join([]string{
		"# sample hash dump",
		"",
		"alice:$2b$10$N9qo8uLOickgx2ZMRZoMyeIjZAgcfl7p92ldGxad68LJZdL17lhWy",
		"bob:$6$rounds=5000$saltsalt$12345678901234567890123456789012345678901234567890123456789012345678901234567890123456",
		"carol:$5$saltsalt$1234567890123456789012345678901234567890123",
		"dave:$1$saltsalt$1234567890123456789012",
		"erin:$apr1$saltsalt$1234567890123456789012",
		"sha256:10000:c2FsdA==:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
		"5f4dcc3b5aa765d61d8327deb882cf99",
		"5baa61e4c9b93f3f0682250b6cf8331b7ee68fd8",
		"5e884898da28047151d0e56f8dc6292773603d0d6aabbdd62a11ef721d1542d8",
		strings.Repeat("ab", 64),
		"$1$bad$salt$1234567890123456789012",
		"not-a-valid-hash",
	}, "\n")

	res, err := ParseInput(strings.NewReader(input), ParseInputOptions{})
	if err != nil {
		t.Fatalf("ParseInput auto: %v", err)
	}
	wantModes := []int{0, 100, 500, 1400, 1600, 1700, 1800, 3200, 7400, 10900}
	if !slices.Equal(res.Modes, wantModes) {
		t.Errorf("auto modes = %v, want %v", res.Modes, wantModes)
	}
	if len(res.Entries) != 10 {
		t.Fatalf("entries = %d, want 10", len(res.Entries))
	}
	if res.Entries[0].Account != "alice" || res.Entries[0].Mode != 3200 || res.Entries[0].Line != 3 {
		t.Errorf("first entry = %+v", res.Entries[0])
	}
	if len(res.Gaps) != 2 || res.Gaps[0].Cause != report.GapNotParsed || res.Gaps[0].Line != 13 || res.Gaps[1].Cause != report.GapNotParsed || res.Gaps[1].Line != 14 {
		t.Errorf("gaps = %+v, want 2 GapNotParsed entries on lines 13 and 14", res.Gaps)
	}

	// Explicit NTLM mode treats 32-hex hashes as mode 1000 rather than MD5 (mode 0).
	ntlmRes, err := ParseInput(strings.NewReader("svc:31d6cfe0d16ae931b73c59d7e0c089c0\n"), ParseInputOptions{ExplicitMode: true, Mode: 1000})
	if err != nil {
		t.Fatalf("ParseInput explicit NTLM: %v", err)
	}
	if !slices.Equal(ntlmRes.Modes, []int{1000}) || len(ntlmRes.Entries) != 1 || ntlmRes.Entries[0].Account != "svc" {
		t.Errorf("NTLM parse = %+v", ntlmRes)
	}

	// Unsupported explicit mode is rejected.
	if _, err := ParseInput(strings.NewReader("5f4dcc3b5aa765d61d8327deb882cf99\n"), ParseInputOptions{ExplicitMode: true, Mode: 99999}); err == nil {
		t.Error("expected error for unsupported hash mode")
	}
}

func TestParseInputOverLimit(t *testing.T) {
	var b strings.Builder
	for i := 0; i < MaxHashes+5; i++ {
		b.WriteString("5f4dcc3b5aa765d61d8327deb882cf99\n")
	}
	b.WriteString("malformed-after-cap\n")
	res, err := ParseInput(strings.NewReader(b.String()), ParseInputOptions{})
	if err != nil {
		t.Fatalf("ParseInput over limit: %v", err)
	}
	if len(res.Entries) != MaxHashes {
		t.Errorf("entries = %d, want %d", len(res.Entries), MaxHashes)
	}
	if len(res.Gaps) != 1 || res.Gaps[0].Cause != report.GapOverLimit {
		t.Errorf("gaps = %+v, want 1 GapOverLimit", res.Gaps)
	}
}

func TestParseInputCapsGaps(t *testing.T) {
	var b strings.Builder
	b.WriteString("5f4dcc3b5aa765d61d8327deb882cf99\n")
	for i := 0; i < report.MaxGaps+50; i++ {
		b.WriteString("not-a-valid-hash\n")
	}
	res, err := ParseInput(strings.NewReader(b.String()), ParseInputOptions{})
	if err != nil {
		t.Fatalf("ParseInput: %v", err)
	}
	if len(res.Gaps) != report.MaxGaps+1 {
		t.Fatalf("len(res.Gaps) = %d, want %d", len(res.Gaps), report.MaxGaps+1)
	}
	if last := res.Gaps[len(res.Gaps)-1]; last.Cause != report.GapOverLimit {
		t.Errorf("last gap cause = %q, want %q", last.Cause, report.GapOverLimit)
	}
}

func TestParseInputExactSizeLimitNoTrailingNewline(t *testing.T) {
	md5Hash := "5f4dcc3b5aa765d61d8327deb882cf99" // 32 bytes
	exact := make([]byte, 0, MaxInputBytes)
	line := "# " + strings.Repeat("x", 1021) + "\n" // 1024 bytes each
	for len(exact)+len(md5Hash)+1024 <= MaxInputBytes {
		exact = append(exact, line...)
	}
	rem := MaxInputBytes - len(exact) - len(md5Hash)
	if rem > 1 {
		exact = append(exact, '#')
		exact = append(exact, bytes.Repeat([]byte{'y'}, rem-2)...)
		exact = append(exact, '\n')
	}
	exact = append(exact, md5Hash...)
	if len(exact) != MaxInputBytes {
		t.Fatalf("len=%d want %d", len(exact), MaxInputBytes)
	}

	res, err := ParseInput(bytes.NewReader(exact), ParseInputOptions{})
	if err != nil {
		t.Fatalf("ParseInput exact %d bytes: %v", MaxInputBytes, err)
	}
	if len(res.Entries) != 1 || res.Entries[0].Hash != md5Hash {
		t.Errorf("entries = %+v, want 1 MD5 entry", res.Entries)
	}

	over := append(exact, '\n')
	if _, err := ParseInput(bytes.NewReader(over), ParseInputOptions{}); err == nil {
		t.Errorf("expected error for %d-byte input exceeding MaxInputBytes", len(over))
	}
}

func TestReadInputFileRefusesSymlinkAndEmpty(t *testing.T) {
	dir := t.TempDir()

	empty := filepath.Join(dir, "empty.hashes")
	if err := os.WriteFile(empty, []byte("# only comments\n\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadInputFile(empty, ParseInputOptions{}); err == nil {
		t.Error("expected error for hashfile with no valid hashes")
	}

	realFile := filepath.Join(dir, "real.hashes")
	if err := os.WriteFile(realFile, []byte("5f4dcc3b5aa765d61d8327deb882cf99\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "link.hashes")
	if err := os.Symlink(realFile, link); err != nil {
		if runtime.GOOS == "windows" {
			t.Skipf("symlink creation unavailable on Windows without privileges: %v", err)
		}
		t.Fatal(err)
	}
	if _, err := ReadInputFile(link, ParseInputOptions{}); err == nil {
		t.Error("expected symlink hashfile to be refused")
	}
}

func TestParseOutputAndRedaction(t *testing.T) {
	sha256Hash := "5e884898da28047151d0e56f8dc6292773603d0d6aabbdd62a11ef721d1542d8"
	md5Hash := "5f4dcc3b5aa765d61d8327deb882cf99"
	bcryptStrongCost := "$2b$10$N9qo8uLOickgx2ZMRZoMyeIjZAgcfl7p92ldGxad68LJZdL17lhWy"
	bcryptWeakCost := "$2b$05$abcdefghijklmnopqrstuuW4o2w8O7P3mF5K3F5x8Z4xQ7u8sV7uS"
	in := strings.Join([]string{
		"alice:" + sha256Hash,
		"bob:" + md5Hash,
		bcryptStrongCost,
		"alice:" + sha256Hash,
		"carol:" + bcryptWeakCost,
	}, "\n")
	parsed, err := ParseInput(strings.NewReader(in), ParseInputOptions{})
	if err != nil {
		t.Fatal(err)
	}

	reportJSON := `{
		"results": [
			{"mode": 1400, "exit_code": 0, "cracked_hashes": ["` + strings.ToUpper(sha256Hash) + `"]},
			{"mode": 0, "exit_code": 1, "cracked_hashes": ["` + md5Hash + `"]},
			{"mode": 3200, "exit_code": 0, "cracked_hashes": ["` + bcryptStrongCost + `", "` + bcryptWeakCost + `"]}
		]
	}`
	fs, err := Parse(strings.NewReader(reportJSON), ParseOptions{
		Plugin:     "hashcat",
		Family:     "credential-audit",
		TargetFile: "hashes.txt",
		Entries:    parsed.Entries,
	})
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	// Line 4 duplicates line 1 only in hash value, not line number, so all 5 lines produce findings.
	if len(fs) != 5 {
		t.Fatalf("got %d findings, want 5: %+v", len(fs), fs)
	}
	for _, f := range fs {
		if f.Family != "credential-audit" || f.Severity != findings.High || f.Verdict != findings.Tool {
			t.Errorf("unexpected finding metadata: %+v", f)
		}
		wantCWEs := []string{"CWE-521", "CWE-916"}
		if f.Location.StartLine == 3 {
			wantCWEs = []string{"CWE-521"}
		}
		if !slices.Equal(f.CWEs, wantCWEs) {
			t.Errorf("line %d CWEs = %v, want %v", f.Location.StartLine, f.CWEs, wantCWEs)
		}
		if f.Location.URI != "hashes.txt" || f.Fingerprint == "" {
			t.Errorf("location/fingerprint missing: %+v", f)
		}
		for _, raw := range []string{sha256Hash, md5Hash, bcryptStrongCost, bcryptWeakCost} {
			if strings.Contains(f.Message, raw) || strings.Contains(f.Snippet, raw) {
				t.Errorf("raw hash %q leaked into finding: %+v", raw, f)
			}
		}
	}

	// Tool error exit code must fail parsing.
	badExit := `{"results": [{"mode": 1400, "exit_code": 255, "cracked_hashes": [], "error": "opencl failure"}]}`
	if _, err := Parse(strings.NewReader(badExit), ParseOptions{Plugin: "hashcat", Family: "credential-audit", TargetFile: "hashes.txt", Entries: parsed.Entries}); err == nil {
		t.Error("expected error on non-0/1 hashcat exit code")
	}
}

func FuzzParse(f *testing.F) {
	f.Add([]byte(`{"results":[{"mode":1400,"exit_code":0,"cracked_hashes":["5e884898da28047151d0e56f8dc6292773603d0d6aabbdd62a11ef721d1542d8"]}]}`))
	f.Add([]byte(`{}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		entries := []InputEntry{{Line: 1, Account: "a", Hash: "5e884898da28047151d0e56f8dc6292773603d0d6aabbdd62a11ef721d1542d8", Mode: 1400}}
		_, _ = Parse(bytes.NewReader(data), ParseOptions{Plugin: "hashcat", Family: "credential-audit", TargetFile: "hashes.txt", Entries: entries})
	})
}

func FuzzParseInput(f *testing.F) {
	f.Add([]byte("alice:5f4dcc3b5aa765d61d8327deb882cf99\n$2b$10$N9qo8uLOickgx2ZMRZoMyeIjZAgcfl7p92ldGxad68LJZdL17lhWy\n"))
	f.Fuzz(func(t *testing.T, data []byte) {
		_, _ = ParseInput(bytes.NewReader(data), ParseInputOptions{})
	})
}
