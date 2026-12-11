package gitleaks

import (
	"bytes"
	"strings"
	"testing"
)

func TestReadLogDir(t *testing.T) {
	log := strings.Join([]string{
		`10:00AM DBG skipping binary file mime_type=image/png path=assets/logo.png`,
		`10:00AM DBG skipping binary file mime_type=application/gzip path=dist/pkg.tgz`,
		`10:00AM DBG skipping binary file mime_type=application/octet-stream path=.git/objects/pack/pack-1.idx`,
		`10:00AM DBG skipping symlink path=link.txt`,
		`10:00AM DBG skipping archive: exceeds max archive depth path=deep/a.zip/b.zip/c.zip`,
		`10:00AM WRN could not open archive inner file error="zip: unsupported compression algorithm" path=test/files/passwordProtected.zip`,
		`10:00AM DBG skipping file: too large path=data/dump.sql size=20000000`,
		`10:00AM DBG skipping fragment: size max-size=1048576 size=2097152`,
		`10:00AM DBG skipping empty file path=empty.txt`,
		`10:00AM DBG skipping file: global allowlist path=vendor/foo.go`,
		`10:00AM DBG skipping directory: global allowlist path=node_modules`,
		`10:00AM INF scan completed in 50ms`,
	}, "\n")
	sum, err := ReadLog(strings.NewReader(log), "/target", false)
	if err != nil {
		t.Fatal(err)
	}
	if sum.Aborted || len(sum.Problems) != 0 {
		t.Fatalf("unexpected aborted=%v problems=%v", sum.Aborted, sum.Problems)
	}
	want := []Skipped{
		{Kind: KindBinary, Path: "assets/logo.png", Detail: "image/png"},
		{Kind: KindBinary, Path: "dist/pkg.tgz", Detail: "application/gzip"},
		{Kind: KindSymlink, Path: "link.txt"},
		{Kind: KindTooDeep, Path: "deep/a.zip/b.zip/c.zip", Detail: "archive nested deeper than 2 levels"},
		{Kind: KindNotParsed, Path: "test/files/passwordProtected.zip", Detail: "could not read archive"},
		{Kind: KindTooLarge, Path: "data/dump.sql"},
		{Kind: KindTooLarge, Path: "."},
	}
	if len(sum.Skipped) != len(want) {
		t.Fatalf("got %d skipped: %+v\nwant %+v", len(sum.Skipped), sum.Skipped, want)
	}
	for i, w := range want {
		if sum.Skipped[i] != w {
			t.Errorf("skipped[%d] = %+v, want %+v", i, sum.Skipped[i], w)
		}
	}
}

func TestReadLogHistoryAndErrors(t *testing.T) {
	t.Run("commits scanned", func(t *testing.T) {
		log := "10:00AM INF 3 commits scanned.\n10:00AM INF scan completed in 12ms\n"
		sum, err := ReadLog(strings.NewReader(log), "/target", true)
		if err != nil {
			t.Fatal(err)
		}
		if !sum.SawCommitsLine || sum.CommitsScanned != 3 || sum.Aborted {
			t.Fatalf("got %+v", sum)
		}
	})
	t.Run("command aborted", func(t *testing.T) {
		log := "10:00AM DBG command aborted cmd=\"git -C . log -p -U0 --all\" error=\"signal: killed\"\n10:00AM INF 2503 commits scanned.\n"
		sum, err := ReadLog(strings.NewReader(log), "/target", true)
		if err != nil {
			t.Fatal(err)
		}
		if !sum.Aborted || !sum.SawCommitsLine || sum.CommitsScanned != 2503 {
			t.Fatalf("got %+v", sum)
		}
	})
	t.Run("permission and partial scan problems", func(t *testing.T) {
		log := "10:00AM ERR could not get info error=\"permission denied\" path=\"/target/secret.env\"\n10:00AM WRN partial scan completed in 1s\n"
		sum, err := ReadLog(strings.NewReader(log), "/target", false)
		if err != nil {
			t.Fatal(err)
		}
		if len(sum.Problems) != 2 {
			t.Fatalf("problems = %v", sum.Problems)
		}
		for _, p := range sum.Problems {
			if strings.Contains(p, "/target/") {
				t.Errorf("problem leaks mount path: %q", p)
			}
		}
	})
	t.Run("no commits scanned", func(t *testing.T) {
		log := "10:00AM INF no commits scanned\n"
		sum, err := ReadLog(strings.NewReader(log), "/target", true)
		if err != nil {
			t.Fatal(err)
		}
		if !sum.SawCommitsLine || sum.CommitsScanned != 0 {
			t.Fatalf("got %+v", sum)
		}
	})
	t.Run("archive blob and read/git errors", func(t *testing.T) {
		log := strings.Join([]string{
			`10:00AM ERR could not read archive blob error="bad object" path=old/bundle.zip`,
			`10:00AM ERR error="could not read file: brotli: corrupt input" path="/target/angular/angular/.browserslistrc"`,
			`10:00AM ERR error="could not read file: open /target/backup.zstd: permission denied" path="/target/backup.zstd"`,
			`10:00AM ERR error="could not read file: read /target/data.bzip2: input/output error" path="/target/data.bzip2"`,
			`10:00AM ERR error="could not read file: i/o error" path="/target/broken.txt"`,
			`10:00AM WRN skipping directory error="permission denied" path="/target/private"`,
			`10:00AM ERR failed scan directory error="walk failed"`,
			`10:00AM ERR [git] fatal: bad object HEAD`,
			`10:00AM ERR [git] fatal: bad ref refs/heads/global allowlist`,
		}, "\n")
		sum, err := ReadLog(strings.NewReader(log), "/target", true)
		if err != nil {
			t.Fatal(err)
		}
		wantSkipped := []Skipped{
			{Kind: KindNotParsed, Path: "old/bundle.zip", Detail: "could not read archive"},
			{Kind: KindNotParsed, Path: "angular/angular/.browserslistrc", Detail: "could not read archive"},
		}
		if len(sum.Skipped) != len(wantSkipped) || sum.Skipped[0] != wantSkipped[0] || sum.Skipped[1] != wantSkipped[1] {
			t.Fatalf("skipped = %+v, want %+v", sum.Skipped, wantSkipped)
		}
		if len(sum.Problems) != 7 {
			t.Fatalf("problems (%d) = %v, want 7", len(sum.Problems), sum.Problems)
		}
	})
	t.Run("filename spoofing and git warnings", func(t *testing.T) {
		longName := strings.Repeat("c", 1100) + ".tgz"
		log := strings.Join([]string{
			`10:00AM DBG skipping binary file mime_type=application/gzip path="command aborted.tgz"`,
			`10:00AM DBG skipping binary file mime_type=application/gzip path="global allowlist/app.tgz"`,
			`10:00AM DBG skipping binary file mime_type=application/gzip path="0 commits scanned.tgz"`,
			`10:00AM WRN could not open archive inner file error="bad path=fake.zip" path="\x1b[31m/target/real.zip"`,
			`10:00AM DBG skipping binary file mime_type=application/gzip path="/target/` + longName + `"`,
			`10:00AM WRN [git] warning: inexact rename detection was skipped`,
			`10:00AM ERR [git] hint: use --remerge-diff`,
			`10:00AM INF scan completed in 10ms`,
		}, "\n")
		sum, err := ReadLog(strings.NewReader(log), "/target", false)
		if err != nil {
			t.Fatal(err)
		}
		if sum.Aborted || sum.SawCommitsLine || len(sum.Problems) != 0 {
			t.Fatalf("unexpected aborted=%v sawCommits=%v problems=%v", sum.Aborted, sum.SawCommitsLine, sum.Problems)
		}
		if len(sum.Skipped) != 5 {
			t.Fatalf("got %d skipped: %+v", len(sum.Skipped), sum.Skipped)
		}
		if sum.Skipped[0].Path != "command aborted.tgz" || sum.Skipped[1].Path != "global allowlist/app.tgz" || sum.Skipped[2].Path != "0 commits scanned.tgz" || sum.Skipped[3].Path != "real.zip" {
			t.Fatalf("unexpected paths: %+v", sum.Skipped)
		}
		if len([]rune(sum.Skipped[4].Path)) > 1024 {
			t.Fatalf("long path not capped: %d", len([]rune(sum.Skipped[4].Path)))
		}
	})
}

func FuzzGitleaksLog(f *testing.F) {
	f.Add([]byte("10:00AM DBG skipping binary file mime_type=image/png path=a.png\n10:00AM INF 3 commits scanned.\n"))
	f.Add([]byte("10:00AM DBG command aborted cmd=\"git log\" error=\"signal: killed\"\n"))
	f.Fuzz(func(t *testing.T, b []byte) {
		for _, hist := range []bool{false, true} {
			sum, err := ReadLog(bytes.NewReader(b), "/target", hist)
			if err != nil {
				continue
			}
			for _, s := range sum.Skipped {
				if s.Path == "" || strings.ContainsRune(s.Path, 0x1b) || len([]rune(s.Path)) > 1024 {
					t.Fatalf("unsanitized path in %+v", s)
				}
				for _, r := range s.Path {
					if r < 0x20 || (r >= 0x7f && r < 0xa0) {
						t.Fatalf("control rune %U in %+v", r, s)
					}
				}
			}
		}
	})
}
