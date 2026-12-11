package logparse

import (
	"bytes"
	"strings"
	"testing"
)

func TestStripANSI(t *testing.T) {
	plain := "hello world"
	if got := StripANSI(plain); got != plain {
		t.Fatalf("plain = %q, want %q", got, plain)
	}
	in := "\x1b[31mERR\x1b[0m \x1b]0;title\x07ok\x1b]2;osc\x1b\\!"
	if got := StripANSI(in); got != "ERR ok!" {
		t.Fatalf("got %q, want %q", got, "ERR ok!")
	}
}

func TestCleanPath(t *testing.T) {
	in := "\x1b[31m/target/app/\x1b[0mbad\r\n\x00file\x7f.py"
	if got := CleanPath(in, "/target"); got != "app/badfile.py" {
		t.Fatalf("got %q, want %q", got, "app/badfile.py")
	}
	if got := CleanPath("\x00/target/app.py", "/target"); got != "app.py" {
		t.Fatalf("leading NUL = %q, want %q", got, "app.py")
	}
	if got := CleanPath("  /target/.git/index  ", "/target"); got != ".git/index" {
		t.Fatalf("leading space = %q, want %q", got, ".git/index")
	}
	if got := CleanPath("/target/\x00", "/target"); got != "" {
		t.Fatalf("mount root = %q, want empty", got)
	}
	long := strings.Repeat("a", MaxPathRunes+50)
	if got := CleanPath(long, ""); len([]rune(got)) != MaxPathRunes {
		t.Fatalf("len = %d, want %d", len([]rune(got)), MaxPathRunes)
	}
}

func TestCleanText(t *testing.T) {
	in := "\x1b[33m/target/app.py:\tbad\n\x00syntax\x1b[0m"
	if got := CleanText(in, "/target", 200); got != "app.py: bad syntax" {
		t.Fatalf("got %q, want %q", got, "app.py: bad syntax")
	}
	long := strings.Repeat("x", 25)
	if got := CleanText(long, "", 10); got != "xxxxxxxxxx…" {
		t.Fatalf("got %q, want truncated", got)
	}
}

func TestSplitZerologLine(t *testing.T) {
	cases := []struct {
		in     string
		level  string
		msg    string
		fields string
	}{
		{
			in:     `10:00AM DBG skipping binary file mime_type=application/gzip path="command aborted.tgz"`,
			level:  "DBG",
			msg:    "skipping binary file",
			fields: `mime_type=application/gzip path="command aborted.tgz"`,
		},
		{
			in:     `10:00AM DBG command aborted cmd="git -C . log" error="signal: killed"`,
			level:  "DBG",
			msg:    "command aborted",
			fields: `cmd="git -C . log" error="signal: killed"`,
		},
		{
			in:     `10:00AM INF 3 commits scanned.`,
			level:  "INF",
			msg:    "3 commits scanned.",
			fields: "",
		},
		{
			in:     `10:00AM ERR error="could not read file: i/o error" path="/target/broken.txt"`,
			level:  "ERR",
			msg:    "",
			fields: `error="could not read file: i/o error" path="/target/broken.txt"`,
		},
		{
			in:     `10:00AM WRN [git] warning: option=value ignored`,
			level:  "WRN",
			msg:    "[git] warning: option=value ignored",
			fields: "",
		},
	}
	for _, tc := range cases {
		lvl, msg, fields := SplitZerologLine(tc.in)
		if lvl != tc.level || msg != tc.msg || fields != tc.fields {
			t.Errorf("SplitZerologLine(%q) = (%q, %q, %q), want (%q, %q, %q)",
				tc.in, lvl, msg, fields, tc.level, tc.msg, tc.fields)
		}
	}
}

func TestExtractField(t *testing.T) {
	// Quote-aware: path=fake inside error="..." must be ignored.
	fields := `error="failed path=fake.txt \"quoted\"" path="/target/real file.txt" mime_type=application/gzip`
	if got := ExtractField(fields, "path"); got != "/target/real file.txt" {
		t.Fatalf("path = %q, want %q", got, "/target/real file.txt")
	}
	if got := ExtractField(fields, "error"); got != `failed path=fake.txt "quoted"` {
		t.Fatalf("error = %q", got)
	}
	if got := ExtractField(fields, "mime_type"); got != "application/gzip" {
		t.Fatalf("mime_type = %q", got)
	}
	if got := ExtractField(fields, "missing"); got != "" {
		t.Fatalf("missing = %q", got)
	}
	// Escaped ANSI inside quoted string is unquoted so callers can sanitize it.
	if got := ExtractField(`file_path="\x1b[31mbad.lock"`, "file_path"); got != "\x1b[31mbad.lock" {
		t.Fatalf("escaped = %q", got)
	}
}

func TestScanLines(t *testing.T) {
	t.Run("truncates overlong lines without error", func(t *testing.T) {
		long := strings.Repeat("a", 500)
		in := "first\r\n" + long + "\nlast"
		var got []string
		err := ScanLines(strings.NewReader(in), 4096, 64, func(line string) bool {
			got = append(got, line)
			return true
		})
		if err != nil {
			t.Fatal(err)
		}
		if len(got) != 3 || got[0] != "first" || len(got[1]) != 64 || got[2] != "last" {
			t.Fatalf("got %q", got)
		}
	})
	t.Run("rejects input exceeding maxBytes", func(t *testing.T) {
		err := ScanLines(bytes.NewReader(bytes.Repeat([]byte("a"), 101)), 100, 64, func(string) bool {
			return true
		})
		if err == nil {
			t.Fatal("expected size error")
		}
	})
	t.Run("accepts input at exact maxBytes", func(t *testing.T) {
		var n int
		err := ScanLines(bytes.NewReader(bytes.Repeat([]byte("a"), 100)), 100, 200, func(line string) bool {
			n += len(line)
			return true
		})
		if err != nil || n != 100 {
			t.Fatalf("err=%v n=%d", err, n)
		}
	})
	t.Run("early stop", func(t *testing.T) {
		var count int
		err := ScanLines(strings.NewReader("a\nb\nc\n"), 100, 64, func(string) bool {
			count++
			return false
		})
		if err != nil || count != 1 {
			t.Fatalf("err=%v count=%d", err, count)
		}
	})
}
