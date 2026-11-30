package errkind

import (
	"context"
	"errors"
	"fmt"
	"go/scanner"
	"go/token"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

// Every outcome is reached from the facts a request ends with.
func TestOutcomeOf(t *testing.T) {
	reached := map[Outcome]bool{}
	for _, c := range []struct {
		r    Request
		want Outcome
	}{
		{Request{Status: 200}, Answered},
		{Request{Status: 404}, Answered},
		{Request{Status: 401}, Answered},
		{Request{Status: 302}, Answered},
		{Request{Status: 499}, Answered},
		{Request{Status: 500}, ServerError},
		{Request{Status: 503}, ServerError},
		{Request{Status: 408}, TryAgain},
		{Request{Status: 429}, TryAgain},
		{Request{Status: 200, Err: fmt.Errorf("%w 10 bytes", ErrTooLarge)}, TooLarge},
		{Request{Err: context.DeadlineExceeded}, Timeout},
		{Request{Err: fmt.Errorf("dial: %w", syscall.ECONNREFUSED)}, Refused},
		{Request{Err: fmt.Errorf("read: %w", syscall.ECONNRESET)}, Reset},
		{Request{Err: errors.New("EOF")}, NoAnswer},
		// A cancel is the tool's only when its side ended.
		{Request{Err: context.Canceled}, NoAnswer},
		{Request{Err: context.Canceled, ToolClosed: true}, ToolGaveUp},
		{Request{Err: fmt.Errorf("read: %w", syscall.ECONNRESET), ToolClosed: true}, Reset},
		{Request{Err: fmt.Errorf("read: %w", syscall.ECONNRESET), BodyFailed: true}, ToolGaveUp},
	} {
		if got := OutcomeOf(c.r); got != c.want {
			t.Errorf("%+v: %v, want %v", c.r, got, c.want)
		}
		reached[c.want] = true
	}
	for o := Outcome(0); o < NumOutcomes; o++ {
		if !reached[o] {
			t.Errorf("outcome %d has no case", o)
		}
	}
	// What each outcome means for its consumers.
	for o := Outcome(0); o < NumOutcomes; o++ {
		unanswered := o == Timeout || o == Refused || o == Reset || o == NoAnswer
		if o.Unanswered() != unanswered || o.TargetFailed() != (unanswered || o == ServerError) ||
			o.Inconclusive() != (o != Answered && o != ToolGaveUp) {
			t.Errorf("outcome %d: unanswered %v, target failed %v, inconclusive %v", o, o.Unanswered(), o.TargetFailed(), o.Inconclusive())
		}
	}
}

// TestOneOutcomeRule fails when a consumer of request outcomes (the proxy
// and its stop, public-maps, the report and the runner that copies the
// proxy's counts) decides one itself instead of calling OutcomeOf: a
// status compared with 500, 408 or 429, those statuses by name, or an
// error kind read with Of (fresh reviews of PR #102 found the same answer
// judged differently in three places).
func TestOneOutcomeRule(t *testing.T) {
	root := filepath.Join("..", "..")
	var files []string
	for _, dir := range []string{"internal/egress", "internal/publicmaps", "internal/report"} {
		m, err := filepath.Glob(filepath.Join(root, dir, "*.go"))
		if err != nil || len(m) == 0 {
			t.Fatalf("%s: %v", dir, err)
		}
		files = append(files, m...)
	}
	files = append(files, filepath.Join(root, "internal/runner/url.go"), filepath.Join(root, "internal/runner/active.go"))
	checked := 0
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		src, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		checked++
		for _, d := range outcomeDecisions(src) {
			t.Errorf("%s: %s decides a request outcome; use errkind.OutcomeOf", f, d)
		}
	}
	if checked < 5 {
		t.Fatalf("checked %d files", checked)
	}
	// The rule finds what it is for.
	if d := outcomeDecisions([]byte("package x\nfunc f(s int, e error) bool { _ = errkind.Of(e); return s >= 500 || s == http.StatusTooManyRequests || s == 408 }\n")); len(d) != 4 {
		t.Errorf("found %v, want 4", d)
	}
	if d := outcomeDecisions([]byte("package x\n// 429 and >= 500 in a comment\nvar s = \"408 or 500\"\n")); len(d) != 0 {
		t.Errorf("found %v in comments and strings", d)
	}
}

// outcomeDecisions lists the outcome decisions in Go source, outside
// comments and strings.
func outcomeDecisions(src []byte) []string {
	fs := token.NewFileSet()
	var s scanner.Scanner
	s.Init(fs.AddFile("", fs.Base(), len(src)), src, nil, 0)
	var out []string
	var prev [2]string
	for {
		pos, tok, lit := s.Scan()
		if tok == token.EOF {
			return out
		}
		text := lit
		if text == "" {
			text = tok.String()
		}
		switch {
		case tok == token.INT && (lit == "500" || lit == "408" || lit == "429"):
			out = append(out, fmt.Sprintf("%s %s at %d", prev[1], lit, pos))
		case tok == token.IDENT && (lit == "StatusTooManyRequests" || lit == "StatusRequestTimeout"):
			out = append(out, fmt.Sprintf("%s at %d", lit, pos))
		case tok == token.IDENT && lit == "Of" && prev[0] == "errkind" && prev[1] == ".":
			out = append(out, fmt.Sprintf("errkind.Of at %d", pos))
		}
		prev[0], prev[1] = prev[1], text
	}
}
