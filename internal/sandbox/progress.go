package sandbox

import (
	"bytes"
	"errors"
	"hash/maphash"
	"io"
	"os"
	"regexp"
	"sync"
	"syscall"
	"time"
)

// pullStall is how long a pull may show no progress before it is ended
// (ADR 0086): 29 times the longest quiet time measured on a real pull
// (10.4 s, Podman committing ZAP's layers after the last byte). Only a
// pull that stops moving is ended, never a slow one.
var pullStall = 5 * time.Minute

// errNoProgress is the cause of a pull ended by pullStall.
var errNoProgress = errors.New("no download progress")

// stallError is a pull ended by pullStall: the image, how long, and the
// engine's last line. Pull repeats it and types the last as a timeout.
type stallError struct{ msg string }

func (s stallError) Error() string { return s.msg }

var (
	// escape is a terminal control sequence: CSI (cursor moves, line
	// clears), OSC (titles, ended by BEL or ST) or a two-byte escape.
	escape = regexp.MustCompile(`\x1b\[[0-?]*[ -/]*[@-~]|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)?|\x1b[@-Z\\-_]`)
	// moving is text that changes while no byte arrives: a speed
	// ("3.8 MiB/s", frozen or decaying in a stall). A timer is kept:
	// Docker's "Extracting 3 s" ticks while it writes a layer to disk,
	// which is progress, and neither engine showed one in a stall.
	moving = regexp.MustCompile(`\d+(?:\.\d+)?\s*[kKMGT]?i?B/s`)
)

// lineMax bounds a line kept while waiting for its end.
const lineMax = 4 << 10

// seenMax bounds the lines remembered (by hash); past it they are
// forgotten, which can only make a stall look like progress once.
const seenMax = 100_000

// seenFor is how long a line counts as seen: one shown again after that is
// progress. Podman redraws its bars every 0.15 s or so, so a stalled bar
// is never unseen that long; a layer that starts again from 0 (a registry
// that ignored a resumed download's Range, fresh review of PR #124)
// repeats lines last shown longer ago, and its bytes count again.
const seenFor = 10 * time.Second

var seenSeed = maphash.MakeSeed()

// progress reads a pull's terminal output (ADR 0086). Progress is a line,
// with its control sequences and speeds taken out, that was not
// seen before: Docker writes nothing while a download stalls, and Podman
// redraws the same bars. tail keeps the lines without control sequences,
// for the engine's error line (ADR 0081).
type progress struct {
	mu      sync.Mutex
	partial []byte
	seen    map[uint64]time.Time // when each line was last shown
	now     func() time.Time
	tail    tailBuffer
	moved   chan struct{}
	readErr error // a read error other than the output's end
}

func newProgress() *progress {
	return &progress{seen: map[uint64]time.Time{}, now: time.Now, moved: make(chan struct{}, 1)}
}

// readFrom reads f until it fails: EIO on Linux once every copy of the
// terminal end is closed, EOF on macOS, or the caller's Close. Any other
// error is kept for the stall message: the engine then blocks on a full
// terminal and the pull ends as stalled.
func (p *progress) readFrom(f *os.File) {
	b := make([]byte, 32<<10)
	for {
		n, err := f.Read(b)
		p.write(b[:n])
		if err != nil {
			p.mu.Lock()
			if !errors.Is(err, io.EOF) && !errors.Is(err, syscall.EIO) && !errors.Is(err, os.ErrClosed) {
				p.readErr = err
			}
			p.mu.Unlock()
			p.end()
			return
		}
	}
}

func (p *progress) write(b []byte) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.partial = append(p.partial, b...)
	start := 0
	for {
		i := bytes.IndexAny(p.partial[start:], "\r\n")
		if i < 0 {
			break
		}
		p.line(p.partial[start : start+i])
		start += i + 1
	}
	// The unended rest moves to the front: one buffer for the whole pull.
	p.partial = p.partial[:copy(p.partial, p.partial[start:])]
	if len(p.partial) > lineMax {
		p.line(p.partial)
		p.partial = p.partial[:0]
	}
}

// end takes a last line that has no line end.
func (p *progress) end() {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.line(p.partial)
	p.partial = nil
}

// line takes one line; b is only read (it may be p.partial's).
func (p *progress) line(b []byte) {
	text := b
	if bytes.IndexByte(text, 0x1b) >= 0 {
		text = escape.ReplaceAll(text, nil)
	}
	text = bytes.TrimSpace(text)
	if len(text) == 0 {
		return
	}
	_, _ = p.tail.Write(text)
	_, _ = p.tail.Write([]byte{'\n'})
	moved := text
	if bytes.Contains(moved, []byte("B/s")) {
		moved = bytes.TrimSpace(moving.ReplaceAll(moved, nil))
	}
	if len(moved) == 0 {
		return
	}
	key := maphash.Bytes(seenSeed, moved)
	now := p.now()
	last, ok := p.seen[key]
	if !ok && len(p.seen) >= seenMax {
		clear(p.seen)
	}
	p.seen[key] = now
	if ok && now.Sub(last) < seenFor {
		return
	}
	select {
	case p.moved <- struct{}{}:
	default:
	}
}

// output is the text read so far, and a read error other than its end.
func (p *progress) output() (string, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.tail.String(), p.readErr
}
