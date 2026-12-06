package sandbox

import (
	"bytes"
	"errors"
	"hash/maphash"
	"os"
	"regexp"
	"sync"
	"time"
)

// pullStall is how long a pull may show no progress before it is ended
// (ADR 0086): 29 times the longest quiet time measured on a real pull
// (10.4 s, Podman committing ZAP's layers after the last byte). Only a
// pull that stops moving is ended, never a slow one.
var pullStall = 5 * time.Minute

// errNoProgress is the cause of a pull ended by pullStall.
var errNoProgress = errors.New("no download progress")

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

// seenMax bounds the lines remembered (by hash, 8 bytes each); past it
// they are forgotten, which can only make a stall look like progress once.
const seenMax = 100_000

var seenSeed = maphash.MakeSeed()

// progress reads a pull's terminal output (ADR 0086). Progress is a line,
// with its control sequences and speeds taken out, that was not
// seen before: Docker writes nothing while a download stalls, and Podman
// redraws the same bars. tail keeps the lines without control sequences,
// for the engine's error line (ADR 0081).
type progress struct {
	mu      sync.Mutex
	partial []byte
	seen    map[uint64]struct{}
	tail    tailBuffer
	moved   chan struct{}
}

func newProgress() *progress {
	return &progress{seen: map[uint64]struct{}{}, moved: make(chan struct{}, 1)}
}

// readFrom reads f until it fails: EIO on Linux once every copy of the
// terminal end is closed, or the caller's Close.
func (p *progress) readFrom(f *os.File) {
	b := make([]byte, 32<<10)
	for {
		n, err := f.Read(b)
		p.write(b[:n])
		if err != nil {
			p.end()
			return
		}
	}
}

func (p *progress) write(b []byte) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.partial = append(p.partial, b...)
	for {
		i := bytes.IndexAny(p.partial, "\r\n")
		if i < 0 {
			break
		}
		p.line(p.partial[:i])
		p.partial = p.partial[i+1:]
	}
	if len(p.partial) > lineMax {
		p.line(p.partial)
		p.partial = nil
	}
	p.partial = append([]byte(nil), p.partial...)
}

// end takes a last line that has no line end.
func (p *progress) end() {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.line(p.partial)
	p.partial = nil
}

func (p *progress) line(b []byte) {
	text := bytes.TrimSpace(escape.ReplaceAll(b, nil))
	if len(text) == 0 {
		return
	}
	p.tail.Write(append(text, '\n'))
	moved := bytes.TrimSpace(moving.ReplaceAll(text, nil))
	if len(moved) == 0 {
		return
	}
	key := maphash.Bytes(seenSeed, moved)
	if _, ok := p.seen[key]; ok {
		return
	}
	if len(p.seen) >= seenMax {
		clear(p.seen)
	}
	p.seen[key] = struct{}{}
	select {
	case p.moved <- struct{}{}:
	default:
	}
}

// output is the text read so far.
func (p *progress) output() string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.tail.String()
}
