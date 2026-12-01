//go:build zzmeasure

// Temporary (remove before merge): measures the 618 answers through Fetch
// for the pinned ffuf files, with and without a query that asks github.com
// for a fresh redirect (ADR 0079).
package files

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"os"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Gobbuwu/SiegeKit/internal/manifest"
)

type zzLog struct {
	mu     sync.Mutex
	status []string  // every answer: host + status
	ages   []float64 // github.com redirect age in seconds
}

type zzRT struct {
	next http.RoundTripper
	log  *zzLog
}

func (z zzRT) RoundTrip(r *http.Request) (*http.Response, error) {
	resp, err := z.next.RoundTrip(r)
	z.log.mu.Lock()
	defer z.log.mu.Unlock()
	if err != nil {
		z.log.status = append(z.log.status, r.URL.Host+" error "+err.Error())
		return resp, err
	}
	z.log.status = append(z.log.status, r.URL.Host+" "+resp.Status)
	if r.URL.Host == "github.com" {
		if d, perr := http.ParseTime(resp.Header.Get("Date")); perr == nil {
			z.log.ages = append(z.log.ages, time.Since(d).Seconds())
		}
	}
	return resp, err
}

func TestZZMeasure(t *testing.T) {
	n, _ := strconv.Atoi(os.Getenv("ZZ_N"))
	pause, _ := time.ParseDuration(os.Getenv("ZZ_PAUSE"))
	opts := strings.Fields(os.Getenv("ZZ_OPTS"))
	arts := map[string]manifest.Artifact{
		"amd64": {Platform: "linux/amd64", Kind: "archive", Ref: "https://github.com/ffuf/ffuf/releases/download/v2.3.0/ffuf_2.3.0_linux_amd64.tar.gz", SHA256: "b2a3c725fcb9da175159682f54d6e9149f2905b00d84d155e7efc5d599975ceb", Size: 4367536},
		"arm64": {Platform: "linux/arm64", Kind: "archive", Ref: "https://github.com/ffuf/ffuf/releases/download/v2.3.0/ffuf_2.3.0_linux_arm64.tar.gz", SHA256: "e2d712615d53da797ee929006e41f2df5a7960a5353133db9c150ddaa22ae4e8", Size: 3950470},
	}
	a := arts[runtime.GOARCH]
	type out struct {
		Option   string
		I        int
		Err      string
		Statuses []string
		Ages     []float64
		Secs     float64
	}
	enc := json.NewEncoder(os.Stdout)
	for i := 0; i < n; i++ {
		time.Sleep(pause)
		for _, opt := range opts {
			b := a
			if opt == "query" {
				r := make([]byte, 8)
				rand.Read(r)
				b.Ref += "?siegekit=" + hex.EncodeToString(r)
			}
			log := &zzLog{}
			c := Client()
			c.Transport = zzRT{http.DefaultTransport, log}
			root := t.TempDir()
			start := time.Now()
			err := Fetch(context.Background(), c, root, b)
			o := out{Option: opt, I: i, Statuses: log.status, Ages: log.ages, Secs: time.Since(start).Seconds()}
			if err != nil {
				o.Err = err.Error()
			} else if !Installed(root, b) {
				o.Err = "not installed"
			}
			enc.Encode(o)
			os.RemoveAll(root)
		}
	}
}
