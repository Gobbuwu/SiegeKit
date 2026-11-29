package authz

// TEMPORARY (PR #99 verification, removed before merge): with
// SIEGEKIT_DIAG_DIR set, a PUT, PATCH or DELETE answered with a page that
// is not read as a method the page ignored, and a Server Action whose
// page read changed once, write their answers and the slots that differ
// to that folder, to find why Porchlet's DELETE was not read as ignored.

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sync/atomic"
)

var diagN atomic.Int64

func diagDump(kind string, noise map[string]bool, x, y Answer, more ...Answer) {
	dir := os.Getenv("SIEGEKIT_DIAG_DIR")
	if dir == "" {
		return
	}
	n := diagN.Add(1)
	sx, sy := slots(x.Body), slots(y.Body)
	type d struct {
		Slot  string
		Noise bool
		X, Y  map[string]int
	}
	var ds []d
	for k := range differingSlots(sx, sy) {
		ds = append(ds, d{k, noise[k], sx[k], sy[k]})
	}
	var st []int
	for _, a := range append([]Answer{x, y}, more...) {
		st = append(st, a.Status)
	}
	b, _ := json.MarshalIndent(struct {
		Kind     string
		Statuses []int
		Diffs    []d
	}{kind, st, ds}, "", " ")
	base := filepath.Join(dir, fmt.Sprintf("%03d-%s", n, kind))
	_ = os.WriteFile(base+".json", b, 0o600)
	for i, a := range append([]Answer{x, y}, more...) {
		_ = os.WriteFile(fmt.Sprintf("%s-%d.html", base, i), a.Body, 0o600)
	}
}
