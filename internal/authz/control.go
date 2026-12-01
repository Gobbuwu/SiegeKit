package authz

import (
	"fmt"
	"net/url"
	"regexp"
	"strconv"
	"strings"
)

// The control protocol (ADR 0074 cards 9 and item 15). One place reads
// where a URL names an ID (mapIDs), swaps it for one that does not exist
// (controlPath) and maps it back in the control's answer (controlValues),
// and one function reads A's page, the control and A's page again in that
// order (observe). Every decision point (a read replay, a write's reads
// before, the method check) goes through observe, so a fix to the
// protocol reaches all of them (fresh review rounds 1 and 2 of PR #105:
// the clock before the control and the bad query pair were each fixed at
// one point only). TestControlOnly fails when another file calls these
// helpers.

// mapIDs is the one reading of where a URL names a value: each path
// segment, unescaped, with the noun of the segment before it (segNouns),
// and each query pair's value, split at & and ; and unescaped, with its
// key's noun (nounOf). A pair that does not decode is read raw, so it
// hides no other pair. f returns a new value for a place, or false to keep
// the place's raw text; the URL is rebuilt with every other byte as it
// was.
func mapIDs(p string, f func(noun, v string) (string, bool)) string {
	pathPart, query, hasQ := strings.Cut(p, "?")
	segs := strings.Split(pathPart, "/")
	nouns := segNouns(segs)
	for i, seg := range segs {
		v := seg
		if u, err := url.PathUnescape(seg); err == nil {
			v = u
		}
		if n, ok := f(nouns[i], v); ok {
			segs[i] = url.PathEscape(n)
		}
	}
	out := strings.Join(segs, "/")
	if !hasQ {
		return out
	}
	var b strings.Builder
	start := 0
	for i := 0; i <= len(query); i++ {
		if i < len(query) && query[i] != '&' && query[i] != ';' {
			continue
		}
		kv := query[start:i]
		if k, v, ok := strings.Cut(kv, "="); ok {
			key, val := k, v
			if u, err := url.QueryUnescape(k); err == nil {
				key = u
			}
			if u, err := url.QueryUnescape(v); err == nil {
				val = u
			}
			if n, ok := f(nounOf(key), val); ok {
				kv = k + "=" + url.QueryEscape(n)
			}
		}
		b.WriteString(kv)
		if i < len(query) {
			b.WriteByte(query[i])
		}
		start = i + 1
	}
	return out + "?" + b.String()
}

// hasID reports whether the path or query holds what looks like an object
// ID: a number, a UUID or a long hex string.
func hasID(p string) bool {
	found := false
	mapIDs(p, func(_, v string) (string, bool) {
		found = found || reID.MatchString(v)
		return "", false
	})
	return found
}

// controlSwap is p with every ID swapped for one of the same kind that
// does not exist (a number from 987654321, a UUID from a fixed one, a long
// hex string from ff…fe), and each swap as [swapped, original]; "" when p
// names no ID. Each distinct ID gets its own swapped value, never one of
// the URL's IDs, and a repeated ID the same one, so mapping the control's
// values back (controlValues) gives each echoed ID back to its own place:
// with one value for two IDs, an echo of the second was taken for A's
// data (fresh review round 3 of PR #105).
func controlSwap(p string) (string, [][2]string) {
	ids := map[string]bool{}
	mapIDs(p, func(_, v string) (string, bool) {
		if reID.MatchString(v) {
			ids[strings.ToLower(v)] = true
		}
		return "", false
	})
	if len(ids) == 0 {
		return "", nil
	}
	var swaps [][2]string
	to := map[string]string{}
	taken := map[string]bool{}
	cp := mapIDs(p, func(_, s string) (string, bool) {
		if !reID.MatchString(s) {
			return "", false
		}
		if t, ok := to[s]; ok {
			return t, true
		}
		var t string
		for k := 0; t == "" || ids[strings.ToLower(t)] || taken[t]; k++ {
			switch {
			case len(s) == 36 && strings.Count(s, "-") == 4:
				t = fmt.Sprintf("00000000-0000-4000-8000-%012x", 0xd0e5d+k)
			case strings.Trim(s, "0123456789") == "":
				t = strconv.Itoa(987654321 + k)
			default:
				t = strings.Repeat("f", len(s)-4) + fmt.Sprintf("%04x", 0xfffe-k)
			}
		}
		to[s], taken[t] = t, true
		swaps = append(swaps, [2]string{t, s})
		return t, true
	})
	return cp, swaps
}

// controlPath is controlSwap's URL.
func controlPath(p string) string {
	cp, _ := controlSwap(p)
	return cp
}

// controlValues is every value of the control answer k to A's request for
// path p, or nil when it is not a clear answer (clearAnswer): an error, a
// 429 or a 5xx says nothing about what an object's page shows. Each ID the
// control swapped is mapped back to A's in its values, so the ID the page
// echoes is not taken for A's data (fresh review round 2 of PR #105,
// R2-1).
func controlValues(p string, k Answer) map[string]bool {
	if !clearAnswer(k) {
		return nil
	}
	_, swaps := controlSwap(p)
	var pairs []string
	for _, sw := range swaps {
		pairs = append(pairs, canonID(sw[0]), canonID(sw[1]))
	}
	back := strings.NewReplacer(pairs...) // every swap at once
	vals := map[string]bool{}
	for _, vs := range slots(k.Body) {
		for v := range vs {
			vals[back.Replace(canonID(v))] = true
		}
	}
	return vals
}

// reHexID finds a UUID or a long hex string inside a value.
var reHexID = regexp.MustCompile(`[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}|[0-9a-fA-F]{16,}`)

// canonID is v with every UUID and long hex string in lower case, the one
// form the control's values and A's are compared in: a page may echo an
// ID in another case than its URL names it, and an echo must not read as
// A's data (fresh review round 3 of PR #105).
func canonID(v string) string {
	return reHexID.ReplaceAllStringFunc(v, strings.ToLower)
}

// observation is A's two reads of one URL with the control read between
// them: the noise of the two reads spans the moment the control was read,
// so a clock that moves before the control is noise, not a value the
// control lacks (fresh review round 1 of PR #105, M4; round 2, R2-2).
type observation struct {
	path                   string
	first, control, second Answer
	noise                  noiseSet
	noiseOK                bool
}

// observe reads, after A's first read of p, the control (only when guess:
// a local target, ADR 0074 item 15, and p names an ID) and then p again.
// On an error it returns what it read so far.
func observe(first Answer, p string, guess bool, get func(path string) (Answer, error)) (o observation, err error) {
	o = observation{path: p, first: first}
	if cp := controlPath(p); guess && cp != "" {
		if o.control, err = get(cp); err != nil {
			return o, err
		}
	}
	if o.second, err = get(p); err != nil {
		return o, err
	}
	o.noise, o.noiseOK = contentNoise(first, o.second)
	return o, nil
}

// basis is what a comparison with the first read rests on.
func (o observation) basis() basis {
	return basisFor(o.path, o.noise, controlValues(o.path, o.control))
}

// controlUsable reports whether the control tells A's data apart: it got
// a clear answer and does not show every value of A's outside the noise.
// A control that shows A's own answer means the swapped value selects
// nothing (a cache-buster, or a page that is the same for every ID); one
// with no clear answer, or none read (a deployed target), says nothing.
func (o observation) controlUsable() bool {
	return clearAnswer(o.control) && o.basis().holdsData(o.first)
}
