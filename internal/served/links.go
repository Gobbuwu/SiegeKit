package served

import (
	"bytes"
	"mime"
	"strings"

	"github.com/Gobbuwu/SiegeKit/internal/htmltag"
)

// Link is a reference to a file found in a page.
type Link struct {
	Kind Kind
	Ref  string // as written in the page, entities decoded
}

// maxRef caps the length of a reference that is followed.
const maxRef = 2048

// Links returns the scripts, styles and JSON files that an HTML page links:
// <script src>, and <link href> with rel stylesheet, modulepreload,
// manifest, or preload and prefetch with as script, style or fetch; and
// the pages it links, <a href> and <area href>, as Page (ADR 0088). It
// reads the page as a browser's tokenizer would, closely enough for links:
// comments and the content of <script> and <style> are skipped, and
// attribute values may be quoted or not. It never fails; text it cannot
// read is skipped. long holds the links whose reference is longer than
// maxRef, each with its first maxRef bytes.
func Links(page []byte) (out, long []Link) {
	lower := htmltag.Lower(page)
	for i := 0; i < len(page); {
		j := bytes.IndexByte(page[i:], '<')
		if j < 0 {
			break
		}
		i += j
		if bytes.HasPrefix(page[i:], []byte("<!--")) {
			k := bytes.Index(page[i+4:], []byte("-->"))
			if k < 0 {
				break
			}
			i += 4 + k + 3
			continue
		}
		name, attrs, cut, end := htmltag.Read(page, lower, i, maxRef)
		for k, v := range attrs {
			attrs[k] = strings.TrimSpace(v)
		}
		i = end
		switch name {
		case "script", "style":
			if name == "script" {
				if ref := attrs["src"]; ref != "" {
					out = append(out, Link{Script, ref})
				} else if head, ok := cut["src"]; ok {
					long = append(long, Link{Script, head})
				}
			}
			// The content is not HTML: skip to the closing tag.
			k := bytes.Index(lower[i:], []byte("</"+name))
			if k < 0 {
				return out, long
			}
			i += k
		case "a", "area":
			if ref := attrs["href"]; ref != "" {
				out = append(out, Link{Page, ref})
			} else if head, ok := cut["href"]; ok {
				long = append(long, Link{Page, head})
			}
		case "link":
			if k := linkKind(attrs["rel"], attrs["as"]); k != "" {
				if ref := attrs["href"]; ref != "" {
					out = append(out, Link{k, ref})
				} else if head, ok := cut["href"]; ok {
					long = append(long, Link{k, head})
				}
			}
		}
	}
	return out, long
}

// InlineScripts returns the non-empty bodies of inline JavaScript <script>
// elements in page (those with no src attribute and an empty, module or
// JavaScript type). Comments and <style> elements are skipped.
func InlineScripts(page []byte) [][]byte {
	var out [][]byte
	lower := htmltag.Lower(page)
	for i := 0; i < len(page); {
		j := bytes.IndexByte(page[i:], '<')
		if j < 0 {
			break
		}
		i += j
		if bytes.HasPrefix(page[i:], []byte("<!--")) {
			k := bytes.Index(page[i+4:], []byte("-->"))
			if k < 0 {
				break
			}
			i += 4 + k + 3
			continue
		}
		name, attrs, cut, end := htmltag.Read(page, lower, i, maxRef)
		i = end
		if name != "script" && name != "style" {
			continue
		}
		k := bytes.Index(lower[i:], []byte("</"+name))
		bodyEnd := len(page)
		if k >= 0 {
			bodyEnd = i + k
		}
		if name == "script" && strings.TrimSpace(attrs["src"]) == "" && cut["src"] == "" && cut["type"] == "" && isInlineJSType(attrs["type"]) {
			if body := page[i:bodyEnd]; len(bytes.TrimSpace(body)) > 0 {
				out = append(out, body)
			}
		}
		if k < 0 {
			return out
		}
		i = bodyEnd
	}
	return out
}

func isInlineJSType(t string) bool {
	t = strings.TrimSpace(t)
	if t == "" {
		return true
	}
	if strings.EqualFold(t, "module") {
		return true
	}
	mt, _, err := mime.ParseMediaType(t)
	if err != nil {
		return false
	}
	switch strings.ToLower(mt) {
	case "text/javascript", "application/javascript", "text/ecmascript", "application/ecmascript", "text/jscript":
		return true
	}
	return false
}

func linkKind(rel, as string) Kind {
	as = strings.ToLower(as)
	for _, r := range strings.Fields(strings.ToLower(rel)) {
		switch r {
		case "stylesheet":
			return Style
		case "modulepreload":
			return Script
		case "manifest":
			return JSON
		case "preload", "prefetch":
			switch as {
			case "script":
				return Script
			case "style":
				return Style
			case "fetch":
				return JSON
			}
		}
	}
	return ""
}

// SourceMapRef returns the source map that a script or style names in its
// last sourceMappingURL comment, or "". long is set when the comment names
// one longer than maxRef, which is not followed: ref is then its first
// maxRef bytes.
func SourceMapRef(body []byte) (ref string, long bool) {
	const key = "sourceMappingURL="
	i := bytes.LastIndex(body, []byte(key))
	if i < 4 {
		return "", false
	}
	switch string(body[i-4 : i]) {
	case "//# ", "//@ ", "/*# ", "/*@ ":
	default:
		return "", false
	}
	v := body[i+len(key):]
	e := 0
	for e < len(v) && !htmltag.IsSpace(v[e]) && !bytes.HasPrefix(v[e:], []byte("*/")) {
		e++
	}
	if e > maxRef {
		return string(v[:maxRef]), true
	}
	return string(v[:e]), false
}
