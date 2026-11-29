package authz

import (
	"net/url"
	"regexp"
	"slices"
	"strings"
	"unicode"
)

// actionWords name an action that changes data. A GET whose path or action
// parameter holds one of them is not replayed (ADR 0048): a GET is not
// always safe. Replaying a recorded Juice Shop session changed account B's
// password (GET /rest/user/change-password) and last-login IP (GET
// /rest/saveLoginIp), measured 2026-11-21. Nouns that read pages more often
// than they act (order, archive, sort, login, new, read, set, star, watch,
// close, send) are left out: they skipped read pages in the measurement.
var actionWords = setOf(`accept ack acknowledge activate add approve ban block buy cancel change checkout claim confirm
create deactivate decline del delete deploy destroy disable dismiss downvote drop edit enable erase exec execute follow
generate grant import insert install invite join kill lock logoff logout migrate modify move mute patch pay publish
purchase purge rebuild redeem redo refund regenerate register reject remove rename reopen reorder reset restart restore
retry revert revoke rotate save setup signout signup submit subscribe toggle transfer trash trigger unarchive unban
unblock undo unfollow uninstall unlike unlock unmute unpublish unstar unsubscribe unwatch update upload upvote verify vote`)

// actionParams are query parameters whose value names the action, as in
// "?action=delete".
var actionParams = setOf("action do cmd op operation")

// reSecretParam matches query parameter names that carry a password or a
// secret: a GET that sends one acts on the account.
var reSecretParam = regexp.MustCompile(`(?i)pass(word|wd)?|pwd|secret`)

func setOf(s string) map[string]bool {
	m := map[string]bool{}
	for _, w := range strings.Fields(s) {
		m[w] = true
	}
	return m
}

// words splits s into lower-case tokens. A token is a run of ASCII
// letters and digits; every other character separates (/ - _ . + space,
// and anything not ASCII). A token of letters only is also split at its
// camelCase boundaries: "saveLoginIp" and "change-password" give save,
// login, ip and change, password. A token with a digit is kept whole, so
// an ID's part ("add6" in a UUID, "x2delete") can never be an action word:
// only a whole word matches (ADR 0074).
func words(s string) []string {
	var out []string
	for _, tok := range strings.FieldsFunc(s, func(r rune) bool {
		return r > unicode.MaxASCII || !unicode.IsLetter(r) && !unicode.IsDigit(r)
	}) {
		if strings.ContainsFunc(tok, unicode.IsDigit) {
			out = append(out, strings.ToLower(tok))
			continue
		}
		start := 0
		for i := 1; i < len(tok); i++ {
			if unicode.IsUpper(rune(tok[i])) && unicode.IsLower(rune(tok[i-1])) {
				out = append(out, strings.ToLower(tok[start:i]))
				start = i
			}
		}
		out = append(out, strings.ToLower(tok[start:]))
	}
	return out
}

// queryPairs splits a raw query into its key and value pairs at & and ;
// (servers differ on ;), each decoded where it can be and kept as raw text
// where it cannot. A guard sees every pair: one that does not decode
// ("action=delete%") is still checked, not dropped (fail closed).
func queryPairs(query string) [][2]string {
	var out [][2]string
	for _, part := range strings.FieldsFunc(query, func(r rune) bool { return r == '&' || r == ';' }) {
		k, v, _ := strings.Cut(part, "=")
		if u, err := url.QueryUnescape(k); err == nil {
			k = u
		}
		if u, err := url.QueryUnescape(v); err == nil {
			v = u
		}
		out = append(out, [2]string{k, v})
	}
	// Sorted by key, so the reason named is the same on every run.
	slices.SortStableFunc(out, func(a, b [2]string) int { return strings.Compare(a[0], b[0]) })
	return out
}

// ActionReason says why a GET to p (path and query) is not replayed: the
// action word in its path or action parameter, or the password or secret
// parameter it sends. It is "" for a request that is replayed.
func ActionReason(p string) string {
	pathPart, query, _ := strings.Cut(p, "?")
	for _, seg := range strings.Split(pathPart, "/") {
		if u, err := url.PathUnescape(seg); err == nil {
			seg = u
		}
		for _, w := range words(seg) {
			if actionWords[w] {
				return "its path names the action \"" + w + "\""
			}
		}
	}
	for _, kv := range queryPairs(query) {
		k, v := kv[0], kv[1]
		if reSecretParam.MatchString(k) {
			return "it sends the parameter \"" + k + "\""
		}
		if actionParams[strings.ToLower(k)] {
			for _, w := range words(v) {
				if actionWords[w] {
					return "its parameter " + k + " names the action \"" + w + "\""
				}
			}
		}
	}
	return ""
}
