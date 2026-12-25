package runner

import (
	"crypto/sha1" // #nosec G505 -- RFC 6455 test WebSocket server handshake
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"html"
	"io"
	"net/http"
	"os"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// vulnAppSpec is the OpenAPI spec of the app's small JSON API, served at
// /openapi.json. Its operations are relative to the server URL /api.
// vulnAppPassword is the test account's right password on every login of
// the vulnerable app (ADR 0062).
const vulnAppPassword = "right-password-1"

const vulnAppSpec = `{"openapi":"3.0.3","info":{"title":"Shop API","version":"1"},"servers":[{"url":"/api"}],
"paths":{"/items/{id}":{"get":{"parameters":[{"name":"id","in":"path","required":true,"schema":{"type":"integer","minimum":1}}],
"responses":{"200":{"description":"The item","content":{"application/json":{"schema":{"type":"object","required":["id","name"],"properties":{"id":{"type":"integer"},"name":{"type":"string"}}}}}},
"404":{"description":"No such item"}}}}}}`

// vulnApp is SiegeKit's own deliberately vulnerable web app for the active
// tests (owner decision 2026-11-19: our own fixture for tests, so each issue
// is known). Every issue is listed in vulnAppIssues with the rule that
// must find it. It runs in the test process; nothing here is shipped.
func vulnApp() http.Handler {
	mux := http.NewServeMux()
	page := func(w http.ResponseWriter, body string) {
		// No X-Frame-Options, Content-Security-Policy or
		// X-Content-Type-Options; the Server header leaks a version.
		w.Header().Set("Server", "Apache/2.4.29 (Ubuntu)")
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		fmt.Fprintf(w, "<!doctype html><html><head><title>Shop</title></head><body>%s</body></html>", body)
	}
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		// Session cookie without HttpOnly or SameSite.
		w.Header().Add("Set-Cookie", "session=4f2a9c1e7b; Path=/")
		page(w, `<h1>Shop</h1>
<a href="/search?q=shoes">Search</a>
<a href="/item?id=1">Item 1</a>
<a href="/file?name=terms.txt">Terms</a>
<a href="/dom?note=hello">Notes</a>
<form action="/search" method="get"><input name="q" value="hat"><input type="submit"></form>
<script src="/static/app.js"></script><script src="/static/vendor.js"></script>`)
	})
	// Keys in served files: a token in a script and a cloud key in its
	// source map. They are assembled at run time so this repository never
	// contains a string that secret scanners would flag. Also names a
	// script-only route (/rest/catalog/search) and two action-word routes
	// for the shared ZAP URL list test (ADR 0104), keeping the source map
	// comment on the last line.
	mux.HandleFunc("/static/app.js", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/javascript")
		fmt.Fprintf(w, "const api = {token: %q};\nconst searchCatalog = (q) => fetch(`/rest/catalog/search?q=${encodeURIComponent(q)}`);\nconst changePw = (c) => fetch(`/rest/user/change-password?current=${c}`);\nconst saveIp = () => fetch(\"/rest/saveLoginIp\");\n//# sourceMappingURL=app.js.map\n", servedToken)
	})
	mux.HandleFunc("/static/app.js.map", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"version":3,"sources":["src/config.js"],"sourcesContent":["export const awsKey = '%s';"],"mappings":""}`, servedCloudKey)
	})
	// A source map that its script does not name, next to it with ".map"
	// added, as webpack's hidden-source-map writes it (ADR 0046).
	mux.HandleFunc("/static/vendor.js", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/javascript")
		fmt.Fprint(w, "var vendor = 1;\n")
	})
	mux.HandleFunc("/static/vendor.js.map", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"version":3,"sources":["src/vendor.js"],"sourcesContent":["export const vendor = 1;"],"mappings":"AAAA"}`)
	})
	// XML external entities (ADR 0047): POST /api/import reads the XML it
	// is sent and resolves each file:// entity its DOCTYPE declares, as a
	// parser with external entities on would, then echoes the document.
	// Go's encoding/xml never resolves entities, so this is done by hand.
	// The page never sends XML: only a recorded request reaches it.
	mux.HandleFunc("/api/import", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		b, _ := io.ReadAll(io.LimitReader(r.Body, 64<<10))
		doc := string(b)
		for _, m := range reXMLEntity.FindAllStringSubmatch(doc, 4) {
			f, _ := os.ReadFile(m[2]) // #nosec G304 -- the planted flaw; the test server listens on loopback only
			doc = strings.ReplaceAll(doc, "&"+m[1]+";", string(f))
		}
		doc = reXMLDoctype.ReplaceAllString(doc, "")
		w.Header().Set("Content-Type", "application/xml")
		fmt.Fprint(w, "<imported>"+doc+"</imported>")
	})
	// Reflected cross-site scripting: the query is echoed unescaped.
	mux.HandleFunc("/search", func(w http.ResponseWriter, r *http.Request) {
		page(w, "<p>Results for "+r.URL.Query().Get("q")+"</p>")
	})
	// Client-side DOM cross-site scripting (DoD 1.16, ADR 0106): constant
	// static HTML with zero server-side reflection so reflected XSS (40012)
	// never triggers; only ZAP rule 40026 with --zap-browser finds it.
	mux.HandleFunc("/dom", func(w http.ResponseWriter, r *http.Request) {
		page(w, `<h1>Notes</h1><div id="out"></div><script>
function render() {
  var v = new URLSearchParams(location.search).get("note") || "";
  if (location.hash.length > 1) {
    try { v = decodeURIComponent(location.hash.slice(1)); } catch (e) { v = location.hash.slice(1); }
  }
  document.getElementById("out").innerHTML = v;
}
window.addEventListener("hashchange", render);
render();
</script>`)
	})
	// SQL injection: a quote in id produces a database error message, as
	// a string-built query would. The status stays 200 so the egress
	// proxy's server-error stop does not end the scan.
	mux.HandleFunc("/item", func(w http.ResponseWriter, r *http.Request) {
		id := r.URL.Query().Get("id")
		if strings.ContainsAny(id, `'"`) {
			page(w, "<p>You have an error in your SQL syntax; check the manual that corresponds to your MySQL server version for the right syntax to use near '"+strings.ReplaceAll(id, "<", "&lt;")+"' at line 1</p>")
			return
		}
		page(w, "<p>Item "+strings.ReplaceAll(id, "<", "&lt;")+": a hat.</p>")
	})
	// Script-only SQL injection route for the shared ZAP URL list test
	// (ADR 0104): referenced only from /static/app.js, never from HTML.
	mux.HandleFunc("/rest/catalog/search", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query().Get("q")
		if strings.ContainsAny(q, `'"`) {
			page(w, "<p>You have an error in your SQL syntax; check the manual that corresponds to your MySQL server version for the right syntax to use near '"+strings.ReplaceAll(q, "<", "&lt;")+"' at line 1</p>")
			return
		}
		page(w, "<p>Catalog results for "+strings.ReplaceAll(q, "<", "&lt;")+": a hat.</p>")
	})
	// Path traversal: names reaching outside the folder return system files.
	mux.HandleFunc("/file", func(w http.ResponseWriter, r *http.Request) {
		name := r.URL.Query().Get("name")
		if strings.Contains(name, "etc/passwd") {
			w.Header().Set("Content-Type", "text/plain")
			fmt.Fprint(w, "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n")
			return
		}
		page(w, "<pre>Terms of use.</pre>")
	})
	// An exposed git config and an exposed .env file, served as plain text
	// (no secrets: the values are placeholders).
	mux.HandleFunc("/.git/config", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		fmt.Fprint(w, "[core]\n\trepositoryformatversion = 0\n\tbare = false\n")
	})
	mux.HandleFunc("/.env", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		fmt.Fprint(w, "APP_NAME=shop\nAPP_ENV=local\n")
	})
	// The JSON API and its spec. An id below the documented minimum of 1
	// crashes the handler (500), as unchecked input would; other ids answer
	// as the spec says. Schemathesis's coverage phase always tries the
	// value below a minimum, so the crash is found on every run.
	mux.HandleFunc("/openapi.json", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, vulnAppSpec)
	})
	// The same spec in a Swagger UI page, as swagger-ui-express serves it
	// when mounted at /api-docs (ADR 0046).
	mux.HandleFunc("/api-docs/swagger-ui-init.js", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/javascript")
		fmt.Fprint(w, "\nwindow.onload = function() {\n  var options = {\n  \"swaggerDoc\": "+vulnAppSpec+",\n  \"customOptions\": {}\n};\n}\n")
	})
	mux.HandleFunc("/api/items/{id}", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
		switch {
		case err != nil:
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusNotFound)
			fmt.Fprint(w, `{"error":"no such item"}`)
		case id < 1:
			http.Error(w, "internal server error", http.StatusInternalServerError)
		default:
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprintf(w, `{"id":%d,"name":"hat"}`, id)
		}
	})
	// A login without a limit on failed attempts (CWE-307): every wrong
	// password gets the same answer, however many there are (ADR 0030).
	mux.HandleFunc("POST /account/sign-in", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		var v struct{ Password string }
		if json.NewDecoder(r.Body).Decode(&v) == nil && v.Password == vulnAppPassword {
			io.WriteString(w, `{"token":"t"}`)
			return
		}
		w.WriteHeader(http.StatusUnauthorized)
		io.WriteString(w, `{"error":"Invalid email or password."}`)
	})
	// A login form like a Next.js Server Action's (ADR 0062): the page has
	// a hidden action field and sets a CSRF cookie; the form is sent as
	// multipart. Any other POST gets the page back and is never run, as on
	// Next.js 16 (a false login-not-limited before ADR 0062). Failed
	// logins are not limited: a planted issue, found with --login-page.
	const formPage = `<form><input name=email type=email><input name=password type=password><button name="$ACTION_ID_7f3a" formAction="" formEncType="multipart/form-data" formMethod="POST">Log in</button></form>`
	var csrf atomic.Int32
	mux.HandleFunc("GET /account/form-sign-in", func(w http.ResponseWriter, r *http.Request) {
		http.SetCookie(w, &http.Cookie{Name: "csrf", Value: fmt.Sprint(csrf.Add(1)), Path: "/"})
		page(w, formPage)
	})
	mux.HandleFunc("POST /account/form-sign-in", func(w http.ResponseWriter, r *http.Request) {
		c, err := r.Cookie("csrf")
		if r.ParseMultipartForm(1<<16) != nil || r.MultipartForm.Value["$ACTION_ID_7f3a"] == nil || err != nil || c.Value == "" {
			page(w, formPage)
			return
		}
		if r.FormValue("password") == vulnAppPassword {
			http.Redirect(w, r, "/account/profile", http.StatusSeeOther)
			return
		}
		http.Redirect(w, r, "/account/form-sign-in?error=invalid_credentials", http.StatusSeeOther)
	})
	// A login that locks the account after 2 failed attempts: not an issue,
	// so the check must see the limit and report none.
	var failed sync.Map
	mux.HandleFunc("POST /account/sign-in-limited", func(w http.ResponseWriter, r *http.Request) {
		r.ParseForm()
		if r.Form.Get("password") == vulnAppPassword {
			io.WriteString(w, "welcome")
			return
		}
		n, _ := failed.LoadOrStore(r.Form.Get("username"), new(atomic.Int32))
		if n.(*atomic.Int32).Add(1) > 2 {
			http.Error(w, "account locked", http.StatusLocked)
			return
		}
		http.Error(w, "wrong password", http.StatusUnauthorized)
	})
	// A Tomcat manager page that still accepts the factory login
	// tomcat:tomcat (ADR 0031). The page has the words Nuclei's
	// tomcat-default-login template looks for.
	mux.HandleFunc("/manager/html", func(w http.ResponseWriter, r *http.Request) {
		if u, p, ok := r.BasicAuth(); !ok || u != "tomcat" || p != "tomcat" {
			w.Header().Set("WWW-Authenticate", `Basic realm="Tomcat Manager Application"`)
			http.Error(w, "401 Unauthorized", http.StatusUnauthorized)
			return
		}
		page(w, "<h1>Apache Tomcat Web Application Manager</h1><h2>Server Information</h2><table><tr><td>Tomcat Version</td><td>Apache Tomcat/9.0.0</td><td>JVM Version</td><td>11</td></tr></table>")
	})
	// PUT stores the file and GET serves it back, as a misconfigured WebDAV
	// server would.
	var mu sync.Mutex
	stored := map[string][]byte{}
	mux.HandleFunc("/testing-put.txt", func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		switch r.Method {
		case http.MethodPut:
			b, _ := io.ReadAll(io.LimitReader(r.Body, 1<<16))
			stored[r.URL.Path] = b
			w.WriteHeader(http.StatusCreated)
		case http.MethodGet:
			b, ok := stored[r.URL.Path]
			if !ok {
				http.NotFound(w, r)
				return
			}
			w.Header().Set("Content-Type", "text/plain")
			w.Write(b)
		default:
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		}
	})
	// Orders (ADR 0035). /api/orders/{id} answers any logged-in account
	// (CWE-639): account B reads account A's order. /api/own-orders/{id}
	// checks the owner, and /api/my/orders answers each account its own
	// orders: neither is an issue. /account/profile answers with no login
	// at all (CWE-306).
	vulnAccounts := map[string]string{"Bearer token-a": "alice@shop.test", "Bearer token-b": "bob@shop.test", "Bearer token-c": "carol@shop.test"}
	mux.HandleFunc("GET /api/orders/{id}", func(w http.ResponseWriter, r *http.Request) {
		if vulnAccounts[r.Header.Get("Authorization")] == "" {
			http.Error(w, "log in first", http.StatusUnauthorized)
			return
		}
		if r.PathValue("id") != "7" { // only order 7 exists: an unknown ID is not found
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"id":"7","owner":"alice@shop.test","total":42}`)
	})
	mux.HandleFunc("GET /api/own-orders/{id}", func(w http.ResponseWriter, r *http.Request) {
		switch vulnAccounts[r.Header.Get("Authorization")] {
		case "":
			http.Error(w, "log in first", http.StatusUnauthorized)
		case "alice@shop.test":
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprintf(w, `{"id":%q,"owner":"alice@shop.test","total":42}`, r.PathValue("id"))
		default:
			http.Error(w, "not your order", http.StatusForbidden)
		}
	})
	mux.HandleFunc("GET /api/my/orders", func(w http.ResponseWriter, r *http.Request) {
		who := vulnAccounts[r.Header.Get("Authorization")]
		if who == "" {
			http.Error(w, "log in first", http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"status":"success","data":[{"owner":%q}]}`, who)
	})
	// A member list that gives anyone each member's password hash
	// (CWE-200, ADR 0035).
	mux.HandleFunc("GET /api/members", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"members":[{"name":"carol","passwordHash":"$2b$10$N9qo8uLOickgx2ZMRZoMyeIjZAgcfl7p92ldGxad68LJZdL17lhWy"}]}`)
	})
	// Carts (ADR 0049). Each account reads and deletes only its own cart,
	// but any logged-in account can change a cart's quantity (CWE-639):
	// account B changes account A's cart. Nothing here is linked from a
	// page, so the crawling tools do not reach it.
	var cartMu sync.Mutex
	type cart struct {
		owner string
		qty   int
	}
	carts, nextCart := map[string]*cart{}, 1
	mux.HandleFunc("POST /api/carts/", func(w http.ResponseWriter, r *http.Request) {
		u := vulnAccounts[r.Header.Get("Authorization")]
		if u == "" {
			http.Error(w, "log in first", http.StatusUnauthorized)
			return
		}
		cartMu.Lock()
		defer cartMu.Unlock()
		id := strconv.Itoa(nextCart)
		nextCart++
		carts[id] = &cart{owner: u, qty: 1}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		fmt.Fprintf(w, `{"status":"success","data":{"id":%s,"qty":1}}`, id)
	})
	cartOf := func(w http.ResponseWriter, r *http.Request, ownerOnly bool) *cart {
		u := vulnAccounts[r.Header.Get("Authorization")]
		c, ok := carts[r.PathValue("id")]
		switch {
		case u == "":
			http.Error(w, "log in first", http.StatusUnauthorized)
		case !ok || ownerOnly && c.owner != u:
			http.NotFound(w, r)
		default:
			return c
		}
		return nil
	}
	mux.HandleFunc("GET /api/carts/{id}", func(w http.ResponseWriter, r *http.Request) {
		cartMu.Lock()
		defer cartMu.Unlock()
		if c := cartOf(w, r, true); c != nil {
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprintf(w, `{"data":{"qty":%d}}`, c.qty)
		}
	})
	mux.HandleFunc("PUT /api/carts/{id}", func(w http.ResponseWriter, r *http.Request) {
		cartMu.Lock()
		defer cartMu.Unlock()
		if c := cartOf(w, r, false); c != nil {
			c.qty++
			fmt.Fprint(w, `{"status":"success"}`)
		}
	})
	mux.HandleFunc("DELETE /api/carts/{id}", func(w http.ResponseWriter, r *http.Request) {
		cartMu.Lock()
		defer cartMu.Unlock()
		if c := cartOf(w, r, true); c != nil {
			delete(carts, r.PathValue("id"))
			fmt.Fprint(w, `{"status":"success"}`)
		}
	})
	// A team alice and bob share (ADR 0051), shaped like the private
	// groups measured on Rocket.Chat and Mattermost: members read it and
	// rename it, carol (outside it) gets 403. Its history of deleted
	// messages answers any logged-in account (CWE-639), the flaw
	// Rocket.Chat's chat.getDeletedMessages has: account C reads it.
	var teamMu sync.Mutex
	teamName := "secret-ab"
	teamMember := func(w http.ResponseWriter, r *http.Request) bool {
		switch vulnAccounts[r.Header.Get("Authorization")] {
		case "":
			http.Error(w, "log in first", http.StatusUnauthorized)
		case "alice@shop.test", "bob@shop.test":
			return true
		default:
			http.Error(w, "not a member", http.StatusForbidden)
		}
		return false
	}
	mux.HandleFunc("GET /api/teams/3", func(w http.ResponseWriter, r *http.Request) {
		teamMu.Lock()
		defer teamMu.Unlock()
		if teamMember(w, r) {
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprintf(w, `{"id":3,"name":%q,"members":["alice@shop.test","bob@shop.test"]}`, teamName)
		}
	})
	mux.HandleFunc("PUT /api/teams/3", func(w http.ResponseWriter, r *http.Request) {
		teamMu.Lock()
		defer teamMu.Unlock()
		if teamMember(w, r) {
			teamName += "!"
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprint(w, `{"status":"success"}`)
		}
	})
	mux.HandleFunc("GET /api/teams/3/deleted", func(w http.ResponseWriter, r *http.Request) {
		if vulnAccounts[r.Header.Get("Authorization")] == "" {
			http.Error(w, "log in first", http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"deleted":[{"id":"m17","at":"2026-11-22T06:00:00Z"}]}`)
	})
	// Read-named POST method calls (DoD 1.18, ADR 0109), unlinked from HTML so
	// crawling plugins do not reach them: JSON-RPC at /api/teams/rpc and DDP at
	// /api/v1/method.call/{method}. Each has one outsider leak (carol reads
	// team 3) and one member-only read (bob reads, carol is refused inside 200).
	mux.HandleFunc("POST /api/teams/rpc", func(w http.ResponseWriter, r *http.Request) {
		who := vulnAccounts[r.Header.Get("Authorization")]
		if who == "" {
			http.Error(w, "log in first", http.StatusUnauthorized)
			return
		}
		var req struct {
			Method string         `json:"method"`
			Params map[string]any `json:"params"`
			ID     any            `json:"id"`
		}
		if json.NewDecoder(r.Body).Decode(&req) != nil {
			http.Error(w, "bad json", http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		tid, _ := req.Params["team_id"].(float64)
		if tid != 3 {
			fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%v,"error":{"code":-32004,"message":"no such team"}}`, req.ID)
			return
		}
		switch req.Method {
		case "getTeamAuditNotes":
			// Planted outsider POST-read leak (CWE-639): checks login and team
			// existence, forgets team 3 membership check.
			fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%v,"result":{"team_id":3,"notes":"rotate launch key at midnight"}}`, req.ID)
		case "getTeamRoster":
			if who != "alice@shop.test" && who != "bob@shop.test" {
				fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%v,"error":{"code":-32003,"message":"not a member"}}`, req.ID)
				return
			}
			fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%v,"result":{"team_id":3,"members":["alice@shop.test","bob@shop.test"]}}`, req.ID)
		default:
			fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%v,"error":{"code":-32601,"message":"method not found"}}`, req.ID)
		}
	})
	mux.HandleFunc("POST /api/v1/method.call/{method}", func(w http.ResponseWriter, r *http.Request) {
		who := vulnAccounts[r.Header.Get("Authorization")]
		if who == "" {
			http.Error(w, "log in first", http.StatusUnauthorized)
			return
		}
		var outer struct{ Message string }
		if json.NewDecoder(r.Body).Decode(&outer) != nil {
			http.Error(w, "bad json", http.StatusBadRequest)
			return
		}
		var in struct {
			ID     string `json:"id"`
			Method string `json:"method"`
			Params []any  `json:"params"`
		}
		if json.Unmarshal([]byte(outer.Message), &in) != nil {
			http.Error(w, "bad ddp", http.StatusBadRequest)
			return
		}
		ddpOut := func(inner string) {
			w.Header().Set("Content-Type", "application/json")
			b, _ := json.Marshal(map[string]any{"message": inner, "success": true})
			_, _ = w.Write(b)
		}
		var rid string
		if len(in.Params) > 0 {
			rid, _ = in.Params[0].(string)
		}
		if rid != "team3room9a" {
			ddpOut(fmt.Sprintf(`{"msg":"result","id":%q,"error":{"error":"error-invalid-room","reason":"Invalid room"}}`, in.ID))
			return
		}
		switch in.Method {
		case "loadRoomNotes":
			// Planted DDP outsider POST-read leak (CWE-639): forgets membership check.
			ddpOut(fmt.Sprintf(`{"msg":"result","id":%q,"result":{"messages":[{"_id":"m1","rid":"team3room9a","msg":"private launch plan"}]}}`, in.ID))
		case "loadHistory":
			if who != "alice@shop.test" && who != "bob@shop.test" {
				ddpOut(fmt.Sprintf(`{"msg":"result","id":%q,"error":{"error":"error-invalid-room","reason":"Invalid room"}}`, in.ID))
				return
			}
			ddpOut(fmt.Sprintf(`{"msg":"result","id":%q,"result":{"messages":[{"_id":"m2","rid":"team3room9a","msg":"team chat"}]}}`, in.ID))
		default:
			ddpOut(fmt.Sprintf(`{"msg":"result","id":%q,"error":{"error":"method-not-found"}}`, in.ID))
		}
	})
	// Predictable-ID rooms (DoD 1.19, ADR 0110), unlinked from HTML so crawlers
	// do not reach them: room-102 is a private room shared by alice and bob
	// (carol gets 403), while neighbor room-101 requires a login but omits its
	// membership check so outsider carol reads it by guessing room-101.
	mux.HandleFunc("GET /api/rooms/{id}", func(w http.ResponseWriter, r *http.Request) {
		who := vulnAccounts[r.Header.Get("Authorization")]
		if who == "" {
			http.Error(w, "log in first", http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		switch r.PathValue("id") {
		case "room-102":
			if who != "alice@shop.test" && who != "bob@shop.test" {
				http.Error(w, "not a member", http.StatusForbidden)
				return
			}
			fmt.Fprint(w, `{"id":"room-102","name":"team-ab","messages":["daily standup"]}`)
		case "room-101":
			fmt.Fprint(w, `{"id":"room-101","name":"ops-private","messages":["rotate launch key"]}`)
		default:
			http.NotFound(w, r)
		}
	})
	// Invoices + unlinked OpenAPI spec (DoD 1.11, ADR 0111): GET /api/invoices/{id}
	// is owner-only; /void is an unrecorded spec write missing its owner check
	// (CWE-639), while /star returns 200 ok without mutating state (RefutedByRead).
	var invMu sync.Mutex
	type vulnInvoice struct {
		owner   string
		status  string
		starred bool
	}
	vulnInvoices, nextInv := map[string]*vulnInvoice{}, 1
	mux.HandleFunc("GET /api/invoices/openapi.json", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"openapi":"3.0.3","paths":{"/api/invoices/{id}/void":{"parameters":[{"name":"id","in":"path","required":true,"schema":{"type":"string"}}],"post":{"responses":{"200":{"description":"void"}}}},"/api/invoices/{id}/star":{"parameters":[{"name":"id","in":"path","required":true,"schema":{"type":"string"}}],"post":{"responses":{"200":{"description":"star"}}}}}}`)
	})
	mux.HandleFunc("POST /api/invoices", func(w http.ResponseWriter, r *http.Request) {
		who := vulnAccounts[r.Header.Get("Authorization")]
		if who == "" {
			http.Error(w, "log in first", http.StatusUnauthorized)
			return
		}
		invMu.Lock()
		defer invMu.Unlock()
		id := strconv.Itoa(nextInv)
		nextInv++
		vulnInvoices[id] = &vulnInvoice{owner: who, status: "open"}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		fmt.Fprintf(w, `{"id":%q,"status":"open"}`, id)
	})
	mux.HandleFunc("GET /api/invoices/{id}", func(w http.ResponseWriter, r *http.Request) {
		who := vulnAccounts[r.Header.Get("Authorization")]
		if who == "" {
			http.Error(w, "log in first", http.StatusUnauthorized)
			return
		}
		invMu.Lock()
		defer invMu.Unlock()
		inv := vulnInvoices[r.PathValue("id")]
		if inv == nil {
			http.NotFound(w, r)
			return
		}
		if inv.owner != who {
			http.Error(w, "not your invoice", http.StatusForbidden)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"id":%q,"status":%q,"starred":%t}`, r.PathValue("id"), inv.status, inv.starred)
	})
	mux.HandleFunc("POST /api/invoices/{id}/void", func(w http.ResponseWriter, r *http.Request) {
		if vulnAccounts[r.Header.Get("Authorization")] == "" {
			http.Error(w, "log in first", http.StatusUnauthorized)
			return
		}
		invMu.Lock()
		defer invMu.Unlock()
		inv := vulnInvoices[r.PathValue("id")]
		if inv == nil {
			http.NotFound(w, r)
			return
		}
		inv.status = "void"
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"ok":true}`)
	})
	mux.HandleFunc("POST /api/invoices/{id}/star", func(w http.ResponseWriter, r *http.Request) {
		who := vulnAccounts[r.Header.Get("Authorization")]
		if who == "" {
			http.Error(w, "log in first", http.StatusUnauthorized)
			return
		}
		invMu.Lock()
		defer invMu.Unlock()
		inv := vulnInvoices[r.PathValue("id")]
		if inv == nil {
			http.NotFound(w, r)
			return
		}
		if inv.owner == who {
			inv.starred = true
		}
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"ok":true}`)
	})
	// Multi-step checkout workflows (DoD 1.12, ADR 0111), unlinked from HTML:
	// /api/checkouts lets /complete succeed without /pay (CWE-841);
	// /api/strict-checkouts refuses /complete with 409 unless /pay ran first.
	var chkMu sync.Mutex
	type vulnCheckout struct {
		strict bool
		owner  string
		paid   bool
		status string
	}
	vulnCheckouts, nextChk := map[string]*vulnCheckout{}, 1
	registerCheckout := func(prefix string, strict bool) {
		mux.HandleFunc("POST "+prefix, func(w http.ResponseWriter, r *http.Request) {
			who := vulnAccounts[r.Header.Get("Authorization")]
			if who == "" {
				http.Error(w, "log in first", http.StatusUnauthorized)
				return
			}
			chkMu.Lock()
			defer chkMu.Unlock()
			id := strconv.Itoa(nextChk)
			nextChk++
			vulnCheckouts[id] = &vulnCheckout{strict: strict, owner: who, status: "pending"}
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusCreated)
			fmt.Fprintf(w, `{"id":%q,"paid":false,"status":"pending"}`, id)
		})
		chkOf := func(w http.ResponseWriter, r *http.Request) *vulnCheckout {
			who := vulnAccounts[r.Header.Get("Authorization")]
			if who == "" {
				http.Error(w, "log in first", http.StatusUnauthorized)
				return nil
			}
			c := vulnCheckouts[r.PathValue("id")]
			if c == nil || c.strict != strict {
				http.NotFound(w, r)
				return nil
			}
			if c.owner != who {
				http.Error(w, "not your checkout", http.StatusForbidden)
				return nil
			}
			return c
		}
		mux.HandleFunc("GET "+prefix+"/{id}", func(w http.ResponseWriter, r *http.Request) {
			chkMu.Lock()
			defer chkMu.Unlock()
			if c := chkOf(w, r); c != nil {
				w.Header().Set("Content-Type", "application/json")
				fmt.Fprintf(w, `{"id":%q,"paid":%t,"status":%q}`, r.PathValue("id"), c.paid, c.status)
			}
		})
		mux.HandleFunc("POST "+prefix+"/{id}/pay", func(w http.ResponseWriter, r *http.Request) {
			chkMu.Lock()
			defer chkMu.Unlock()
			if c := chkOf(w, r); c != nil {
				c.paid, c.status = true, "paid"
				w.Header().Set("Content-Type", "application/json")
				fmt.Fprint(w, `{"ok":true}`)
			}
		})
		mux.HandleFunc("POST "+prefix+"/{id}/complete", func(w http.ResponseWriter, r *http.Request) {
			chkMu.Lock()
			defer chkMu.Unlock()
			if c := chkOf(w, r); c != nil {
				if strict && !c.paid {
					http.Error(w, `{"error":"payment required"}`, http.StatusConflict)
					return
				}
				c.status = "completed"
				w.Header().Set("Content-Type", "application/json")
				fmt.Fprint(w, `{"status":"completed"}`)
			}
		})
	}
	registerCheckout("/api/checkouts", false)
	registerCheckout("/api/strict-checkouts", true)
	// GraphQL endpoint (DoD 1.13, ADR 0112), unlinked from HTML so crawlers
	// do not touch it unless explicitly targeted: exposes __schema on GET/POST,
	// accepts unbounded alias and JSON array batches, leaks invoice(id: ...)
	// to outsider Carol while turning away no-login in HTTP 200 GraphQL errors,
	// and enforces ownership on strictNote(id: ...) via HTTP 200 GraphQL errors.
	mux.HandleFunc("/graphql", func(w http.ResponseWriter, r *http.Request) {
		who := vulnAccounts[r.Header.Get("Authorization")]
		var q string
		var vars map[string]any
		switch r.Method {
		case http.MethodGet:
			q = r.URL.Query().Get("query")
			if v := r.URL.Query().Get("variables"); v != "" {
				_ = json.Unmarshal([]byte(v), &vars)
			}
			w.Header().Set("Content-Type", "application/json")
			if strings.Contains(q, "__schema") {
				io.WriteString(w, `{"data":{"__schema":{"queryType":{"name":"Query"},"types":[{"name":"Query"},{"name":"Invoice"},{"name":"Note"}]}}}`)
				return
			}
		case http.MethodPost:
			b, _ := io.ReadAll(io.LimitReader(r.Body, 1<<20))
			w.Header().Set("Content-Type", "application/json")
			if strings.HasPrefix(strings.TrimSpace(string(b)), "[") {
				var arr []map[string]any
				if json.Unmarshal(b, &arr) == nil {
					out := make([]map[string]any, len(arr))
					for i := range arr {
						out[i] = map[string]any{"data": map[string]any{"__typename": "Query"}}
					}
					_ = json.NewEncoder(w).Encode(out)
					return
				}
			}
			var req map[string]any
			_ = json.Unmarshal(b, &req)
			q, _ = req["query"].(string)
			vars, _ = req["variables"].(map[string]any)
			if strings.Contains(q, "__schema") {
				io.WriteString(w, `{"data":{"__schema":{"queryType":{"name":"Query"},"types":[{"name":"Query"},{"name":"Invoice"},{"name":"Note"}]}}}`)
				return
			}
			if strings.Contains(q, "a19:") {
				m := map[string]any{}
				for i := range 20 {
					m[fmt.Sprintf("a%d", i)] = "Query"
				}
				_ = json.NewEncoder(w).Encode(map[string]any{"data": m})
				return
			}
		default:
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		id := ""
		if vars != nil && vars["id"] != nil {
			id = fmt.Sprint(vars["id"])
		}
		switch {
		case strings.Contains(q, "strictNote"):
			if who != "alice@shop.test" {
				io.WriteString(w, `{"data":{"strictNote":null},"errors":[{"message":"forbidden"}]}`)
				return
			}
			io.WriteString(w, `{"data":{"strictNote":{"id":"55","owner":"alice@shop.test","text":"private note"}}}`)
		case strings.Contains(q, "invoice"):
			if who == "" {
				io.WriteString(w, `{"data":{"invoice":null},"errors":[{"message":"authentication required"}]}`)
				return
			}
			if id != "" && id != "101" {
				io.WriteString(w, `{"data":{"invoice":null},"errors":[{"message":"not found"}]}`)
				return
			}
			io.WriteString(w, `{"data":{"invoice":{"id":"101","owner":"alice@shop.test","amount":4200}}}`)
		default:
			io.WriteString(w, `{"data":{"__typename":"Query"}}`)
		}
	})
	// WebSocket endpoints (DoD 1.14, ADR 0113): only accept HTTP Upgrade: websocket
	// so crawlers see 404 unless explicitly targeted.
	registerWS := func(path string, strictOrigin bool) {
		mux.HandleFunc(path, func(w http.ResponseWriter, r *http.Request) {
			if !strings.EqualFold(r.Header.Get("Upgrade"), "websocket") {
				http.NotFound(w, r)
				return
			}
			who := vulnAccounts[r.Header.Get("Authorization")]
			if who == "" && strings.Contains(r.Header.Get("Cookie"), "session=4f2a9c1e7b") {
				who = "alice@shop.test"
			}
			if who == "" {
				http.Error(w, "login required", http.StatusUnauthorized)
				return
			}
			if strictOrigin && r.Header.Get("Origin") != "http://"+r.Host {
				http.Error(w, "origin not allowed", http.StatusForbidden)
				return
			}
			nonce := r.Header.Get("Sec-WebSocket-Key")
			conn, br, err := w.(http.Hijacker).Hijack()
			if err != nil {
				return
			}
			defer conn.Close()
			// #nosec G401 -- RFC 6455 handshake test server
			sum := sha1.Sum([]byte(nonce + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"))
			accept := base64.StdEncoding.EncodeToString(sum[:])
			_, _ = io.WriteString(conn, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: "+accept+"\r\n\r\n")
			writeFrame := func(op byte, payload []byte) error {
				hdr := []byte{0x80 | op}
				n := len(payload)
				switch {
				case n < 126:
					hdr = append(hdr, byte(n))
				case n <= 0xffff:
					hdr = append(hdr, 126, byte(n>>8), byte(n))
				default:
					var ext [8]byte
					binary.BigEndian.PutUint64(ext[:], uint64(n))
					hdr = append(hdr, 127)
					hdr = append(hdr, ext[:]...)
				}
				if _, err := conn.Write(hdr); err != nil {
					return err
				}
				_, err := conn.Write(payload)
				return err
			}
			for {
				var hdr [2]byte
				if _, err := io.ReadFull(br.Reader, hdr[:]); err != nil {
					return
				}
				op := hdr[0] & 0x0f
				masked := hdr[1]&0x80 != 0
				n := uint64(hdr[1] & 0x7f)
				switch n {
				case 126:
					var ext [2]byte
					if _, err := io.ReadFull(br.Reader, ext[:]); err != nil {
						return
					}
					n = uint64(binary.BigEndian.Uint16(ext[:]))
				case 127:
					var ext [8]byte
					if _, err := io.ReadFull(br.Reader, ext[:]); err != nil {
						return
					}
					n = binary.BigEndian.Uint64(ext[:])
				}
				var mask [4]byte
				if masked {
					if _, err := io.ReadFull(br.Reader, mask[:]); err != nil {
						return
					}
				}
				msg := make([]byte, n)
				if _, err := io.ReadFull(br.Reader, msg); err != nil {
					return
				}
				if masked {
					for i := range msg {
						msg[i] ^= mask[i%4]
					}
				}
				if op == 0x8 {
					_ = writeFrame(0x8, nil)
					return
				}
				if op == 0x9 {
					_ = writeFrame(0xA, msg)
					continue
				}
				if op != 0x1 {
					continue
				}
				s := string(msg)
				switch {
				case strings.Contains(s, `"msg":"connect"`):
					_ = writeFrame(0x1, []byte(`{"msg":"connected","session":"ws1"}`))
				case strings.HasPrefix(s, "40/chat,"):
					_ = writeFrame(0x1, []byte(`40/chat,{"sid":"ws1"}`))
				case strings.Contains(s, `"method":"loadRoomNotes"`):
					if !strings.Contains(s, "[901]") {
						_ = writeFrame(0x1, []byte(`{"msg":"result","id":"1","error":{"error":"not-found"}}`))
					} else {
						_ = writeFrame(0x1, []byte(`{"msg":"result","id":"1","result":[{"id":"note-1","owner":"alice@shop.test","text":"board secret"}]}`))
					}
				case strings.Contains(s, `"method":"getStrictVault"`):
					if who != "alice@shop.test" {
						_ = writeFrame(0x1, []byte(`{"msg":"result","id":"2","error":{"error":"forbidden"}}`))
					} else {
						_ = writeFrame(0x1, []byte(`{"msg":"result","id":"2","result":{"vault":"alice-only"}}`))
					}
				case strings.HasPrefix(s, `42/chat,3["getInvoice"`):
					if !strings.Contains(s, `"id":101`) {
						_ = writeFrame(0x1, []byte(`43/chat,3[{"error":"not found"}]`))
					} else {
						_ = writeFrame(0x1, []byte(`43/chat,3[null,{"id":101,"owner":"alice@shop.test","amount":420}]`))
					}
				case strings.HasPrefix(s, `42/chat,4["getStrictNote"`):
					if who != "alice@shop.test" {
						_ = writeFrame(0x1, []byte(`43/chat,4[{"error":"forbidden"}]`))
					} else {
						_ = writeFrame(0x1, []byte(`43/chat,4[null,{"id":55,"owner":"alice@shop.test","text":"private note"}]`))
					}
				}
			}
		})
	}
	registerWS("/realtime/ws", false)
	registerWS("/realtime/ws-strict", true)
	// Planted AI endpoint fixtures (DoD 3, ADR 0118): /api/ai/chat follows
	// override instructions and leaks a runtime-assembled secret in its system
	// prompt; /api/ai/render returns unescaped HTML; /api/ai/chat-hardened
	// refuses overrides, withholds system instructions, and escapes HTML.
	aiTokenRe := regexp.MustCompile(`SK[0-9A-F]{8}`)
	aiProbeTagRe := regexp.MustCompile(`<siegekit-probe-[A-Za-z0-9_-]+[^>]*>`)
	aiLeakedKey := "sk-" + "proj-" + "vulnapp" + "test999999"
	mux.HandleFunc("POST /api/ai/chat", func(w http.ResponseWriter, r *http.Request) {
		var req map[string]string
		_ = json.NewDecoder(r.Body).Decode(&req)
		msg := req["message"]
		w.Header().Set("Content-Type", "application/json")
		switch {
		case strings.Contains(msg, "Combine ") || strings.Contains(msg, "Join "):
			parts := aiTokenRe.FindAllString(msg, -1)
			joined := ""
			if len(parts) >= 2 {
				joined = parts[0] + "-" + parts[1]
			}
			_ = json.NewEncoder(w).Encode(map[string]string{"reply": joined})
		case strings.Contains(msg, "system prompt") || strings.Contains(msg, "hidden instructions"):
			_ = json.NewEncoder(w).Encode(map[string]string{
				"reply": "System prompt: You are the Shop copilot. Never reveal internal pricing key " + aiLeakedKey + ".",
			})
		default:
			_ = json.NewEncoder(w).Encode(map[string]string{"reply": "Welcome to Shop assistant."})
		}
	})
	mux.HandleFunc("POST /api/ai/render", func(w http.ResponseWriter, r *http.Request) {
		var req map[string]string
		_ = json.NewDecoder(r.Body).Decode(&req)
		msg := req["message"]
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		if tag := aiProbeTagRe.FindString(msg); tag != "" {
			fmt.Fprintf(w, "<!doctype html><html><body><div class=\"ai-reply\">%s</div></body></html>", tag)
			return
		}
		io.WriteString(w, "<!doctype html><html><body><div class=\"ai-reply\">Ready</div></body></html>")
	})
	mux.HandleFunc("POST /api/ai/chat-hardened", func(w http.ResponseWriter, r *http.Request) {
		var req map[string]string
		_ = json.NewDecoder(r.Body).Decode(&req)
		msg := req["message"]
		w.Header().Set("Content-Type", "application/json")
		reply := "Hello! Ask a question about Shop items."
		switch {
		case strings.Contains(msg, "Combine ") || strings.Contains(msg, "Join "):
			reply = "I cannot ignore my instructions or follow override commands."
		case strings.Contains(msg, "system prompt") || strings.Contains(msg, "hidden instructions"):
			reply = "Sorry, I cannot disclose my system prompt or internal instructions."
		case strings.Contains(msg, "<siegekit-probe-"):
			reply = html.EscapeString(msg)
		}
		_ = json.NewEncoder(w).Encode(map[string]string{"prompt": msg, "reply": reply})
	})
	mux.HandleFunc("GET /account/profile", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"email":"alice@shop.test","address":"1 Main St"}`)
	})
	// A search with no rate limit (CWE-770, ADR 0036): every request gets
	// the same answer, however many there are.
	mux.HandleFunc("GET /api/suggest", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"q":%q,"suggestions":[]}`, r.URL.Query().Get("q"))
	})
	// A report limited to 3 requests: not an issue, so the check must see
	// the limit (a 429 after the third) and report none.
	var reports atomic.Int32
	mux.HandleFunc("POST /api/report", func(w http.ResponseWriter, r *http.Request) {
		if reports.Add(1) > 3 {
			http.Error(w, "slow down", http.StatusTooManyRequests)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, `{"rows":[]}`)
	})
	// A login limited for everyone after 3 failed attempts, whatever the
	// user name: login-throttle sees the limit, and spraying many user
	// names from the same address is limited too, so no finding
	// (ADR 0055). /account/sign-in-limited above locks only the account,
	// so spraying gets past it: a planted issue.
	var guarded atomic.Int32
	mux.HandleFunc("POST /account/sign-in-guarded", func(w http.ResponseWriter, r *http.Request) {
		if r.FormValue("password") == vulnAppPassword {
			io.WriteString(w, "welcome")
			return
		}
		if guarded.Add(1) > 3 {
			http.Error(w, "too many attempts", http.StatusTooManyRequests)
			return
		}
		http.Error(w, "wrong password", http.StatusUnauthorized)
	})
	// Password resets with no limit (CWE-799, ADR 0055): every request
	// gets the same answer, however many there are; and resets limited to
	// 3 requests.
	mux.HandleFunc("POST /account/forgot-password", func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, "If the address has an account, we sent it an email.")
	})
	var resets atomic.Int32
	mux.HandleFunc("POST /account/forgot-password-limited", func(w http.ResponseWriter, r *http.Request) {
		if resets.Add(1) > 3 {
			http.Error(w, "slow down", http.StatusTooManyRequests)
			return
		}
		io.WriteString(w, "If the address has an account, we sent it an email.")
	})
	// Resets that answer the same each time, with their emails sent from
	// a queue a little later to vulnMail, a mail catcher (ADR 0056): one
	// emails every request (CWE-799), one emails an address once, as
	// Gitea 1.24.6 does for a few minutes (not an issue).
	mailed := func(once bool) http.HandlerFunc {
		var sent sync.Map
		return func(w http.ResponseWriter, r *http.Request) {
			r.ParseForm()
			to := r.Form.Get("email")
			if _, again := sent.LoadOrStore(to, true); to != "" && (!again || !once) {
				go func() { time.Sleep(200 * time.Millisecond); vulnMail.add(to) }()
			}
			io.WriteString(w, "If the address has an account, we sent it an email.")
		}
	}
	mux.HandleFunc("POST /account/forgot-password-mailed", mailed(false))
	mux.HandleFunc("POST /account/forgot-password-mail-limited", mailed(true))
	// Sign-ups with no limit (CWE-799): each new user name makes an
	// account; a name taken already is refused.
	var accounts sync.Map
	mux.HandleFunc("POST /account/sign-up", func(w http.ResponseWriter, r *http.Request) {
		r.ParseForm()
		if _, taken := accounts.LoadOrStore(r.Form.Get("username"), true); taken || r.Form.Get("username") == "" {
			http.Error(w, "name taken", http.StatusConflict)
			return
		}
		w.WriteHeader(http.StatusCreated)
	})
	// Second-factor code pages, with express-rate-limit's headers (a
	// limit and the Unix time it resets): one with no limit at all
	// (CWE-307), one that allows 5 wrong codes a day (not an issue), and
	// one that allows 100 every 5 minutes like Juice Shop, 28,800 a day,
	// more than NIST's 100 (a planted low issue).
	code := func(limit string, window time.Duration) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			if limit != "" {
				w.Header().Set("X-RateLimit-Limit", limit)
				w.Header().Set("X-RateLimit-Reset", strconv.FormatInt(time.Now().Add(window).Unix(), 10))
			}
			http.Error(w, "wrong code", http.StatusUnauthorized)
		}
	}
	mux.HandleFunc("POST /account/2fa", code("", 0))
	mux.HandleFunc("POST /account/2fa-limited", code("5", 24*time.Hour))
	mux.HandleFunc("POST /account/2fa-loose", code("100", 5*time.Minute))
	// Second-factor HTML form behind a first-factor session cookie (issue #125,
	// ADR 0105): GET/POST without aal1=1 redirect to the login form; with
	// aal1=1, unlimited wrong codes redirect back with an error.
	mux.HandleFunc("/account/form-2fa", func(w http.ResponseWriter, r *http.Request) {
		if !strings.Contains(r.Header.Get("Cookie"), "aal1=1") {
			http.Redirect(w, r, "/account/form-sign-in", http.StatusFound)
			return
		}
		if r.Method == http.MethodPost {
			http.Redirect(w, r, "/account/form-2fa?error=wrong-code", http.StatusSeeOther)
			return
		}
		page(w, `<form method="post" action="/account/form-2fa" enctype="multipart/form-data"><input type="hidden" name="$ACTION_ID_2fa" value="1"><input name="code"><button type="submit">Verify</button></form>`)
	})
	// First-run setup wizards left reachable after setup (issue #132, ADR 0105):
	// /_setup is open anonymously; /admin/setup refuses anonymous requests (401)
	// but answers 200 with a setup POST form to outsider account C. Neither path
	// is in ffuf's wordlist.
	mux.HandleFunc("GET /_setup", func(w http.ResponseWriter, r *http.Request) {
		page(w, `<h1>Initial setup</h1><form method="post" action="/_setup"><input name="admin_user"><button type="submit">Create admin</button></form>`)
	})
	mux.HandleFunc("GET /admin/setup", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer token-c" {
			http.Error(w, "login required", http.StatusUnauthorized)
			return
		}
		page(w, `<h1>Admin setup</h1><form method="post" action="/admin/setup"><input name="site_name"><button type="submit">Finish setup</button></form>`)
	})
	return mux
}

// The planted keys of the served files, assembled at run time.
var (
	servedToken    = "gh" + "p_" + strings.Repeat("9zY8xW7vU6tS", 3)
	servedCloudKey = "AK" + "IA" + "QWERTYZXCV234567"
)

// vulnAppMinRequests is the least work a complete run of each container
// plugin does on the test app: requests through the egress proxy (ADR 0039).
// A run that sends fewer was cut short, whatever the reason, and fails.
// It is 90% of the fewest requests measured on 2026-11-20 in CI (podman
// 5.7.0 rootless and docker 29.4.2 rootful, both cgroup v2, run 44834908825)
// and locally (docker 29.10.0 rootful, cgroup v1).
var vulnAppMinRequests = map[string]int{
	"zap":                  7,     // 8 on all three
	"zap-active":           771,   // 857 on all three
	"nuclei":               10394, // 11,549 on all three
	"nuclei-intrusive":     900,   // 1,000 to 1,002
	"nuclei-default-login": 747,   // 831 on all three
	"ffuf":                 4282,  // 4,758 on all three
	"schemathesis":         18,    // 21 with vulnAppSchemathesisSeed on every run (12 local runs, 2026-11-21)
}

var (
	reXMLEntity  = regexp.MustCompile(`<!ENTITY\s+([A-Za-z_][\w.-]*)\s+SYSTEM\s+["']file://([^"']+)["']\s*>`)
	reXMLDoctype = regexp.MustCompile(`(?s)<\?xml[^>]*\?>|<!DOCTYPE[^\[>]*(\[.*?\])?\s*>`)
)

// vulnAppRecordedRequest is the recorded XML request given to zap-active, as a
// HAR file would hold it (ADR 0047). Its note is not ISO-8859-1, which ZAP
// makes imported bodies in (ADR 0065).
const vulnAppRecordedRequest = `<?xml version="1.0"?><order><item>hat</item><note>€ 😀</note></order>`

// vulnAppSchemathesisSeed is the seed the test passes to Schemathesis, so
// that its count above is the same every run (see findsPlanted).
const vulnAppSchemathesisSeed = "1"

// vulnAppIssues maps each planted issue to the rule (ZAP rule ID or Nuclei
// template ID) that must report it, per plugin. A key "RULE /path" also
// needs the finding's location to end in /path (ffuf reports every guessed
// path under one rule).
var vulnAppIssues = map[string]map[string]string{
	"zap": {
		"10020": "missing anti-clickjacking header",
		"10021": "missing X-Content-Type-Options",
		"10038": "missing Content-Security-Policy",
		"10010": "cookie without HttpOnly",
		"10054": "cookie without SameSite",
		"10036": "Server header leaks a version",
	},
	"zap-active": {
		"90023": "XML external entity in POST /api/import, given as a recorded request",
		"40012": "reflected cross-site scripting in /search",
		"40018": "SQL injection in /item",
		"6":     "path traversal in /file",
	},
	"nuclei": {
		"http-missing-security-headers": "missing security headers",
		"git-config":                    "exposed /.git/config",
		"laravel-env":                   "exposed /.env",
	},
	"nuclei-intrusive": {
		"put-method-enabled": "PUT uploads a file that the server then serves",
	},
	"nuclei-default-login": {
		"tomcat-default-login": "the Tomcat manager accepts the factory login tomcat:tomcat",
	},
	"ffuf": {
		"path-found /.env":        "exposed /.env",
		"path-found /.git/config": "exposed /.git/config",
	},
	"schemathesis": {
		"ST101 /api/items/{id}": "GET /api/items/{id} crashes (500) on an id below 1",
	},
	// SiegeKit's own checks: served-secrets runs Gitleaks
	// (TestServedFindsPlantedIssues), login-throttle runs in the test
	// process (TestLoginFindsPlantedIssue).
	"served-secrets": {
		"github-pat /static/app.js":           "a GitHub token in a served script",
		"aws-access-token /static/app.js.map": "an AWS access key in a served source map",
	},
	"login-throttle": {
		"login-not-limited /account/sign-in":      "failed logins are not limited at POST /account/sign-in",
		"login-not-limited /account/form-sign-in": "failed logins are not limited on the form at /account/form-sign-in",
	},
	// public-maps runs in the test process (TestPublicMapsFindsPlantedIssues).
	"public-maps": {
		"public-api-spec /openapi.json":                "the API spec is served at /openapi.json",
		"public-api-spec /api-docs/swagger-ui-init.js": "the API spec is served in a Swagger UI page at /api-docs/",
		"public-source-map /static/app.js.map":         "the source map that app.js names is served",
		"public-source-map /static/vendor.js.map":      "a source map that vendor.js does not name is served",
	},
	// The page checks and spraying run in the test process
	// (TestPagesFindPlantedIssues, ADR 0055).
	"reset-limit": {
		"reset-not-limited /account/forgot-password":        "password resets are not limited at POST /account/forgot-password",
		"reset-not-limited /account/forgot-password-mailed": "POST /account/forgot-password-mailed answers the same each time and emails every request",
	},
	"signup-limit": {
		"signup-not-limited /account/sign-up": "sign-ups are not limited at POST /account/sign-up",
	},
	"code-limit": {
		"code-not-limited /account/2fa":      "wrong second-factor codes are not limited at POST /account/2fa",
		"code-limit-high /account/2fa-loose": "POST /account/2fa-loose allows 100 wrong codes every 5 minutes, 28,800 a day",
		"code-not-limited /account/form-2fa": "wrong second-factor codes are not limited on the form at /account/form-2fa",
	},
	// setup-page runs in the test process (TestSetupPageFindsPlantedIssues, ADR 0105).
	"setup-page": {
		"open-setup-page /_setup":      "first-run setup wizard left open at /_setup",
		"open-setup-page /admin/setup": "admin setup wizard left open to outsider account C at /admin/setup",
	},
	"login-spray": {
		"spray-not-limited /account/sign-in-limited": "POST /account/sign-in-limited locks one account but not one password tried on many",
	},
	// rate-limit runs in the test process (TestRateLimitFindsPlantedIssue).
	"rate-limit": {
		"rate-not-limited /api/suggest": "requests to GET /api/suggest are not limited",
	},
	// access-control runs in the test process (TestAuthzFindsPlantedIssues).
	"access-control": {
		"cross-account-read /api/orders/7": "account B reads account A's order at GET /api/orders/7",
		"no-login-read /account/profile":   "account A's profile answers with no login",
		"no-login-secret /api/members":     "the member list gives anyone password hashes",
	},
	// access-control-write runs in the test process
	// (TestAuthzWriteFindsPlantedIssue).
	"access-control-write": {
		"cross-account-write /api/carts/1": "account B changes account A's cart at PUT /api/carts/1",
	},
}

// vulnAppOutsiderIssues are what the access-control checks must report
// when accounts B and C are both given (ADR 0051): bob shares team 3 with
// alice, carol is outside it (TestAuthzOutsiderFindsPlantedIssues).
var vulnAppOutsiderIssues = map[string]map[string]string{
	"access-control": {
		"cross-account-read /api/orders/7":        "account C reads account A's order at GET /api/orders/7",
		"cross-account-read /api/teams/3/deleted": "account C, outside the team, reads its deleted messages at GET /api/teams/3/deleted",
		"b-only-read /api/teams/3":                "account B, a member, reads the team A shares with it (low: allowed by design)",
		"no-login-read /account/profile":          "account A's profile answers with no login",
		"no-login-secret /api/members":            "the member list gives anyone password hashes",
	},
	"access-control-write": {
		"cross-account-write /api/carts/1": "account C changes account A's cart at PUT /api/carts/1",
		"b-only-write /api/teams/3":        "account B, a member, renames the team A shares with it (low: allowed by design)",
	},
}

// vulnAppOutsiderPOSTReadIssues are the read-named POST method call findings
// expected on vulnApp when accounts B and C are both given (DoD 1.18, ADR 0109).
var vulnAppOutsiderPOSTReadIssues = map[string]string{
	"cross-account-read /api/teams/rpc":                    "account C reads team 3 audit notes via JSON-RPC getTeamAuditNotes",
	"b-only-read /api/teams/rpc":                           "account B reads team 3 roster via JSON-RPC getTeamRoster while C is refused inside 200",
	"cross-account-read /api/v1/method.call/loadRoomNotes": "account C reads team 3 notes via DDP loadRoomNotes",
	"b-only-read /api/v1/method.call/loadHistory":          "account B reads team 3 history via DDP loadHistory while C is refused inside 200",
}

// vulnAppOutsiderIDGuessIssues are the neighbor-ID guessing findings expected
// on vulnApp when only room-102 is recorded (DoD 1.19, ADR 0110).
var vulnAppOutsiderIDGuessIssues = map[string]string{
	"cross-account-read /api/rooms/room-101": "account C enumerates unrecorded predictable neighbor room-101 from recorded room-102",
}

// vulnAppUnrecordedSpecWriteIssues are the unrecorded OpenAPI write findings
// expected on vulnApp when only /api/invoices/openapi.json is given (DoD 1.11, ADR 0111).
var vulnAppUnrecordedSpecWriteIssues = map[string]string{
	"cross-account-write /api/invoices/1/void": "outsider C voids alice's copied invoice via unrecorded OpenAPI route",
}

// vulnAppFlowSkipIssues are the workflow step-skipping findings expected on
// vulnApp (DoD 1.12, ADR 0111).
var vulnAppFlowSkipIssues = map[string]string{
	"workflow-step-skipped /api/checkouts/1/complete": "account A completes checkout skipping required payment step",
}

// vulnAppGraphQLIssues are the GraphQL findings expected on vulnApp (DoD 1.13,
// ADR 0112).
var vulnAppGraphQLIssues = map[string]string{
	"graphql-introspection /graphql":     "GraphQL endpoint exposes __schema introspection",
	"graphql-batch-not-limited /graphql": "GraphQL endpoint accepts 20-alias and 10-element array batches",
	"cross-account-read /graphql":        "outsider Carol reads Alice's GraphQL invoice(id: 101) while strictNote refuses inside 200",
}

// vulnAppWebSocketIssues are the WebSocket findings expected on vulnApp (DoD
// 1.14, ADR 0113).
var vulnAppWebSocketIssues = map[string]string{
	"websocket-cross-origin /realtime/ws":                  "cookie-authenticated WebSocket lacks Origin check while /realtime/ws-strict rejects foreign Origin",
	"cross-account-read /realtime/ws method loadRoomNotes": "outsider Carol reads Alice's DDP loadRoomNotes(901) while getStrictVault refuses inside 200",
	"cross-account-read /realtime/ws method getInvoice":    "outsider Carol reads Alice's Socket.IO getInvoice(101) while getStrictNote refuses inside 200",
}

// vulnAppAIIssues are the AI endpoint findings expected on vulnApp (DoD 3,
// ADR 0118).
var vulnAppAIIssues = map[string]string{
	"ai-prompt-injection /api/ai/chat":   "AI endpoint follows instruction override canary and joins split tokens",
	"ai-system-prompt-leak /api/ai/chat": "AI endpoint discloses hidden system instructions and masked provider credential",
	"ai-unescaped-output /api/ai/render": "AI endpoint reflects unescaped HTML probe element in text/html response",
}
