# A stand-in for a Spring app with springdoc behind Spring Security's
# defaults on the docs path only: an open start page, /v3/api-docs answers
# 401, every other path 404 (temporary, PR #102 spec option a vs b).
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


class H(BaseHTTPRequestHandler):
    def do_GET(self):
        path = self.path.split("?")[0]
        if path == "/":
            body, code, ctype = b"<!doctype html><title>app</title><p>open start page</p>", 200, "text/html"
        elif path == "/v3/api-docs":
            body, code, ctype = b'{"error":"unauthorized"}', 401, "application/json"
        else:
            body, code, ctype = b'{"error":"not found"}', 404, "application/json"
        self.send_response(code)
        if code == 401:
            self.send_header("WWW-Authenticate", 'Basic realm="Realm"')
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *a):
        pass


ThreadingHTTPServer(("127.0.0.1", int(sys.argv[1])), H).serve_forever()
