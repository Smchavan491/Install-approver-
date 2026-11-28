"""HTTP API + dashboard hosting (stdlib)."""
import os, re, json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from . import config
from .config import TOKEN
from .storage import init, submit, rows, override, recheck, audit_rows, verify_chain

class H(BaseHTTPRequestHandler):
    def send(self, code, body, ct="application/json"):
        b = body if isinstance(body, bytes) else json.dumps(body).encode()
        self.send_response(code); self.send_header("Content-Type", ct); self.send_header("Content-Length", str(len(b)))
        self.send_header("X-Content-Type-Options", "nosniff"); self.send_header("Content-Security-Policy", "default-src 'self' 'unsafe-inline'")
        self.end_headers(); self.wfile.write(b)
    def body(self):
        n = int(self.headers.get("Content-Length", 0))
        if n > 20000: raise ValueError("too large")
        return json.loads(self.rfile.read(n) or b"{}")
    def do_GET(self):
        if self.path == "/": return self.send(200, open(os.path.join(config.ROOT, "web", "index.html"), "rb").read(), "text/html")
        if self.path == "/api/requests": return self.send(200, rows())
        if self.path == "/api/audit": return self.send(200, {"chain_valid": verify_chain(), "entries": audit_rows()})
        self.send(404, {"error": "not found"})
    def do_POST(self):
        try:
            if self.path == "/api/requests": return self.send(200, {"id": submit(self.body())})
            if self.path == "/api/scenarios":
                return self.send(200, {"ids": [submit(s) for s in json.load(open(os.path.join(config.ROOT, "data", "scenarios.json")))]})
            if self.headers.get("X-Reviewer-Token") != TOKEN: return self.send(403, {"error": "reviewer token required"})
            if self.path == "/api/recheck": return self.send(200, {"downgraded": recheck()})
            m = re.match(r"/api/requests/(\d+)/override$", self.path)
            if m:
                b = self.body(); override(int(m.group(1)), b.get("reviewer", "reviewer"), b.get("decision", ""), b.get("reason", ""))
                return self.send(200, {"ok": True})
            self.send(404, {"error": "not found"})
        except ValueError as e: self.send(400, {"error": str(e)})
        except Exception: self.send(500, {"error": "internal error"})
    def log_message(self, *a): pass

def main():
    init()
    print(f"Dashboard: http://127.0.0.1:8000   Reviewer token: {TOKEN}")
    ThreadingHTTPServer(("127.0.0.1", 8000), H).serve_forever()
