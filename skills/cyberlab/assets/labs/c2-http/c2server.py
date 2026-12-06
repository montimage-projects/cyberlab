#!/usr/bin/env python3
# Caldera C2 server REIMPLEMENTATION (defensive lab stub, from the US26 batch-3 G1 caldera-http lab).
# Reproduces the MITRE Caldera HTTP contact server the Sandcat agent talks to: it accepts base64(JSON)
# agent profiles POSTed to /beacon and replies with a base64(JSON) tasking carrying one base64-encoded
# account-discovery command (ATT&CK T1087.002 "net user /domain"), then accepts the base64(JSON) results
# on the next /beacon. GET requests return a tiny static page (for the sandcat-benign browse trace).
# NOT the real Caldera server; it only reproduces the documented wire contract so IDS rules can be tested.
# Upstream contract: mitre/sandcat gocat/contact/api.go @1a688193ede137bb62d99084823fefd06d7f3e7d
#   (API_BEACON = "/beacon"; GetBeaconBytes POSTs base64(json(profile)); response is base64(JSON)).
import base64, json, http.server, socketserver

DISCOVERY_CMD = "net user /domain"          # Caldera T1087.002 domain-account discovery ability
TASKED = {"done": False}

class H(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    def log_message(self, *a): pass
    def _send(self, code, body=b"", ctype="text/plain"):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if body: self.wfile.write(body)
    def do_GET(self):
        page = b"<html><head><title>intranet</title></head><body><h1>Internal Portal</h1><p>Welcome.</p></body></html>"
        if self.path == "/favicon.ico": self._send(404)
        else: self._send(200, page, "text/html")
    def do_POST(self):
        n = int(self.headers.get("Content-Length", 0))
        raw = self.rfile.read(n)
        try:
            profile = json.loads(base64.b64decode(raw))
        except Exception:
            profile = {}
        paw = profile.get("paw", "unknown")
        if self.path == "/beacon":
            if profile.get("results"):
                resp = {"paw": paw, "sleep": 60, "watchdog": 0, "instructions": json.dumps([])}
            elif not TASKED["done"]:
                instr = [{"id": "d1a2b3c4", "sleep": 1, "command": base64.b64encode(DISCOVERY_CMD.encode()).decode(),
                          "executor": "cmd", "timeout": 60, "payloads": [], "uploads": []}]
                TASKED["done"] = True
                resp = {"paw": paw, "sleep": 3, "watchdog": 0, "instructions": json.dumps(instr)}
            else:
                resp = {"paw": paw, "sleep": 60, "watchdog": 0, "instructions": json.dumps([])}
            self._send(200, base64.b64encode(json.dumps(resp).encode()), "text/plain")
        else:
            self._send(404)

class S(socketserver.ThreadingTCPServer):
    allow_reuse_address = True

if __name__ == "__main__":
    print("[c2] Caldera-stub HTTP C2 on 0.0.0.0:8888 (/beacon)", flush=True)
    S(("0.0.0.0", 8888), H).serve_forever()
