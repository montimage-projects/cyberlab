#!/usr/bin/env python3
"""c2-http lab generic HTTP replay client (from the US26 batch-3 g3-http-c2 lab).
Sends each request of a JSON-lines file, one TCP connection per request, to <host>:<port>.
Usage: http_replay.py <host> <port> <requests.jsonl>
Each line: {"name": "...", "method": "GET", "path": "/", "headers": {"K": "V"}, "body": "..."}
Standard library only (the lab network is internal: nothing can be installed at run time).
Exits 1 when the file is missing or a line is not valid JSON, 2 when no request got a response."""
import http.client, json, sys, time

host, port, path = sys.argv[1], int(sys.argv[2]), sys.argv[3]
time.sleep(2)  # let tcpdump start
try:
    lines = [l for l in open(path, encoding="utf-8") if l.strip() and not l.startswith("#")]
except OSError as e:
    sys.exit(f"Error: cannot read {path}: {e}.")
ok = 0
for n, line in enumerate(lines, 1):
    try:
        r = json.loads(line)
    except json.JSONDecodeError as e:
        sys.exit(f"Error: {path} line {n} is not JSON ({e}).")
    body = r.get("body")
    c = http.client.HTTPConnection(host, port, timeout=5)
    try:
        c.request(r.get("method", "GET"), r.get("path", "/"), body=body.encode() if body else None,
                  headers={"Host": "victim", **r.get("headers", {})})
        print(f"{r.get('name', n)}: {c.getresponse().status}", flush=True)
        ok += 1
    except OSError as e:
        print(f"{r.get('name', n)}: no response ({e})", flush=True)
    finally:
        c.close()
    time.sleep(0.2)
if ok == 0:
    sys.exit("Error: no request got a response; is the victim up?")
