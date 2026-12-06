#!/usr/bin/env python3
"""c2-http lab Stratum/JSON-RPC stub pool (from the US26 batch-3 g3-xmrig-stratum lab).
A minimal line-delimited JSON-RPC TCP server on 3333. Serves both the xmrig (Stratum mining) and
xmrig-benign (generic JSON-RPC) clients: a "login" gets a fake job, a "submit" gets {"status":"OK"},
"keepalived" gets {"status":"KEEPALIVED"}. It mines nothing and runs no payload."""
import socket, json, threading
HOST, PORT = "0.0.0.0", 3333
JOB = {"blob":"0e0e"+"00"*37,"job_id":"lab-job-1","target":"ffffff00","seed_hash":"ab"*32,"algo":"rx/0","height":1}
def handle(c):
    f = c.makefile("rwb", buffering=0)
    try:
        for line in f:
            line = line.strip()
            if not line: continue
            try: req = json.loads(line)
            except Exception: continue
            rid = req.get("id", 1); method = req.get("method", "")
            if method == "login":
                res = {"id":rid,"jsonrpc":"2.0","result":{"id":"lab-sess-1","job":JOB,"status":"OK"}}
            elif method == "submit":
                res = {"id":rid,"jsonrpc":"2.0","result":{"status":"OK"}}
            elif method in ("keepalived","keepalive"):
                res = {"id":rid,"jsonrpc":"2.0","result":{"status":"KEEPALIVED"}}
            else:
                res = {"id":rid,"jsonrpc":"2.0","result":{"status":"ok","method":method}}
            f.write((json.dumps(res)+"\n").encode())
    except Exception:
        pass
    finally:
        c.close()
srv = socket.socket(); srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
srv.bind((HOST, PORT)); srv.listen(16)
print("json-rpc/stratum stub up on %d" % PORT, flush=True)
while True:
    c,_ = srv.accept(); threading.Thread(target=handle, args=(c,), daemon=True).start()
