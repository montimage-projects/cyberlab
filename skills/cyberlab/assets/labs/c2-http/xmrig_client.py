#!/usr/bin/env python3
"""c2-http lab XMRig Stratum client (from the US26 batch-3 g3-xmrig-stratum lab). Two modes:
  xmrig        : reimplements XMRig's Stratum wire messages from xmrig/xmrig
                 src/base/net/stratum/Client.cpp @05dd6dcc406799ba21914c2384f51cb2d59b45ce: login
                 (id 1, method "login", params with agent "XMRig/<ver>", line 644-654), submit (method
                 "submit", nonce 8 hex / result 64 hex, line 249) and keepalived (line 873). The agent
                 string format is Platform::createUserAgent() (Platform_unix.cpp lines 51/54). Mines
                 nothing; nonces/results are inert.
  xmrig-benign : a generic JSON-RPC client on the same port (ping/status/get_info/version)."""
import socket, json, sys, time
host = sys.argv[1]; MODE = sys.argv[2] if len(sys.argv) > 2 else "xmrig"
if MODE not in ("xmrig", "xmrig-benign"):
    sys.exit("unknown mode %r (xmrig, xmrig-benign)" % MODE)
def send_recv(f, obj):
    f.write((json.dumps(obj)+"\n").encode())
    return f.readline()
def attack():
    s = socket.create_connection((host, 3333), timeout=8); f = s.makefile("rwb", buffering=0)
    login = {"id":1,"jsonrpc":"2.0","method":"login","params":{
        "login":"48edfHu7V9Z84YzzMa6fUueoELZ9ZRXq9VetWzYGzKt52XU5xvqgzYnDK9URnRoJMk1j8nLwEVsaSWJ4fhdUyZ2SG5ygb9","pass":"x",
        "agent":"XMRig/6.21.0 (Linux x86_64) libuv/1.44.2 gcc/11.2.0","rigid":"lab-rig"}}
    print("login resp:", send_recv(f, login)[:120], flush=True)
    for seq in (2,3):
        submit = {"id":seq,"jsonrpc":"2.0","method":"submit","params":{
            "id":"lab-sess-1","job_id":"lab-job-1","nonce":"%08x" % (0x11223300+seq),"result":"ab"*32}}
        print("submit resp:", send_recv(f, submit)[:80], flush=True); time.sleep(0.3)
    print("keepalive:", send_recv(f, {"id":4,"jsonrpc":"2.0","method":"keepalived","params":{"id":"lab-sess-1"}})[:80], flush=True)
    s.close()
def benign():
    s = socket.create_connection((host, 3333), timeout=8); f = s.makefile("rwb", buffering=0)
    for i,m in enumerate(["ping","status","get_info","version"],1):
        print(m, send_recv(f, {"id":i,"jsonrpc":"2.0","method":m,"params":{}})[:60], flush=True); time.sleep(0.2)
    s.close()
time.sleep(2)
(benign if MODE=="xmrig-benign" else attack)()
