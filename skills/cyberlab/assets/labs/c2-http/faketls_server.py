#!/usr/bin/env python3
"""c2-http lab FakeTLS server (from the US26 batch-3 g3-faketls lab). Two modes:
  faketls : reimplements the FakeTLS C2 server wire behaviour from raykaryshyn/FakeTLS server.go
           (commit a8895ce19251b648d2e215c9b960f34e03f7be2a). Emits a TLS1.3 ServerHello (random fields, per server.go rand.Read) and application_data
           records; the "shell" is INERT (returns a fixed canned string; NO command is executed).
  tls-benign : a real TLS 1.2 server (stdlib ssl) with the self-signed certificate made at image build.
RC4 key is the documented FakeTLS key; used only to frame an inert canned response. No egress."""
import socket, ssl, sys, os

MODE = sys.argv[1] if len(sys.argv) > 1 else "faketls"
if MODE not in ("faketls", "tls-benign"):
    sys.exit("unknown mode %r (faketls, tls-benign)" % MODE)
HOST, PORT = "0.0.0.0", 443
RC4_KEY = bytes([0x79,0xE1,0x0A,0x5D,0x87,0x7D,0x9F,0xF7,0x5D,0x12,0x2E,0x11,0x65,0xAC,0xE3,0x25])

def rc4(key, data):
    S = list(range(256)); j = 0
    for i in range(256):
        j = (j + S[i] + key[i % len(key)]) & 0xff
        S[i], S[j] = S[j], S[i]
    out = bytearray(); i = j = 0
    for b in data:
        i = (i + 1) & 0xff; j = (j + S[i]) & 0xff
        S[i], S[j] = S[j], S[i]
        out.append(b ^ S[(S[i] + S[j]) & 0xff])
    return bytes(out)

# Exact ServerHello + fake handshake records from server.go @a8895ce19251b648d2e215c9b960f34e03f7be2a
def server_hello():
    aa = bytes([0x16,0x03,0x03,0x00,0x7a,0x02,0x00,0x00,0x76,0x03,0x03])
    ab = os.urandom(0x20)       # ServerHello random (random-filled, per server.go rand.Read)
    ac = bytes([0x20])         # session_id length
    ad = os.urandom(0x20)       # session_id (random-filled, per server.go rand.Read)
    ae = bytes([0x13,0x02,0x00,0x00,0x2e,0x00,0x2b,0x00,0x02,0x03,0x04,0x00,0x33,0x00,0x24,0x00,0x1d,0x00,0x20])
    af = os.urandom(0x20)       # key_share pubkey (random-filled, per server.go rand.Read)
    return aa+ab+ac+ad+ae+af
CCS = bytes([0x14,0x03,0x03,0x00,0x01,0x01])
def pad_rec(hdr, n): return bytes(hdr) + os.urandom(n)  # fixed length, random payload (server.go rand.Read)
EE   = pad_rec([0x17,0x03,0x03,0x00,0x17], 0x17)   # fake EncryptedExtensions
CERT = pad_rec([0x17,0x03,0x03,0x03,0x43], 0x343)  # fake Certificate
CV   = pad_rec([0x17,0x03,0x03,0x01,0x19], 0x119)  # fake CertificateVerify
FIN  = pad_rec([0x17,0x03,0x03,0x00,0x45], 0x45)   # fake Finished

def faketls_serve():
    srv = socket.socket(); srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind((HOST, PORT)); srv.listen(8)
    print("faketls server up on %d" % PORT, flush=True)
    while True:
        c, _ = srv.accept()
        try:
            hello = c.recv(5000)
            if hello[0:3] != bytes([0x16,0x03,0x01]):
                print("not a ClientHello", flush=True); c.close(); continue
            c.sendall(server_hello()); c.sendall(CCS)
            c.sendall(EE); c.sendall(CERT); c.sendall(CV); c.sendall(FIN)
            c.recv(5000)  # client CCS + Finished
            # command loop (INERT): read RC4 command, reply with a fixed canned string, execute nothing
            for _ in range(2):
                rec = c.recv(5000)
                if not rec or rec[0:3] != bytes([0x17,0x03,0x03]):
                    break
                canned = b"INERT-LAB: command not executed\n"
                enc = rc4(RC4_KEY, canned)
                hdr = bytes([0x17,0x03,0x03]) + len(enc).to_bytes(2,"big")
                c.sendall(hdr + enc)
        except Exception as e:
            print("err", e, flush=True)
        finally:
            c.close()

def benign_serve():
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.maximum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_cert_chain("/etc/lab-tls/server.crt", "/etc/lab-tls/server.key")
    srv = socket.socket(); srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind((HOST, PORT)); srv.listen(8)
    print("benign TLS server up on %d" % PORT, flush=True)
    while True:
        c, _ = srv.accept()
        try:
            s = ctx.wrap_socket(c, server_side=True)
            s.recv(4096); s.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"); s.close()
        except Exception as e:
            print("tls err", e, flush=True)

(benign_serve if MODE == "tls-benign" else faketls_serve)()
