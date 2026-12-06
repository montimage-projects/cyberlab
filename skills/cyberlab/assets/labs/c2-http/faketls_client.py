#!/usr/bin/env python3
"""c2-http lab FakeTLS client (from the US26 batch-3 g3-faketls lab, its v3 generator). Two modes:
  faketls : byte-faithful reimplementation of raykaryshyn/FakeTLS client.c @a8895ce (craft_cli_hel,
           lines 17-114; snd_cli_hel_fin, lines 174-189). The ClientHello uses the same fixed 103-byte
           extension template (ext_oth_p1[0:103], lines 45-59), the same field order/lengths, and the
           same PRNG behaviour: glibc rand()/srand(time(0)) is reimplemented here and seeded with
           int(time.time()) exactly where client.c calls srand, so client_random (cv_el_r1, line 79),
           session_id (cv_el_r2, line 80) and the x25519 key_share pubkey (ext_oth_p2, line 63) share
           bytes of one glibc sequence, as client.c produces. SNI is chosen from client.c's 14-name list
           (lines 18-25). Shell is INERT (fixed string; nothing executed). No egress; no vendored source.
  tls-benign : a real TLS 1.2 client (stdlib ssl) to the same server (normal HTTPS)."""
import socket, ssl, sys, time, os

host = sys.argv[1]; MODE = sys.argv[2] if len(sys.argv) > 2 else "faketls"
if MODE not in ("faketls", "tls-benign"):
    sys.exit("unknown mode %r (faketls, tls-benign)" % MODE)
RC4_KEY = bytes([0x79,0xE1,0x0A,0x5D,0x87,0x7D,0x9F,0xF7,0x5D,0x12,0x2E,0x11,0x65,0xAC,0xE3,0x25])

class GlibcRand:
    """glibc rand()/random() TYPE_3 (deg=31, sep=3); verified byte-identical to libc on the build host."""
    def __init__(self, seed):
        deg = 31; self.deg = deg; sep = 3
        r = [0]*deg
        r[0] = seed & 0xffffffff
        if r[0] == 0: r[0] = 1
        for i in range(1, deg):
            hi = r[i-1] // 127773; lo = r[i-1] % 127773
            w = 16807*lo - 2836*hi
            if w < 0: w += 2147483647
            r[i] = w
        self.r = r; self.fptr = sep; self.rptr = 0
        for _ in range(10*deg): self.next()
    def next(self):
        self.r[self.fptr] = (self.r[self.fptr] + self.r[self.rptr]) & 0xffffffff
        res = (self.r[self.fptr] >> 1) & 0x7fffffff
        self.fptr = (self.fptr + 1) % self.deg; self.rptr = (self.rptr + 1) % self.deg
        return res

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

# client.c ext_oth_p1[0:103] (lines 45-59): ec_point_formats, supported_groups, session_ticket,
# ext_master_secret, signature_algorithms, supported_versions, psk_kex_modes, key_share header.
TEMPLATE103 = bytes.fromhex("000b000403000102000a00160014001d0017001e0019001801000101010201030104002300000016000000170000000d001e001c040305030603080708080809080a080b080408050806040105010601002b0003020304002d00020101003300260024001d0020")
SERV_NAMES = [b"www.baidu.com", b"www.amazon.com", b"www.avast.com", b"www.apple.com", b"www.bing.com", b"www.dell.com", b"www.avira.com", b"www.microsoft.com", b"www.linkedin.com", b"www.paypal.com", b"www.uc.com", b"www.yahoo.com", b"www.wikipedia.com", b"www.wordpress.com"]

def client_hello():
    seed = int(time.time())                                   # client.c: srand(time(0))
    serv_name = SERV_NAMES[GlibcRand(seed).next() % 14]        # line 26-27
    sn = len(serv_name) & 0xff
    serv_list_s = (sn + 3) & 0xff
    ext_serv_s  = (serv_list_s + 2) & 0xff
    ext_serv_pre = bytes([0x00,0x00, 0x00,ext_serv_s, 0x00,serv_list_s, 0x00, 0x00,sn])  # lines 32-37
    ext_serv = ext_serv_pre + serv_name
    ext_serv_ss = (len(ext_serv_pre) + sn) & 0xff
    g1 = GlibcRand(seed)                                       # line 61: srand(time(0))
    ext_oth_p2 = bytes(g1.next() & 0xff for _ in range(32))    # line 63: key_share pubkey
    ext_oth = TEMPLATE103 + ext_oth_p2                         # lines 65-66 (103 + 32 = 135)
    ext = ext_serv + ext_oth                                  # lines 71-72
    ext_s = (ext_serv_ss + 135) & 0xff                         # line 69
    g2 = GlibcRand(seed)                                       # line 77: srand(time(0))
    r1 = bytearray(32); r2 = bytearray(32)
    for i in range(32):                                        # lines 78-81
        r1[i] = g2.next() & 0xff                               # cv_el_r1 = client_random
        r2[i] = g2.next() & 0xff                               # cv_el_r2 = session_id
    cv_el = (bytes([0x03,0x03]) + bytes(r1) + bytes([0x20]) + bytes(r2)
             + bytes([0x00,0x08,0x13,0x02,0x13,0x03,0x13,0x01,0x00,0xff,0x01,0x00,0x00, ext_s]))  # lines 83-93
    cv_rest = cv_el + ext                                      # lines 98-100
    cv_rest_s = (len(cv_el) + ext_s) & 0xff                    # line 97 (len(cv_el)=81)
    top = bytes([0x16,0x03,0x01, 0x00, (cv_rest_s+4)&0xff, 0x01,0x00, 0x00, cv_rest_s])  # lines 103-107
    return top + cv_rest, serv_name.decode()

def fake_finished():
    seed = int(time.time())                                   # line 181: srand(time(0))
    g = GlibcRand(seed)
    body = bytes(g.next() & 0xff for _ in range(69))          # lines 180-183
    return bytes([0x14,0x03,0x03,0x00,0x01,0x01, 0x17,0x03,0x03,0x00,0x45]) + body  # cli_hel_fin_p1 (11) + 69

def faketls():
    time.sleep(2)
    s = socket.create_connection((host, 443), timeout=8)
    ch, sni = client_hello()
    s.sendall(ch)
    print("ClientHello %d bytes, SNI=%s" % (len(ch), sni), flush=True)
    sh = s.recv(5000)
    print("server resp %d bytes, first=%s" % (len(sh), sh[:11].hex()), flush=True)
    s.sendall(fake_finished())                                # client CCS + fake Finished (client.c)
    for cmd in (b"id\n", b"hostname\n"):                      # INERT shell, RC4-framed app_data
        enc = rc4(RC4_KEY, cmd)
        s.sendall(bytes([0x17,0x03,0x03]) + len(enc).to_bytes(2,"big") + enc)
        resp = s.recv(5000)
        if resp and resp[0:3] == bytes([0x17,0x03,0x03]):
            print("cmd %r -> %r (inert)" % (cmd, rc4(RC4_KEY, resp[5:])), flush=True)
        time.sleep(0.2)
    s.close()

def benign():
    time.sleep(2)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.maximum_version = ssl.TLSVersion.TLSv1_2
    ctx.check_hostname = False; ctx.verify_mode = ssl.CERT_NONE
    for _ in range(3):
        raw = socket.create_connection((host, 443), timeout=8)
        t = ctx.wrap_socket(raw, server_hostname="www.example.invalid")
        t.sendall(b"GET / HTTP/1.1\r\nHost: www.example.invalid\r\n\r\n"); t.recv(4096); t.close()
        time.sleep(0.2)
    print("benign TLS done", flush=True)

(benign if MODE == "tls-benign" else faketls)()
