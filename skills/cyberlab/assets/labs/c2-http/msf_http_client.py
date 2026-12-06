#!/usr/bin/env python3
"""c2-http lab Metasploit reverse_http stager client (from the US26 batch-3 g3-http-c2 lab, msf-http mode).
Reimplements the first-request GET of Metasploit's reverse_http stager: the stager URI is a base64url
string whose 8-bit checksum equals 92 (URI_CHECKSUM_INITW / URI_CHECKSUM_INITN, "native/windows"), and
whose length is at least URI_CHECKSUM_MIN_LEN = 5 characters. The stager polls the same URI.
Upstream: rapid7/metasploit-framework lib/rex/payloads/meterpreter/uri_checksum.rb
  @e5ae2aa5121bcc419b131c3ed38cdbe8a6de7764 (URI_CHECKSUM_INITW=92 line 12, URI_CHECKSUM_MIN_LEN=5 line 30,
  generate_uri_checksum line 117: len>=5, checksum8(uri)==sum).
GENERATOR FIX (issue #79): the batch-3 bundle used /aaa9 (checksum8==92 but only 4 characters, BELOW
  URI_CHECKSUM_MIN_LEN=5 so generate_uri_checksum raises ArgumentError on it). This client uses /C96QY,
  a valid 5-character base64url URI with checksum8==92 (C+9+6+Q+Y = 67+57+54+81+89 = 348, 348 % 256 = 92).
The Via / X-Forwarded-For headers stand for the intermediary proxy the operator hides the real C2 behind
(T1665 Hide Infrastructure). No shellcode is fetched; the static web victim answers 200. No egress."""
import http.client, sys, time

HOST = sys.argv[1] if len(sys.argv) > 1 else "198.51.100.34"
# A valid INITW/INITN stager URI: 5 base64url chars, checksum8 == 92 (>= URI_CHECKSUM_MIN_LEN).
STAGER_URI = "/C96QY"
UA = "Mozilla/5.0 (Windows NT 6.3; WOW64; Trident/7.0; rv:11.0) like Gecko"   # MSF default UA is randomized, not a marker

def csum8(s):
    return sum(s.encode()) % 256

def main():
    assert len(STAGER_URI.lstrip("/")) >= 5 and csum8(STAGER_URI.lstrip("/")) == 92, "stager URI must be >=5 chars, checksum8==92"
    time.sleep(2)
    for i in range(3):
        headers = {"Host": "victim", "User-Agent": UA, "Via": "1.1 proxy.cdn.invalid"}
        if i == 0:
            headers["X-Forwarded-For"] = "198.51.100.70"
        c = http.client.HTTPConnection(HOST, 80, timeout=5)
        try:
            c.request("GET", STAGER_URI, headers=headers)
            print(f"stager GET {STAGER_URI}: {c.getresponse().status}", flush=True)
        finally:
            c.close()
        time.sleep(0.2)

if __name__ == "__main__":
    main()
