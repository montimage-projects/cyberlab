#!/usr/bin/env python3
"""Reimplementation (NOT the real tool) of the SNMP requests of Metasploit's auxiliary/scanner/snmp/snmp_enum
against a Linux net-snmp agent, rapid7/metasploit-framework commit b461f08ba3814614508938451552cffc33ac3c68
(tag 6.4.0). No Metasploit source is vendored; the behaviour follows these files at that commit:
  modules/auxiliary/scanner/snmp/snmp_enum.rb   request order (run_host)
  lib/msf/core/exploit/remote/snmp_client.rb    COMMUNITY public, VERSION 1, TIMEOUT 1, RETRIES 1, RPORT 161
  lib/snmp/manager.rb (vendored ruby-snmp)      RequestId, get, get_next, walk, validate_row, try_request
  lib/snmp/mib.rb                               varbind_list(:NullValue): every request varbind carries NULL
get_value = one SNMPv1 GetRequest per OID; walk([cols]) = GetNextRequest carrying every column, re-sent with the
returned names until the index column stops increasing or leaves its subtree. The Windows-only branches
(sysDescr =~ /Windows/: LanMgr users, services, shares, IIS counters) are not sent: the agent is Linux.
Request ids start at a random value below 2**31 per run and increment by one; a reply with another id is
ignored; a request unanswered after RETRIES+1 tries of TIMEOUT seconds ends the run (RequestTimeout).
Usage: snmp_enum_reimpl.py <agent address>"""
import os
import socket
import sys

HOST, PORT, COMM, TIMEOUT, RETRIES = sys.argv[1], 161, b"public", 1, 1
MAX_REQUEST_ID = 2 ** 31
GET, GETNEXT, END_OF_MIB_VIEW, NO_SUCH_INSTANCE = 0xA0, 0xA1, 0x82, 0x81
request_id = int.from_bytes(os.urandom(4), "big") % MAX_REQUEST_ID   # RequestId#initialize: rand(MAX_REQUEST_ID)


class RequestTimeout(Exception):
    pass


def next_id():
    global request_id
    request_id += 1
    if request_id == MAX_REQUEST_ID:
        request_id = 1
    return request_id


def ln(n):
    if n < 128:
        return bytes([n])
    b = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(b)]) + b


def tlv(t, v):
    return bytes([t]) + ln(len(v)) + v


def eint(i):
    return tlv(2, i.to_bytes(max(1, (i.bit_length() + 8) // 8), "big", signed=True))


def eoid(s):
    p = [int(x) for x in s.split(".")]
    out = bytes([40 * p[0] + p[1]])
    for n in p[2:]:
        enc = [n & 0x7F]
        n >>= 7
        while n:
            enc.insert(0, 0x80 | (n & 0x7F))
            n >>= 7
        out += bytes(enc)
    return tlv(6, out)


def dec(b, i):
    t, n = b[i], b[i + 1]
    i += 2
    if n & 0x80:
        k = n & 0x7F
        n = int.from_bytes(b[i:i + k], "big")
        i += k
    return t, b[i:i + n], i + n


def doid(v):
    p, n = [v[0] // 40, v[0] % 40], 0
    for x in v[1:]:
        n = (n << 7) | (x & 0x7F)
        if not x & 0x80:
            p.append(n)
            n = 0
    return ".".join(map(str, p))


def key(oid):
    return [int(x) for x in oid.split(".")]


sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)


def parse(data):
    """(request id, [(name, value tag)]) of a response message."""
    _, body, _ = dec(data, 0)
    _, _, i = dec(body, 0)
    _, _, i = dec(body, i)                      # version, community
    _, pdu, _ = dec(body, i)
    _, rid, j = dec(pdu, 0)
    _, _, j = dec(pdu, j)
    _, _, j = dec(pdu, j)                       # error-status, error-index (walk does not read them)
    _, vbs, _ = dec(pdu, j)
    out, k = [], 0
    while k < len(vbs):
        _, vb, k = dec(vbs, k)
        _, o, m = dec(vb, 0)
        out.append((doid(o), vb[m]))
    return int.from_bytes(rid, "big", signed=True), out


def request(tag, names):
    """manager.rb get/get_next + try_request: NULL varbinds, RETRIES+1 tries, ids must match."""
    rid = next_id()
    vbl = b"".join(tlv(0x30, eoid(o) + b"\x05\x00") for o in names)
    msg = tlv(0x30, eint(0) + tlv(4, COMM) + tlv(tag, eint(rid) + eint(0) + eint(0) + tlv(0x30, vbl)))
    for _ in range(RETRIES + 1):
        sock.sendto(msg, (HOST, PORT))
        sock.settimeout(TIMEOUT)
        try:
            while True:
                got_id, vbs = parse(sock.recvfrom(65535)[0])
                if got_id == rid:
                    return vbs
        except socket.timeout:
            continue
    raise RequestTimeout(f"host {HOST} not responding")


def get_value(oid):
    request(GET, [oid])


def walk(cols, index_column=0):
    start = list(cols)
    start_oid = last = start[index_column]
    names = list(cols)
    while True:
        vbs = request(GETNEXT, names)
        stop, tag = vbs[index_column]
        if tag == END_OF_MIB_VIEW:
            return
        if key(stop) <= key(last):              # also ends an SNMPv1 walk: noSuchName echoes the request
            return
        if not key(stop)[:len(key(start_oid))] == key(start_oid):
            return
        last = stop
        row = stop[len(start_oid):]             # validate_row: other columns are re-aimed at this row
        names = [vbs[i][0] if i == index_column or vbs[i][0] == start[i] + row else start[i] + row
                 for i in range(len(start))]


def run_host():
    p = "1.3.6.1.2.1."
    for o in ("1.5.0", "1.1.0", "1.4.0", "1.6.0", "1.3.0", "25.1.1.0", "25.1.2.0"):
        get_value(p + o)                        # sysName, sysDescr, sysContact, sysLocation, sysUpTime, hrSystem
    for o in ("4.1.0", "4.2.0", "6.10.0", "6.11.0", "6.12.0", "4.3.0", "4.9.0", "4.10.0"):
        get_value(p + o)                        # network information
    walk([p + "2.2.1." + c for c in ("1", "2", "6", "3", "4", "5", "10", "16", "7")])   # interfaces
    walk([p + "4.20.1." + c for c in ("2", "1", "3", "4")])                            # IP addresses
    walk([p + "4.21.1." + c for c in ("1", "7", "11", "3")])                           # routing
    walk([p + "6.13.1." + c for c in ("2", "3", "4", "5", "1")])                       # TCP connections
    walk([p + "7.5.1.1", p + "7.5.1.2"])                                                # UDP listeners
    walk([p + "25.2.3.1." + c for c in ("1", "2", "3", "4", "5", "6")])                # storage
    for c in ("1", "2", "3", "4", "5", "6"):
        get_value(p + "25.3.8.1." + c + ".1")                                           # file system
    walk([p + "25.3.2.1." + c for c in ("1", "2", "5", "3")])                          # devices
    walk([p + "25.6.3.1.1", p + "25.6.3.1.2"])                                          # software
    walk([p + "25.4.2.1." + c for c in ("1", "2", "4", "5", "7")])                     # processes


if __name__ == "__main__":
    try:
        run_host()
    except RequestTimeout:
        print(f"{HOST} SNMP request timeout.", file=sys.stderr)
        sys.exit(1)
    print("snmp_enum reimplementation done")
