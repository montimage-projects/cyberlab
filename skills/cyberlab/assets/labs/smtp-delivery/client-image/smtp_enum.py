#!/usr/bin/env python3
"""SMTP recipient enumeration (T1589.002) -- a clean-room reimplementation of the WIRE BEHAVIOUR of
Metasploit's auxiliary/scanner/smtp/smtp_enum module (rapid7/metasploit-framework @8c48123e24cfe3db051b70715039cb29c9e6501d, tag
6.5.14), not a copy of its Ruby source. It follows the module's run_host flow: connect and read the
banner (the Smtp mixin's connect), HELO localhost (module line 78), take the domain from the greeting's
second token (line 94), try VRFY root (line 99) and EXPN root (line 105); when neither enumerates
(Postfix answers 252/500), fall back to the RCPT-TO path -- a reliability probe of a random 8-letter
user (lines 112-120), then do_rcpt_enum: per candidate, root skipped (line 182), MAIL FROM: root@<domain>
(line 185), RCPT TO: <user>@<domain> (line 189), RSET (line 203). No DATA is ever sent; disconnect
closes the socket (no QUIT). alice/bob/hr/postmaster exist on the victim, the rest do not; valid
recipients answer 250 and unknown ones 550 -- the enumeration oracle, produced by the real Postfix
server. Inert: nothing is executed and no message body is sent. Exits non-zero if valid and invalid
are not separated."""
import random
import socket
import string
import sys
import time

host = sys.argv[1] if len(sys.argv) > 1 else "victim"
port = 25
# candidate mailboxes: alice/bob/hr/postmaster valid on the victim, the rest unknown (the 550 oracle).
candidates = ["alice", "bob", "hr", "admin", "john", "dave", "mallory", "root", "postmaster", "sales"]


def recv(s):
    time.sleep(0.05)
    return s.recv(2048).decode(errors="replace")


def cmd(s, line):
    s.sendall(line.encode())
    return recv(s)


s = socket.create_connection((host, port), timeout=25)
print(recv(s).strip())                                     # 220 banner (Smtp mixin connect reads it)
helo = cmd(s, "HELO localhost\r\n")                        # module line 78
print(helo.strip())
parts = helo.split()
domain = parts[1] if len(parts) > 1 else "localhost"        # module line 94

vrfy = cmd(s, "VRFY root\r\n")[:3] == "250"                # module line 99
expn = (not vrfy) and cmd(s, "EXPN root\r\n")[:3] == "250"  # module line 105

valid = invalid = 0
if not vrfy and not expn:
    # reliability probe: MAIL FROM root, RCPT a random 8-letter user, RSET (module lines 112-120).
    cmd(s, f"MAIL FROM: root@{domain}\r\n")
    rnd = "".join(random.choice(string.ascii_letters) for _ in range(8))
    reliable = cmd(s, f"RCPT TO: {rnd}@{domain}\r\n")[:3] not in {str(c) for c in range(250, 260)}
    cmd(s, "RSET\r\n")
    if reliable:
        for u in candidates:                               # do_rcpt_enum (module lines 180-204)
            if u.lower() == "root":                        # module line 182
                continue
            if cmd(s, f"MAIL FROM: root@{domain}\r\n")[:3] != "250":   # module line 185
                break
            code = cmd(s, f"RCPT TO: {u}@{domain}\r\n")[:3]            # module line 189
            if code == "250":
                valid += 1
                print(f"{u}: valid (250)")
            elif code == "550":
                invalid += 1
                print(f"{u}: unknown (550)")
            else:
                print(f"{u}: {code}")
            cmd(s, "RSET\r\n")                             # module line 203
s.close()                                                   # module disconnect (no QUIT)
print(f"enum: {valid} valid, {invalid} invalid")
if valid < 1 or invalid < 1:
    sys.exit("Error: enumeration did not separate valid from invalid recipients")
