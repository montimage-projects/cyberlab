#!/usr/bin/env python3
"""Write the lab's inert files (deterministic). Nothing here is executable code."""
import os

# Inert "tool": DOS MZ magic, e_lfanew = 0, then an ASCII label. No PE header, no code.
STUB = b"MZ" + b"\x00" * 58 + b"\x00\x00\x00\x00" + b"LAB-INERT-STUB: not an executable, cyberlab ftp lab\n"
FILES = {
    "/srv/msfftp/tool.exe": STUB,                         # served by the Metasploit FTP server reimplementation
    "/srv/msfftp/readme.txt": b"lab c2 ftp root\n",
    "/home/ftpuser/files/tool.exe": STUB,                 # served by vsftpd (ftp-lateral-download)
    "/home/ftpuser/files/report-2025-q1.txt": b"Quarterly report (lab text, benign).\n" * 40,
}
for path, body in FILES.items():
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "wb") as fh:
        fh.write(body)
    os.chmod(path, 0o644)
