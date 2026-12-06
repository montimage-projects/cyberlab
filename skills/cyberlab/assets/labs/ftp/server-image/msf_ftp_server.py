#!/usr/bin/env python3
"""Reimplementation (not the real tool) of Metasploit's FTP file server: auxiliary/server/ftp and the
Msf::Exploit::Remote::FtpServer mixin it includes, Metasploit Framework tag 6.4.0, commit
b461f08ba3814614508938451552cffc33ac3c68:
  https://github.com/rapid7/metasploit-framework/blob/b461f08ba3814614508938451552cffc33ac3c68/modules/auxiliary/server/ftp.rb
  https://github.com/rapid7/metasploit-framework/blob/b461f08ba3814614508938451552cffc33ac3c68/lib/msf/core/exploit/remote/ftp_server.rb
No Metasploit source is copied here beyond the reply strings. Defaults as the module ships them: FTPUSER and
FTPPASS unset (any login works), SRVPORT 21, PASVPORT 0 (an OS-chosen port). Serves only the inert files
under ROOT; STOR, MKD, DEL, RMD and REM are refused with "500 Access denied" exactly like the mixin.

Dispatch follows on_client_data: one recv per command, split on the first whitespace run; the module's
own handlers (USER, PASS, RETR, LIST, SIZE, CWD) win, then the mixin's case statement, then
"500 '<cmd> <arg>': command not understood.". Usage: msf_ftp_server.py <ftproot>
"""
import os
import socket
import sys
import threading
import time

ROOT = os.path.abspath(sys.argv[1])


def clean_path(p):
    # Rex::FileUtils.clean_path: strip parent-directory sequences
    old = None
    while old != p:
        old, p = p, p.replace("../", "").replace("..\\", "")
    return p


def rjoin(*parts):
    # Ruby File.join: concatenate with single separators (an absolute part does not reset the path)
    return "/" + "/".join(x.strip("/") for x in parts if x.strip("/"))


class Client:
    def __init__(self, c):
        self.c = c
        ip, port = c.getpeername()[:2]
        self.st = {"user": None, "pass": None, "cwd": "/", "auth": False}
        self.peer = ip
        self.mode, self.active_port = "active", 20          # active_data_port_for_client(c, 20)
        self.passive_sock = None

    def put(self, s):
        self.c.sendall(s.encode("latin-1"))

    def data_connection(self):                               # establish_data_connection, Timeout 20
        try:
            if self.mode == "active":
                return socket.create_connection((self.peer, self.active_port), timeout=20)
            if self.mode == "passive":
                self.passive_sock.settimeout(20)
                d, _ = self.passive_sock.accept()
                return d
        except OSError:
            return None
        return None

    # --- module handlers (ftp.rb) ---
    def on_user(self, arg):
        self.st["user"] = arg
        self.put("331 User name okay, need password...\r\n")

    def on_pass(self, arg):
        self.st["pass"] = arg
        self.put("230 Login OK\r\n")
        self.st["auth"] = True

    def on_retr(self, arg):
        if not self.st["auth"]:
            self.put("500 Access denied\r\n"); return
        path = ROOT + "/" + clean_path(arg).lstrip("/")
        if not os.path.exists(path):
            self.put("550 File does not exist\r\n"); return
        conn = self.data_connection()
        if not conn:
            self.put("425 Can't build data connection\r\n"); return
        self.put("150 Opening BINARY mode data connection for %s\r\n" % arg)
        with open(path, "rb") as fh:
            conn.sendall(fh.read())
        self.put("226 Transfer complete.\r\n")
        conn.close()

    def on_list(self, arg):
        if not self.st["auth"]:
            self.put("500 Access denied\r\n"); return
        conn = self.data_connection()
        if not conn:
            self.put("425 Can't build data connection\r\n"); return
        pwd = rjoin(ROOT, self.st["cwd"])
        buf = ""
        try:
            for ent in [".", ".."] + os.listdir(pwd):        # Dir.new(pwd).entries: readdir order, . and ..
                path = rjoin(ROOT, ent)                      # the module joins FTPROOT, not pwd
                if os.path.isdir(path):
                    buf += "drwxr-xr-x   2 0      0       512 Jan  1  2000 %s\r\n" % ent
                if os.path.isfile(path):
                    buf += "-rw-r--r--   1 0      0       %d Jan  1  2000 %s\r\n" % (os.path.getsize(path), ent)
        except OSError:
            pass
        self.put("150 Opening ASCII mode data connection for /bin/ls\r\n")
        conn.sendall(("total %d\r\n" % len(buf) + buf).encode("latin-1"))
        self.put("226 Transfer complete.\r\n")
        conn.close()

    def on_size(self, arg):
        if not self.st["auth"]:
            self.put("500 Access denied\r\n"); return
        path = ROOT + "/" + clean_path(arg).lstrip("/")
        if not os.path.exists(path):
            self.put("550 File does not exist\r\n"); return
        self.put("213 %d\r\n" % os.path.getsize(path))

    def on_cwd(self, arg):
        if not self.st["auth"]:
            self.put("500 Access denied\r\n"); return
        upath = os.path.abspath(ROOT)
        npath = os.path.abspath(rjoin(ROOT, self.st["cwd"], arg))
        bpath = npath[len(upath):]
        if not (npath[:len(upath)] == upath or bpath == ""):
            bpath = "/"
        npath = os.path.abspath(rjoin(ROOT, bpath))
        if not os.path.isdir(npath):
            self.put("550 Directory does not exist\r\n"); return
        self.st["cwd"] = bpath or "/"
        self.put("250 CWD command successful.\r\n")

    # --- mixin case statement (ftp_server.rb on_client_data) ---
    def mixin(self, cmd, arg):
        u = cmd.upper()
        if u == "QUIT":
            self.put("221 Logout\r\n")                    # replies; the client closes
        elif u == "SYST":
            self.put("215 UNIX Type: L8\r\n")
        elif u == "TYPE":
            self.put("200 Type is set\r\n")
        elif u == "PWD":
            self.put('257 "%s" is current directory.\r\n' % self.st["cwd"])
        elif u == "MDTM":
            self.put("213 %s\r\n" % time.strftime("%Y%m%d%H%M%S"))
        elif u == "PORT":
            f = arg.split(",")[4:6]
            if len(f) != 2:
                self.put("500 Illegal PORT command.\r\n"); return
            self.mode, self.active_port = "active", (int(f[0]) << 8) | int(f[1])
            self.put("200 PORT command successful.\r\n")
        elif u == "PASV":
            self.mode = "passive"
            if not self.passive_sock:                        # one listener per client, reused
                s = socket.socket()
                s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                s.bind(("0.0.0.0", 0)); s.listen(5)
                self.passive_sock = s
            daddr = self.c.getsockname()[0]                  # Rex::Socket.source_address(peer)
            dport = self.passive_sock.getsockname()[1]
            self.put("227 Entering Passive Mode (%s)\r\n" % ",".join(daddr.split(".") + [str(dport >> 8), str(dport & 255)]))
        elif u in ("STOR", "MKD", "REM", "DEL", "RMD"):
            self.put("500 Access denied\r\n")
        else:
            self.put("500 '%s %s': command not understood.\r\n" % (cmd, arg))

    def serve(self):
        self.put("220 FTP Server Ready\r\n")                # on_client_connect
        while True:
            data = self.c.recv(4096)                         # get_once
            if not data:
                break
            parts = data.decode("latin-1").strip().split(None, 1)
            if not parts:
                continue
            cmd, arg = parts[0], (parts[1] if len(parts) > 1 else "")
            handler = getattr(self, "on_" + cmd.lower(), None) if cmd.lower() in ("user", "pass", "retr", "list", "size", "cwd") else None
            (handler(arg) if handler else self.mixin(cmd, arg))
        if self.passive_sock:
            self.passive_sock.close()
        self.c.close()


def main():
    s = socket.socket()
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("0.0.0.0", 21)); s.listen(5)
    while True:
        c, _ = s.accept()
        threading.Thread(target=lambda c=c: Client(c).serve(), daemon=True).start()


if __name__ == "__main__":
    main()
