# Mechanism: tool transfer over FTP (ingress from a C2 server, lateral between hosts)

**Who is who:** the client is the `generator` service, the compromised host, running tnftp; the server is the `victim` service, which runs either the attacker's FTP server (a reimplementation of Metasploit's `auxiliary/server/ftp` module in `ftp-c2-download`) or a real vsftpd 3.0.5 standing in for another internal host (the other modes). The executables moved are inert MZ stubs; `ftpuser:ftppass` exists only inside the victim container.

```mermaid
sequenceDiagram
  participant G as Client (generator, tnftp)
  participant V as FTP server (victim)
  V-->>G: 220 banner
  G->>V: USER, PASS
  V-->>G: 230
  G->>V: PASV
  V-->>G: 227 address and port
  G->>V: RETR or STOR a .exe
  Note over G,V: the file crosses a separate passive data connection
  V-->>G: 150 then 226
```

An intruder moves tools with whatever file protocol is at hand ([T1105](https://attack.mitre.org/techniques/T1105/), [T1570](https://attack.mitre.org/techniques/T1570/)). FTP sends commands, file names and file bodies in clear text: a detector sees the `RETR`/`STOR` of a name ending in `.exe`, the MZ magic at the start of a data connection, and the server's banner. The Metasploit FTP server says `220 FTP Server Ready`, accepts any login with `230 Login OK` and answers unknown commands with `500 '<cmd> <arg>': command not understood.`, which no common FTP server does. Its `LIST` lines all carry the date `Jan  1  2000` and owner `0 0`. It refuses `STOR`, so the lateral modes use a real vsftpd.

## ftp-c2-download.pcap
Roles: client = generator, server = victim

```mermaid
sequenceDiagram
  participant G as tnftp (generator)
  participant V as Metasploit FTP server reimplementation (victim)
  V-->>G: 220 FTP Server Ready
  G->>V: USER operator, PASS x
  V-->>G: 331, 230 Login OK
  G->>V: SYST, FEAT
  V-->>G: 215 UNIX Type: L8, 500 'FEAT ': command not understood.
  G->>V: TYPE I, EPSV
  V-->>G: 200 Type is set, 500 'EPSV ': command not understood.
  G->>V: PASV, LIST
  V-->>G: 227 (one OS-chosen port), 150 ... /bin/ls, listing, 226
  G->>V: PASV, RETR tool.exe
  V-->>G: 227 (same port), 150 Opening BINARY mode ..., MZ stub, 226
  G->>V: QUIT
  V-->>G: 221 Logout
```

T1105: the attack trace. Every reply string, the LIST format (with `.` and `..`) and the reuse of one passive listener come from the module source at commit b461f08 (tag 6.4.0); each has a fidelity entry in `expect.json`. Reimplementation, real capture.

## ftp-lateral-upload.pcap
Roles: client = generator, server = victim

```mermaid
sequenceDiagram
  participant G as tnftp (generator)
  participant V as vsftpd 3.0.5 (victim)
  V-->>G: 220 (vsFTPd 3.0.5)
  G->>V: USER ftpuser, PASS, TYPE I, CWD files
  G->>V: PASV, STOR lateral_tool.exe
  G->>V: MZ stub on the data connection
  V-->>G: 226 Transfer complete.
  G->>V: LIST, QUIT
```

T1570: a tool pushed to another internal host. Real capture.

## ftp-lateral-download.pcap
Roles: client = generator, server = victim

```mermaid
sequenceDiagram
  participant G as tnftp (generator)
  participant V as vsftpd 3.0.5 (victim)
  V-->>G: 220 (vsFTPd 3.0.5)
  G->>V: USER ftpuser, PASS, TYPE I, CWD files
  G->>V: PASV, RETR tool.exe
  V-->>G: 150, MZ stub on the data connection, 226
  G->>V: QUIT
```

T1570: a tool pulled from another internal host. Real capture.

## ftp-benign.pcap
Roles: client = generator, server = victim

```mermaid
sequenceDiagram
  participant G as tnftp (generator)
  participant V as vsftpd 3.0.5 (victim)
  G->>V: login, CWD files, LIST
  G->>V: RETR report-2025-q1.txt
  G->>V: STOR notes-upload.txt
  V-->>G: 226 after each transfer
```

Normal file use on the same server: text files only, no executable name and no MZ stub, so a T1105/T1570 rule must stay silent. Real capture.

## References

- [MITRE ATT&CK T1105: Ingress Tool Transfer](https://attack.mitre.org/techniques/T1105/)
- [MITRE ATT&CK T1570: Lateral Tool Transfer](https://attack.mitre.org/techniques/T1570/)
- [Metasploit auxiliary/server/ftp at b461f08 (tag 6.4.0)](https://github.com/rapid7/metasploit-framework/blob/b461f08ba3814614508938451552cffc33ac3c68/modules/auxiliary/server/ftp.rb): the module the C2 reimplements
- [Metasploit FtpServer mixin at b461f08](https://github.com/rapid7/metasploit-framework/blob/b461f08ba3814614508938451552cffc33ac3c68/lib/msf/core/exploit/remote/ftp_server.rb): banner, default replies, PASV
- [RFC 959: File Transfer Protocol](https://www.rfc-editor.org/rfc/rfc959)
- [vsftpd](https://security.appspot.com/vsftpd.html)
