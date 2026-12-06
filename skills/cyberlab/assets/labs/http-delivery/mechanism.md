# Mechanism: http-delivery

**Who is who:** the client is the `generator` service (198.51.100.11) — a real curl client (the victim's browser in the drive-by and phishing modes, the attacker in the web-shell mode); the server is the `victim` service (198.51.100.10), a real Apache web server (hostname web) that serves the delivery content and an inert CGI web shell. The `capture` sidecar runs tcpdump in the victim's network namespace (filter tcp port 80). Docker assigns addresses on each run; every trace's document opens with the actual ones. Every delivered artifact is inert: the executables are an MZ header followed by text and no code, and the web shell never runs a command (it echoes one fixed string).

```mermaid
sequenceDiagram
  participant C as curl client (generator)
  participant S as Apache (victim)
  C->>S: GET /update.hta | /payload.exe | /cgi-bin/shell.cgi?cmd=... | /login/ + /invoice.pdf.exe
  S-->>C: 200 HTA page / MZ stub / fixed web-shell string / cloned page
```

What a detector keys on: the delivered content type and body (application/hta with an hta:application/WScript.Shell marker, application/x-msdownload with an MZ body), the web-shell request shape (a cmd= parameter and a shell-output response), and the double-extension payload name (invoice.pdf.exe) reached from a cloned login page. The dataset tools are reproduced at the technique level only (see mission.md Log); the markers are representative, not tool-exact.

## driveby-html-compiler.pcap
Roles: client = generator, server = victim

```mermaid
sequenceDiagram
  participant C as curl client (generator)
  participant S as Apache (victim)
  C->>S: GET / (IE-like User-Agent)
  C->>S: GET /update.hta
  S-->>C: 200 Content-Type application/hta (hta:application, WScript.Shell)
```
T1189 Drive-by Compromise (HTML Exploit I, HTML Application): a GET of /update.hta returns an HTA page served as application/hta with an hta:application element and a CreateObject("WScript.Shell") marker. Reproduces the documented HTA drive-by (MITRE T1218.005) that the dataset's Shadyantra is associated with; the HTA is inert.

## driveby-exe-download.pcap
Roles: client = generator, server = victim

```mermaid
sequenceDiagram
  participant C as curl client (generator)
  participant S as Apache (victim)
  C->>S: GET /download.html (meta-refresh page)
  C->>S: GET /payload.exe
  S-->>C: 200 Content-Type application/x-msdownload, body starts MZ (inert stub)
```
T1189 Drive-by Compromise (HTML Exploit II): a meta-refresh page drives a GET of /payload.exe, served as application/x-msdownload with an inert MZ body (an MZ header followed by text, no code).

## webshell.pcap
Roles: client = generator, server = victim

```mermaid
sequenceDiagram
  participant C as curl client (generator)
  participant S as Apache (victim)
  C->>S: GET /cgi-bin/shell.cgi?cmd=id
  S-->>C: 200 uid=0(root) ...
  C->>S: GET /cgi-bin/shell.cgi?cmd=whoami
  C->>S: POST /cgi-bin/shell.cgi (cmd=cat /etc/passwd)
```
T1505.003 Web Shell: a cmd= parameter in the request (two GET URIs and one POST body) and a fixed shell-output response. The CGI is inert and never executes anything; it returns one canned "uid=0(root) ..." string. Reproduces the generic command-web-shell wire pattern (associated with Metasploit in the dataset), not a specific tool's bytes.

## phish-link-download.pcap
Roles: client = generator, server = victim

```mermaid
sequenceDiagram
  participant C as curl client (generator)
  participant S as Apache (victim)
  C->>S: GET /login/ (cloned portal page)
  S-->>C: 200 login page linking invoice.pdf.exe
  C->>S: GET /invoice.pdf.exe
  S-->>C: 200 inert MZ stub
```
T1566.002 Spearphishing Link: a victim fetches a cloned login page (/login/) and then follows the link to download the double-extension payload /invoice.pdf.exe (inert MZ). Reproduces the SEToolkit/Metasploit site-clone + payload-download chain at the technique level.

## benign-browse.pcap
Roles: client = generator, server = victim

```mermaid
sequenceDiagram
  participant C as curl client (generator)
  participant S as Apache (victim)
  C->>S: GET / , GET /index.html , GET /style.css
  S-->>C: 200 ordinary pages
```
Benign: ordinary intranet browsing of /, /index.html and /style.css with a normal browser User-Agent; no executable, HTA or web-shell request. It must not trigger the web-delivery rules.

## References
- [T1189 Drive-by Compromise](https://attack.mitre.org/techniques/T1189/) — the drive-by delivery technique (HTA page, executable download)
- [T1505.003 Web Shell](https://attack.mitre.org/techniques/T1505/003/) — the server-side command web shell
- [T1566.002 Spearphishing Link](https://attack.mitre.org/techniques/T1566/002/) — the phishing-link payload download
- [T1218.005 Mshta/HTA](https://attack.mitre.org/techniques/T1218/005/) — HTA (HTML Application) execution, the documented HTA markers reproduced here
