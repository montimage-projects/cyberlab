# Mission: produce lab captures of the real THC-SSL-DOS binary renegotiating TLS 1.2 against a server that accepts client-initiated renegotiation, plus ordinary benign TLS sessions
- Scope: THC-SSL-DOS's client-initiated TLS renegotiation traffic against a renegotiation-accepting TLS server, for security-rule-generator's Kitsune follow-up (replacing lab 261's openssl s_client approximation)
- Consumer: montimage-projects/security-rule-generator#100, which replays verified cyberlab traces while building detection rules
- Protocol: TLS 1.2 over TCP 443; ARP on the lab network
- Standards: CWE-400 Uncontrolled Resource Consumption (chosen by description); ATT&CK T1499 Endpoint Denial of Service (chosen by description); no CVE or CAPEC entry names the technique — it abuses a protocol feature, not a product flaw
- Method: thc-ssl-dos 1.4 source (ArchAssault-Project/thc-ssl-dos mirror of the THC release, pinned archive) — `SSL_renegotiate`/`SSL_do_handshake` in a non-blocking loop over parallel peers, cipher list AES256-SHA:RC4-MD5, README.TXT "stress test the SSL handshake by triggering processor intensive RSA_encrypt() calls on the server side" — run against openssl s_server `-tls1_2 -client_renegotiation`; TLS version pinned to **TLS 1.2** (TLS 1.3 removed renegotiation) → this lab builds and runs the real binary unpatched
- Tool modes: thc-ssl-dos = `-l <n>` parallel-connection limit — source `struct option long_options`/`usage()` in thc-ssl-dos.c; `--accept` authorization agreement flag — required by the tool itself, passed by the lab; `--skip-delay` skips the built-in 15 s "script kiddies" wait — passed to keep the capture bounded; `-h` help — not traced: it produces no network traffic
- Traces: attack.pcap — `-l 8` parallel-connection renegotiation mode: 8 parallel TCP connections (TCP metadata: SYNs, tcp.stream), every connection exceeding one handshake's record count (TLS record-header field tls.record.content_type), records in both directions
- Traces: benign.pcap — ordinary TLS 1.2 sessions: one handshake per connection and application-data records (TLS record-header fields tls.record.content_type), no renegotiation
- Generator: lab — the tool's own connection count, pacing and record sizes are the point; timing and real server behaviour need a real server, so a crafted trace cannot serve
- Server/client: victim built from pinned debian:12-slim with openssl 3.0.22-1~deb12u2 (s_server pool behind haproxy 2.6.12 TCP round-robin, because s_server serves one connection at a time); generator built from pinned debian:12-slim compiling thc-ssl-dos 1.4 against libssl-dev 3.0.22-1~deb12u2, openssl CLI for benign sessions
- Destination: skills/cyberlab/assets/labs/thc-ssl-dos (named by the issue)
- Out of scope: any target outside the lab network, THC-SSL-DOS variants or patches, the openssl s_client renegotiation approximation of lab 261, payload-dependent inspection inside TLS records (stays BLOCKED per references/safety.md rule 5)

## Log
- 2026-12-03: initial attack and benign traces for issue #37
