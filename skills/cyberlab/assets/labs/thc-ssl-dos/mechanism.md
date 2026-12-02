# Mechanism: THC-SSL-DOS client-initiated TLS renegotiation, run by the real binary

**Who is who:** the attacker is the lab's `generator` service, the real `thc-ssl-dos` 1.4 binary built from a pinned source archive; the victim is the lab's `victim` service, a pool of OpenSSL 3.0.22 `s_server -tls1_2 -client_renegotiation` processes behind an haproxy TCP round-robin on port 443 (s_server serves one connection at a time, so the pool lets the generator's parallel connections each hold a live TLS session). Docker assigns new addresses on every run; the provenance records them.

```mermaid
sequenceDiagram
  participant A as Attacker (generator: thc-ssl-dos)
  participant H as Victim :443 (haproxy TCP round-robin)
  participant S as s_server pool (TLS endpoint)
  loop 8 parallel connections (-l 8)
    A->>H: TCP SYN
    H->>S: round-robin to a free backend
    A->>S: TLS 1.2 ClientHello (AES256-SHA / RC4-MD5)
    S-->>A: ServerHello, Certificate, ServerHelloDone
    A->>S: ClientKeyExchange, CCS, encrypted Finished
    S-->>A: CCS, encrypted Finished
    loop continuous client-initiated renegotiation
      A->>S: renegotiation ClientHello (handshake record, type 22)
      S-->>A: full handshake flight (RSA private-key work per round)
      A->>S: encrypted Finished
    end
  end
```

How it works: THC-SSL-DOS holds many parallel TLS connections (`-l`, 400 by default) and, once each handshake completes, immediately asks for another one with `SSL_renegotiate()` in a non-blocking loop. Every renegotiation is a full handshake: the server must perform an RSA private-key operation per round (RSA_decrypt costs far more than the client's RSA_encrypt), so a few clients can keep a server's CPUs busy without much bandwidth. Every 50 renegotiations the tool writes one dummy byte as application data (a workaround for a stunnel watchdog).

What a detector keys on — visible without decryption: repeated TLS handshake records (content type 22) on one connection long after the first handshake completed, several parallel connections from one client to one TLS server, a sustained handshake-record rate, and handshake records appearing after application-data records. Under TLS 1.2 the record header (content type, version, length) is never encrypted, so all of this is record-layer evidence.

How this lab produces it: the generator image compiles the unpatched 1.4 source against pinned OpenSSL 3.0.22 and runs it with `--accept --skip-delay -l 8` for a bounded twelve seconds, so the connection count and duration are capped and the capture drops no packets. The victim terminates TLS at the s_server pool with a self-signed RSA-2048 certificate generated inside the image at build time (safety rule 5).

### Comparison with lab 261's openssl s_client traces

Lab 261 (`tls_renegotiation`) approximates THC-SSL-DOS with `openssl s_client`: a single connection that issues renegotiation through the same `SSL_renegotiate` call. The crypto primitive is identical, but the wire behaviour is not:

- **Parallel connections.** Lab 261 holds one connection at a time; THC-SSL-DOS here holds `-l 8` parallel connections (its real default is 400), opened back to back and kept open for the whole run — visible as distinct `tcp.stream` values sharing one victim.
- **Pacing.** s_client renegotiates when told to (interactive `R` input or a scripted loop); THC-SSL-DOS renegotiates in a tight non-blocking loop, so handshake records arrive back to back as fast as the server can finish RSA operations, with no idle gaps.
- **Record sizes and cipher.** THC-SSL-DOS pins `AES256-SHA:RC4-MD5` (TLS_RSA key exchange, CBC), while s_client negotiates the server's preference (ECDHE, AEAD); handshake record sizes and the client hello differ accordingly.
- **Dummy writes.** Every 50 renegotiations THC-SSL-DOS emits a one-byte application-data record (content type 23); lab 261's approximation has no such artefact.
- **Statistics.** The real tool prints renegotiations per second, connection and error counts each second (kept in the trace's generator log), which a replay can be compared against.

A rule proven only on lab 261's openssl traces should therefore be re-checked on this lab's traces before it is called evidence of detecting THC-SSL-DOS.

## attack.pcap

```mermaid
sequenceDiagram
  participant A as Attacker (generator)
  participant V as Victim (TLS server pool)
  loop 8 connections, opened back to back
    A->>V: TCP SYN to :443
    A->>V: TLS 1.2 handshake (records type 22)
    loop until the bounded run ends
      A->>V: renegotiation handshake records (type 22)
      Note over A,V: after 50 rounds the tool writes one application-data byte — a bounded run usually ends earlier
    end
  end
```

The attack trace shows eight parallel TCP connections whose handshake-record counts per connection far exceed a single handshake's, which is the record-layer signature of client-initiated renegotiation. The connection ramp, pacing and record sizes are the tool's own — nothing is scripted.

## benign.pcap

```mermaid
sequenceDiagram
  participant C as Client (generator: openssl s_client)
  participant V as Server (TLS server pool)
  loop four ordinary sessions
    C->>V: TLS 1.2 handshake, exactly once
    C->>V: GET / (application data, type 23)
    V-->>C: canned -www response (application data)
    C->>V: close_notify
  end
```

The benign trace is ordinary TLS 1.2 use of the same server: one handshake per connection, application data, clean shutdown. Per-connection handshake-record counts stay at the single-handshake level, so the renegotiation expectations stay silent.

## References

- [ArchAssault-Project/thc-ssl-dos](https://github.com/ArchAssault-Project/thc-ssl-dos) — pinned mirror of the THC release used here (GPL-3.0-only, LICENSE in the archive); `src/thc-ssl-dos.c` documents the parallel-peer renegotiation loop, the AES256-SHA:RC4-MD5 cipher list, the `--accept`/`--skip-delay` flags and the 50-round dummy write
- [THC SSL-DOS write-up](http://www.thc.org/thc-ssl-dos/) — the original description of renegotiation-based server CPU exhaustion (RSA_decrypt vs RSA_encrypt cost)
- [openssl s_server(1)](https://docs.openssl.org/3.0/man1/openssl-s_server/) — `-client_renegotiation` (OpenSSL 3.x) allows client-initiated renegotiation on the server; `-tls1_2` pins the version
- [RFC 5746: TLS Renegotiation Indication Extension](https://www.rfc-editor.org/rfc/rfc5746.html) — secure renegotiation used by both sides here
- [RFC 5246: TLS 1.2](https://www.rfc-editor.org/rfc/rfc5246.html) — record layer whose content type, version and length stay cleartext (TLS 1.3 removed renegotiation entirely)
- [CWE-400: Uncontrolled Resource Consumption](https://cwe.mitre.org/data/definitions/400.html) — weakness behind renegotiation cost amplification
- [MITRE ATT&CK T1499: Endpoint Denial of Service](https://attack.mitre.org/techniques/T1499/) — technique for exhausting a service's resources
