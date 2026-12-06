# Mechanism: FakeTLS, a C2 channel that impersonates TLS 1.3

**Who is who:** the client is the `generator` service (198.51.100.35), the FakeTLS implant reimplemented from `client.c` (or a real TLS client in tls-benign); the server is the `victim` service (198.51.100.34), the FakeTLS C2 server reimplemented from `server.go` (or a real TLS 1.2 server). Both reimplement raykaryshyn/FakeTLS at commit `a8895ce`; no binary of the tool runs and its source is not copied here.

```mermaid
sequenceDiagram
  participant I as Implant (generator, client.c)
  participant C as C2 server (victim, server.go)
  I->>C: ClientHello 16 03 01, SNI from a fixed list
  C-->>I: ServerHello (random fields), CCS, 4 fixed-length app data records
  I->>C: CCS and a fake Finished
  I->>C: app data, RC4 of an inert command
  C-->>I: app data, RC4 of a fixed reply
```

FakeTLS dresses a C2 channel as TLS 1.3 without doing TLS: the handshake records have TLS headers and plausible fields, but no key is agreed, the "encrypted" handshake messages are fixed-length random bytes, and the application data is RC4 under a hard-coded key ([T1001.003](https://attack.mitre.org/techniques/T1001/003/)). The fields `server.go` fills with `rand.Read` are random on the wire: a lab that zero-filled them (the first US26 batch-3 trace) got a rule written on the zeros, which the `fidelity` entries in `expect.json` now catch.

## faketls.pcap
Roles: client = generator, server = victim

```mermaid
sequenceDiagram
  participant I as Implant (generator)
  participant C as C2 server (victim)
  I->>C: ClientHello, record 16 03 01, TLS 1.3 suites 13 02, 13 03, 13 01
  C-->>I: ServerHello 16 03 03 00 7a, random, session id and key_share random, suite 13 02
  C-->>I: CCS, app data of 0x17, 0x343, 0x119 and 0x45 bytes
  I->>C: CCS, fake Finished
  loop 2 inert commands
    I->>C: app data, RC4 of id or hostname
    C-->>I: app data, RC4 of a fixed string, nothing executed
  end
```

Each wire marker has a fidelity entry that cites the line of `server.go` or `client.c` it comes from. Real capture of the reimplementation.

## tls-benign.pcap
Roles: client = generator, server = victim

```mermaid
sequenceDiagram
  participant B as Client (generator)
  participant S as TLS 1.2 server (victim)
  loop 3 sessions
    B->>S: ClientHello, SNI www.example.invalid
    S-->>B: ServerHello, Certificate, key exchange
    B->>S: encrypted GET
    S-->>B: encrypted 200
  end
```

A real TLS 1.2 session on the same port: a real Certificate and real key exchange. Real capture.

## References

- [MITRE ATT&CK T1001.003: Protocol or Service Impersonation](https://attack.mitre.org/techniques/T1001/003/)
- [raykaryshyn/FakeTLS server.go at a8895ce](https://github.com/raykaryshyn/FakeTLS/blob/a8895ce19251b648d2e215c9b960f34e03f7be2a/server.go)
- [raykaryshyn/FakeTLS client.c at a8895ce](https://github.com/raykaryshyn/FakeTLS/blob/a8895ce19251b648d2e215c9b960f34e03f7be2a/client.c)
