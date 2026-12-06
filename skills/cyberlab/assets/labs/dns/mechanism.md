# Mechanism: DNS fast flux from an authoritative server

**Who is who:** the client is the `generator` service (198.51.100.140), which runs dig; the server is the `victim` service (198.51.100.130), BIND 9 authoritative for `flux.invalid` (the fast-flux C2 name) and `corp.invalid` (a normal zone). The flux answers are TEST-NET-3 addresses (203.0.113.0/24) that no lab host holds.

```mermaid
sequenceDiagram
  participant G as Client (generator, dig)
  participant V as Authoritative DNS (victim, BIND 9)
  G->>V: A query www.flux.invalid
  V-->>G: 5 A records, TTL 30
  Note over V: every 2 s the A set is replaced (nsupdate)
  G->>V: A query again, 1 s later
  V-->>G: 5 A records, some new
```

A fast-flux name keeps its C2 reachable while the addresses behind it change: the authoritative server answers with several addresses and a short TTL, and swaps them for others within minutes ([ATT&CK T1568.001](https://attack.mitre.org/techniques/T1568/001/)). Here BIND replaces the 5-address set every 2 s through local dynamic update, so 15 lookups one second apart see 15 or more distinct addresses. The benign trace asks the same server for ordinary names whose records carry TTLs of 3600 and 86400 s.

## dns-fastflux.pcap
Roles: client = generator, server = victim

```mermaid
sequenceDiagram
  participant G as Client (generator)
  participant V as BIND (victim)
  loop 15 times, 1 s apart
    G->>V: A www.flux.invalid
    V-->>G: 5 A records, TTL 30, the set of the moment
  end
```

15 queries and 15 answers of 5 A records each with TTL 30; the set changes every 2 s. Real capture.

## dns-benign.pcap
Roles: client = generator, server = victim

```mermaid
sequenceDiagram
  participant G as Client (generator)
  participant V as BIND (victim)
  loop 5 rounds, 1 s apart
    G->>V: A www.corp.invalid, MX corp.invalid, A intranet.corp.invalid
    V-->>G: answers with TTL 3600 and 86400
  end
```

Ordinary lookups with long TTLs and a stable address set. Real capture.

## References

- [MITRE ATT&CK T1568.001: Dynamic Resolution: Fast Flux DNS](https://attack.mitre.org/techniques/T1568/001/)
- [ICANN SSAC SAC025: Fast Flux Hosting and DNS](https://www.icann.org/en/system/files/files/sac-025-en.pdf)
- [RFC 2136: Dynamic Updates in the Domain Name System](https://www.rfc-editor.org/rfc/rfc2136)
- [RFC 2606 section 2](https://www.rfc-editor.org/rfc/rfc2606#section-2) — the `.invalid` names
