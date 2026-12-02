# Mechanism: Mirai scanner and telnet brute-force wire behaviour (reimplemented)

**Who is who:** the attacker is the lab's `generator` service, a Python reimplementation of the scanner and login client; the victim is the lab's `victim` service, BusyBox telnetd with the throwaway lab-only account `admin:admin`. Docker normally assigns new addresses on every run, but this lab pins TEST-NET addresses so unheld addresses of the same subnet can be scanned safely. The traffic comes from a reimplementation of the documented behaviour, not from Mirai's bot.

```mermaid
sequenceDiagram
  participant A as Attacker (generator)
  participant V as Victim (telnetd)
  participant U as Unheld lab addresses
  loop scanner probes
    A->>U: ARP who-has unheld TEST-NET address
    A->>V: TCP SYN seq = victim IPv4 integer
  end
  loop credential table attempts
    A->>V: telnet username and password guess
    V-->>A: login incorrect
  end
  A->>V: admin/admin
  V-->>A: shell prompt
```

How it works: the public Mirai scanner sends TCP SYNs mainly to port 23, sends about every tenth probe to port 2323, and writes the destination address into the SYN sequence number. Scanning addresses that nobody holds first causes ARP broadcasts. After a telnet service answers, the brute-forcer tries entries from a public default-credential table.

What a detector keys on: SYNs whose raw sequence number equals the destination IPv4 address, the port 23/2323 mix, ARP requests for many adjacent unheld addresses, repeated failed telnet logins, and a later successful login from the same host.

How this lab produces it: `mirai_reimpl.py` follows the wire behaviour documented in the public `scanner.c` mirror. It is a clean-room Python reimplementation for the lab, not the bot. It sends only inside the RFC 5737 TEST-NET subnet configured in `docker-compose.yml`, and it stops after a shell prompt instead of running the bot's loader or shell commands.

## scan.pcap

```mermaid
sequenceDiagram
  participant A as Attacker (generator)
  participant U as Unheld lab addresses
  participant V as Victim (telnetd)
  loop 24 unheld targets
    A->>U: ARP who-has
  end
  Note over U: no host answers, so only ARP is visible for unheld targets
  loop 26 victim probes
    A->>V: SYN seq = victim IPv4 integer
  end
```

The scan trace shows the documented sequence-number relation on the victim probes, the 23/2323 split and the ARP request burst for unheld addresses. It is a real lab capture of a safe reimplementation, not a malware execution.

## bruteforce.pcap

```mermaid
sequenceDiagram
  participant A as Attacker (generator)
  participant V as Victim (telnetd)
  loop admin/password, admin/12345
    A->>V: telnet login guess
    V-->>A: Login incorrect
  end
  A->>V: admin/admin
  V-->>A: shell prompt
```

The brute-force trace shows failed public-table logins followed by one successful login. The victim's `admin:admin` pair is in the public table and exists only inside this disposable lab container.

## benign.pcap

```mermaid
sequenceDiagram
  participant C as Client (generator)
  participant V as Server (telnetd)
  C->>V: ARP who-has victim
  loop two ordinary logins
    C->>V: admin/admin
    V-->>C: shell prompt
    C->>V: exit
  end
```

The benign trace is ordinary telnet use of the same server. It must not show failed logins or scan-port variety. The traffic still comes from the lab client; no Mirai bot code is present.

## References
- [jgamblin/Mirai-Source-Code `mirai/bot/scanner.c`](https://github.com/jgamblin/Mirai-Source-Code/blob/master/mirai/bot/scanner.c) — public mirror documenting the scanner's ports, sequence-number assignment, login loop and credential table; read as data, never executed
- [CWE-307: Improper Restriction of Excessive Authentication Attempts](https://cwe.mitre.org/data/definitions/307.html) — weakness behind unrestricted password guessing
- [CAPEC-49: Password Brute Forcing](https://capec.mitre.org/data/definitions/49.html) — brute-force behaviour pattern
- [MITRE ATT&CK T1110.001: Password Guessing](https://attack.mitre.org/techniques/T1110/001/) — technique for guessing credentials
- [RFC 854: Telnet Protocol Specification](https://www.rfc-editor.org/rfc/rfc854.html) — telnet protocol used by the victim and client
