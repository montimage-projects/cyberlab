# Mechanism: smtp-delivery

**Who is who:** the client is the `generator` service (198.51.100.11) — swaks and the smtp_enum python reimplementation (and in benign mode an ordinary mail user); the server is the `victim` service (198.51.100.10), a real Postfix SMTP server for domain lab.test with throwaway mailboxes alice/bob/hr. The `capture` sidecar runs tcpdump in the victim's network namespace (filter tcp port 25). All credentials and mailboxes are throwaway values inside the lab's internal network; no payload, macro or real credential is ever sent, and nothing is executed.

```mermaid
sequenceDiagram
  participant C as client 198.51.100.11
  participant S as Postfix 198.51.100.10
  C->>S: EHLO/HELO, MAIL FROM, RCPT TO, DATA
  S-->>C: 250 / 550 replies
```

## internal-phish.pcap
Roles: client = generator, server = victim

```mermaid
sequenceDiagram
  participant C as swaks client (generator)
  participant S as Postfix (victim)
  C->>S: EHLO, MAIL FROM mallory@lab.test, RCPT TO alice@lab.test
  C->>S: DATA with a credential-harvest URL in the body
  S-->>C: 250 accepted
```
T1534 Internal Spearphishing: one SMTP transaction from an internal sender to an internal mailbox, carrying a credential-harvest URL in the message body; the server accepts (250).

## phish-attachment.pcap
Roles: client = generator, server = victim

```mermaid
sequenceDiagram
  participant C as swaks client (generator)
  participant S as Postfix (victim)
  C->>S: EHLO, MAIL FROM, RCPT TO alice@lab.test
  C->>S: DATA with MIME attachment invoice-884213.docm (macroEnabled.12)
  S-->>C: 250 accepted
```
T1566.001 Spearphishing Attachment: one SMTP transaction with a MIME attachment whose filename is invoice-884213.docm and type application/vnd.ms-word.document.macroEnabled.12. The attachment is an inert stand-in (no VBA, no payload).

## email-enum.pcap
Roles: client = generator, server = victim

```mermaid
sequenceDiagram
  participant C as smtp_enum client (generator)
  participant S as Postfix (victim)
  C->>S: HELO localhost
  C->>S: VRFY root / EXPN root
  C->>S: MAIL FROM root@domain, RCPT TO random-user (reliability), RSET
  loop each candidate, root skipped
    C->>S: MAIL FROM root@domain, RCPT TO user@domain
    S-->>C: 250 valid / 550 unknown
    C->>S: RSET
  end
```
T1589.002 Gather Victim Identity Information (Email Addresses): a reimplementation of Metasploit's smtp_enum run_host flow. It probes candidate recipients with RCPT TO and reads the 250 (valid) vs 550 (unknown) oracle; no message body is ever sent. Each wire marker has a fidelity entry in expect.json citing the module source.

## email-bomb.pcap
Roles: client = generator, server = victim

```mermaid
sequenceDiagram
  participant C as swaks client (generator)
  participant S as Postfix (victim)
  loop 100 messages
    C->>S: MAIL FROM floodN@spam.test, RCPT TO alice@lab.test, DATA
    S-->>C: 250 accepted
  end
```
T1667 Email Bombing: 100 messages are delivered to one recipient in a short burst (a flood of MAIL FROM/DATA transactions).

## benign-mail.pcap
Roles: client = generator, server = victim

```mermaid
sequenceDiagram
  participant C as mail client (generator)
  participant S as Postfix (victim)
  C->>S: EHLO, MAIL FROM alice@lab.test, RCPT TO bob@lab.test, DATA
  S-->>C: 250 accepted
```
Benign: one ordinary internal message, single recipient, no link and no attachment.

## References
- T1534 Internal Spearphishing — https://attack.mitre.org/techniques/T1534/
- T1566.001 Spearphishing Attachment — https://attack.mitre.org/techniques/T1566/001/
- T1589.002 Email Addresses — https://attack.mitre.org/techniques/T1589/002/
- T1667 Email Bombing — https://attack.mitre.org/techniques/T1667/
- Metasploit smtp_enum module at 8c48123 — https://github.com/rapid7/metasploit-framework/blob/8c48123e24cfe3db051b70715039cb29c9e6501d/modules/auxiliary/scanner/smtp/smtp_enum.rb
- swaks — https://github.com/jetmore/swaks
