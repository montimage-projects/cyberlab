# Mechanism: Metasploit Meterpreter reverse_tcp post-exploitation session (Linux/Python payload)

**Who is who:** the attacker is the `generator` service, the Metasploit operator running
`exploit/multi/handler` with `python/meterpreter/reverse_tcp` and a scripted post-exploitation
sequence (operator.rc, operator_session.rc), in an image built from `msf-image/Dockerfile`
(Metasploit Framework 6.5.14, the official image pinned by tag and digest); the victim is the `victim` service running the
generated Python stager, which dials back to the operator. Docker gives them new addresses on every
run: each trace's document reads the real addresses from the capture. The `capture` sidecar runs
tcpdump in the tools image and shares the operator's network namespace.

Unlike cyberlab's default labs — which capture only the **stage transfer** to an emulator that runs
nothing (references/safety.md rule 2) — this lab runs the payload for real, so the trace holds the
live Meterpreter TLV session and shell I/O as well. It runs only under live-payload mode: an
internal network with no route out and no DNS, a read-only rootfs plus tmpfs, dropped capabilities,
the engine's default seccomp profile, no-new-privileges, and CPU/memory/PID limits
(references/safety.md, "Live-payload mode").

## session.pcap

```mermaid
sequenceDiagram
    participant V as Victim (python stager)
    participant A as Operator (Metasploit handler)
    V->>A: TCP SYN to 4444 (reverse_tcp dial-back)
    A-->>V: stage (the Meterpreter runtime)
    loop scripted session
        A->>V: TLV command (sysinfo, getuid, shell, download)
        V-->>A: TLV response / shell output
    end
    A->>V: exit
```

What a detector keys on: the reverse connection to the handler port, the stage transfer, and then a
sustained TLV-framed session with many small data segments in both directions — the session and
shell I/O an emulator never produces. No payload bytes appear in this document: the capture itself
stays on the host (out/REMOTE-ONLY.txt lists its hash).

## References

- MITRE ATT&CK T1071 — Application Layer Protocol (Command and Control): https://attack.mitre.org/techniques/T1071/ (link not checked)
- MITRE ATT&CK T1059 — Command and Scripting Interpreter: https://attack.mitre.org/techniques/T1059/ (link not checked)
- MITRE ATT&CK T1105 — Ingress Tool Transfer: https://attack.mitre.org/techniques/T1105/ (link not checked)
- Metasploit Meterpreter documentation: https://docs.metasploit.com/docs/using-metasploit/advanced/meterpreter/meterpreter.html (link not checked)
