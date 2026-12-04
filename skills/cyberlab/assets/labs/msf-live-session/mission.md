# Mission: capture a real Linux/Python Meterpreter reverse_tcp session — stage transfer, Meterpreter TLV session and shell I/O — for post-exploitation detection rules
- Scope: Metasploit Meterpreter reverse_tcp post-exploitation traffic (stage transfer, live TLV session, interactive shell), Linux/Python payload, for Snort/Suricata/mmt-security session rules
- Consumer: a rule generator that needs real post-exploitation session bytes, not only the stage transfer an emulator captures (security-rule-generator #90 / PR #117)
- Protocol: Meterpreter over TCP (reverse_tcp), default LPORT 4444; TLV-framed session after the stage
- Standards: ATT&CK T1071 Application Layer Protocol (C2), T1059 Command and Scripting Interpreter, T1105 Ingress Tool Transfer, each checked at its MITRE source; no CVE (Meterpreter is a framework capability, not a vulnerability)
- Method: Metasploit `exploit/multi/handler` with `python/meterpreter/reverse_tcp`; a fixed AutoRunScript sequence (sysinfo, getuid, a read-only shell, one dummy download, exit) so the session is repeatable (operator.rc, operator_session.rc)
- Tool modes: Metasploit = python/meterpreter/reverse_tcp — the only mode this lab traces; windows/meterpreter — not traced: a Windows payload cannot execute in a Linux container (issue #54)
- Traces: session.pcap — the reverse connection to the operator on 4444, the stage transfer, the TLV session and the shell I/O; no large egress leaves the lab
- Generator: lab (live payload) — real session traffic needs a working payload; an emulator never produces the real TLV wire format (the gap #90 found)
- Server/client: operator = Metasploit Framework 6.5.14, built from this lab's msf-image/Dockerfile (the official metasploitframework/metasploit-framework image pinned by tag and digest, amd64); victim = python:3.12-slim running the generated stager
- Destination: this lab directory; the captures STAY on the host (live payload) — only out/REMOTE-ONLY.txt (hashes) and the trace documents are copied out
- Out of scope: the Windows Meterpreter payload (issue #54); exploiting a real vulnerability (the handler is given a session directly); any destructive post-exploitation action

## Log
- 2026-12-04: reference lab scaffolded for live-payload mode (issue #58). The live run is gated: it needs the Metasploit operator image, a live-payload-approved host, and the per-mission LIVE-PAYLOAD opt-in plus the per-run --live-payload flag.
- 2026-12-04: the operator image is now the lab's own (issue #70): msf-image/Dockerfile builds FROM metasploitframework/metasploit-framework:6.5.14@sha256:bec4e92cb203ae8a99883b424aaa063cd566b25a791be8bbe53facdc91995bda, clears the upstream adduser/su-exec entrypoint, drops the ruby/nmap file capabilities and points HOME at the /msf tmpfs so it runs under the hardening. Issue #59 ships an emulated 4.15.0 handler, not an msfconsole image, so the lab no longer waits on it. The image has not been built or run yet.
