# Mission: produce era-matched Metasploit 4.15.0 (2017) reverse_tcp staging traces for a detection-rule consumer
- Scope: Metasploit Framework 4.15.0 reverse_tcp payload staging (the 2017 plain-source Python Meterpreter stage and the length-prefixed Windows x86 stage), plus an ordinary benign exchange on the same port, for an mmt-security / Snort / Suricata rule
- Consumer: security-rule-generator coverage of Metasploit staging, which replays verified cyberlab traces while building detection rules for benchmark datasets captured in 2017 (e.g. CIC-IDS2017)
- Protocol: Metasploit reverse_tcp staging over TCP 4444 (cleartext)
- Standards: ATT&CK T1105 Ingress Tool Transfer (chosen by description: a payload stage is transferred over the C2 channel); no CVE — this is Metasploit tool behaviour, not a product vulnerability
- Method: Metasploit Framework at tag 4.15.0 (commit 6793dd2, 2017-07-13) — lib/msf/core/payload/stager.rb sends a 4-byte length prefix then the stage bytes, the prefix written per architecture — big-endian for ARCH_PYTHON (lib/msf/core/payload/python/reverse_tcp.rb, pack("N")) and little-endian for ARCH_X86 (lib/msf/core/payload/windows.rb, pack('V')); lib/msf/core/payload/python/meterpreter_loader.rb sends the Python stage as plain source in 4.14/4.15 (base64+zlib only in later versions); lib/msf/core/payload/python/reverse_tcp.rb reads the length-prefixed stage → this lab reproduces that wire format from the pinned source with an inert stage body and never runs the framework or opens a shell
- Tool: metasploit-framework
- Tool version: metasploit-framework = 4.15.0 (tag 4.15.0, commit 6793dd2)
- Era: 2017-07
- Tool modes: metasploit-framework python/meterpreter/reverse_tcp = python-stage — plain-source Python second stage (the 2017 marker Snort SID 1093042 misses on today's base64+zlib form); windows/meterpreter/reverse_tcp (x86) = windows-stage — raw stage after a 4-byte little-endian length prefix on the first-stage socket; staged payloads over HTTP(S)/named-pipe transports — not traced: cleartext TCP staging is the detection marker this mission needs (references/safety.md rule 5)
- Traces: python-stage.pcap — the 4.15.0 Python Meterpreter stage sent as plain Python source, length-prefixed over TCP 4444 [version marker: plain source, not base64+zlib]
- Traces: windows-stage.pcap — the 4.15.0 Windows x86 stage sent length-prefixed over TCP 4444 [version marker: length-prefixed reverse_tcp staging framing]
- Traces: benign.pcap — an ordinary request/response on TCP 4444 that carries no stage marker, so a staging rule stays silent on it
- Generator: lab — the real stage framing and the plain-source-vs-base64 byte form need a real TCP session from a handler that writes the 4.15.0 framing, which a crafted trace cannot evidence
- Server/client: plain-Ruby 4.15.0 reverse_tcp handler emulator on ruby:2.4.1-slim@sha256:61f83980 (handler-image/; the pinned 4.15.0 source archive is attested by checksum, never unpacked, built or run); target first-stage stub emulator on python:3.12-slim
- Destination: skills/cyberlab/assets/labs/metasploit-stage-4x (reference lab shipped with the skill)
- Out of scope: running Metasploit itself, any working Meterpreter / reverse shell / runnable shellcode, staging over TLS or other transports, attacking any non-lab host, and compiling the 2017 Ruby/gem toolchain (the image attests the pinned source; it is not built from it)

## Log
- 2026-12-04: initial era-matched Metasploit 4.15.0 staging traces (python-stage, windows-stage, benign) for issue #59
- 2026-12-04: issue #68 — python-stage version marker now keys on the patched constant `TRY_TO_FORK = True` with `max: 0` checks for `zlib` and `b64decode` (`import` also matched the modern base64+zlib wrapper); lab re-run end to end after the Windows little-endian length-prefix change
