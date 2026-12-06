# Mechanism: Metasploit 4.15.0 reverse_tcp payload staging (era-matched, 2017)

**Who is who:** the **handler** is the lab's `victim` service (`handler-image/`), a plain-Ruby emulator of the 4.15.0 reverse_tcp handler: the image pins its `ruby:2.4.1-slim` base by digest and carries the 4.15.0 source archive by checksum as an attested reference, but never unpacks, builds or runs the framework; it listens on TCP 4444 and, on connection, writes the second stage framed as a 4-byte length prefix followed by the stage bytes (big-endian for the Python stage, little-endian for the Windows x86 stage, as in the pinned source). The **target** is the lab's `generator` service, a first-stage stub emulator that opens the reverse TCP connection, reads the length-prefixed stage and exits **without executing it**. Docker gives them new addresses on every run; each trace's document records them.

The era marker this lab exists for: in Metasploit 4.14/4.15 the Python Meterpreter stage was put on the wire as **plain Python source**, while later versions send it as **base64+zlib**. A rule tuned on today's traffic (for example Snort SID 1093042) can miss the 2017 form, so a 2017 dataset needs a trace of the plain-source stage (issue #59).

Nothing is weaponised: the staged bytes are an inert marker, the target never executes them, and no shell is opened (`references/safety.md` rule 2). The lab reproduces the documented 4.15.0 wire format from the pinned source; it does not run the framework.

```mermaid
flowchart LR
  target["target (generator): first-stage stub"]
  handler["handler (victim): Metasploit 4.15.0"]
  target -- "reverse TCP connect to 4444" --> handler
  handler -- "4-byte length + stage bytes" --> target
```

## python-stage.pcap

Roles: Target = generator, Handler = victim

```mermaid
flowchart LR
  target["target: first-stage stub"]
  handler["handler: Metasploit 4.15.0"]
  target -- "SYN to 4444, reverse_tcp connect" --> handler
  handler -- "len + PLAIN Python source stage" --> target
```

The handler sends the length-prefixed Python Meterpreter stage as **plain Python source** (the 2017 form): the bytes on the wire contain readable Python, including the config constants `meterpreter_loader.rb` patches in as text (`TRY_TO_FORK = True`), and the marker `metasploit-4.15.0-python-meterpreter-stage`, not a base64+zlib blob (`expect.json` also requires no `zlib` or `b64decode` on the wire; a bare `import` would match the modern wrapper too). The target reads the full length-prefixed stage and exits; it is never executed.

As in 4.15.0 (`meterpreter_loader.rb` lines 77-86), each stage carries its own `PAYLOAD_UUID` (32 hex digits) and, being staged rather than stageless, a random `SESSION_GUID`; the `fidelity` entries in `expect.json` check both against that source, along with the big-endian length prefix (`python/reverse_tcp.rb` lines 86-87). Before issue #78 the emulator sent both as zeros, which only a stageless payload does.

## windows-stage.pcap

Roles: Target = generator, Handler = victim

```mermaid
flowchart LR
  target["target: first-stage stub"]
  handler["handler: Metasploit 4.15.0"]
  target -- "SYN to 4444, reverse_tcp connect" --> handler
  handler -- "len + raw x86 stage bytes" --> target
```

The handler sends the Windows x86 stage with a 4-byte **little-endian** length prefix followed by raw stage bytes: in 4.15.0, `lib/msf/core/payload/windows.rb` `handle_intermediate_stage` writes `[payload.length].pack('V')` (the stager sets `RequiresMidstager => false`), which the x86 stager reads as a native DWORD. The Python stage, by contrast, is prefixed big-endian (`pack("N")`). The stage body is an inert ASCII marker (`MSF-4.15.0-WINDOWS-X86-METERPRETER-STAGE`), never real shellcode.

## benign.pcap

Roles: Target = generator, Handler = victim

```mermaid
flowchart LR
  target["target (generator)"]
  handler["handler (victim)"]
  target -- "ordinary GET request" --> handler
  handler -- "short 200 OK response" --> target
```

An ordinary request/response on TCP 4444: no length-prefixed stage and no stage marker, so a rule that keys on the staging form stays silent.

## References

- [rapid7/metasploit-framework at 4.15.0](https://github.com/rapid7/metasploit-framework/tree/4.15.0) — the pinned source (commit `6793dd27ab3e6c6babb7d19bf1a467ba4a501cb4`, 2017-07-13); BSD-3-Clause, recorded in the image labels and shipped in the checksummed archive.
- [lib/msf/core/payload/python/meterpreter_loader.rb](https://github.com/rapid7/metasploit-framework/blob/4.15.0/lib/msf/core/payload/python/meterpreter_loader.rb) — reads and patches `meterpreter.py` as plain source (the 2017 plain-source Python stage).
- [lib/msf/core/payload/python/reverse_tcp.rb](https://github.com/rapid7/metasploit-framework/blob/4.15.0/lib/msf/core/payload/python/reverse_tcp.rb) — the first-stage stub that reads the 4-byte big-endian length prefix (`pack("N")` / `'>I'`) and the stage.
- [lib/msf/core/payload/windows.rb](https://github.com/rapid7/metasploit-framework/blob/4.15.0/lib/msf/core/payload/windows.rb) — `handle_intermediate_stage` writes the Windows x86 stage length little-endian (`pack('V')`).
- [MITRE ATT&CK T1105: Ingress Tool Transfer](https://attack.mitre.org/techniques/T1105/) — the technique this staging reproduces.
