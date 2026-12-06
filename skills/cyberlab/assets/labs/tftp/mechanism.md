# Mechanism: TFTP boot image from a rogue server (read and overwrite), vs a normal config fetch

**Who is who:** the client is the `generator` service, running the tftp-hpa 5.2 client: a network device that boots from TFTP, or the attacker writing an image. The server is the `victim` service, a real tftpd-hpa 5.2 standing in for the attacker-controlled ("spoofed") TFTP server. The images are inert (a text header then filler); the config is a benign switch config.

```mermaid
sequenceDiagram
  participant G as Client (generator, tftp-hpa)
  participant V as Rogue TFTP server (victim, tftpd-hpa)
  G->>V: RRQ or WRQ to UDP 69, file name and mode
  Note over G,V: the server answers from a new ephemeral port
  V-->>G: DATA blocks (read) or ACKs (write)
  G->>V: ACKs (read) or DATA blocks (write)
```

An adversary who can change where a network device loads its OS image from points it at a TFTP server it controls, then serves or plants a modified image ([T1542.005](https://attack.mitre.org/techniques/T1542/005/)). TFTP has no authentication and no encryption: a detector sees the request opcode, the file name (a Cisco IOS image name ending in `.bin`), the transfer mode and every 512-byte block. The step that reconfigures the device (SSH in the dataset row) happens before the TFTP leg and is not in these captures.

## tftp-os-image.pcap
Roles: client = generator, server = victim

```mermaid
sequenceDiagram
  participant G as tftp-hpa (generator, the device)
  participant V as tftpd-hpa (victim, rogue server)
  G->>V: RRQ c2960x-universalk9-mz.152-7.E6.bin octet (UDP 69)
  V-->>G: DATA 1 (LAB-INERT-OS-IMAGE header) from an ephemeral port
  G->>V: ACK 1
  Note over G,V: blocks 2 to 96, one ACK each
  V-->>G: DATA 97 (short block, end of file)
  G->>V: ACK 97
```

T1542.005: the device fetches its boot image from the rogue server. Real capture.

## tftp-os-upload.pcap
Roles: client = generator, server = victim

```mermaid
sequenceDiagram
  participant G as tftp-hpa (generator, attacker)
  participant V as tftpd-hpa (victim, TFTP server)
  G->>V: WRQ c2960x-universalk9-mz.152-7.E6.bin octet (UDP 69)
  V-->>G: ACK 0 from an ephemeral port
  G->>V: DATA 1 (LAB-INERT-OS-IMAGE MODIFIED upload)
  Note over G,V: blocks 2 to 32, one ACK each
  G->>V: DATA 33 (short block)
  V-->>G: ACK 33
```

T1542.005: the attacker overwrites the image the device will boot (tftpd-hpa accepts it because the file is world-writable). Real capture.

## tftp-config.pcap
Roles: client = generator, server = victim

```mermaid
sequenceDiagram
  participant G as tftp-hpa (generator, the device)
  participant V as tftpd-hpa (victim, TFTP server)
  G->>V: RRQ startup-config.txt netascii (UDP 69)
  V-->>G: DATA 1 (benign config, one short block)
  G->>V: ACK 1
```

Normal TFTP use on the same server: a text config fetch, no image name and no write, so a T1542.005 rule must stay silent. Real capture.

## References

- [MITRE ATT&CK T1542.005: Pre-OS Boot: TFTP Boot](https://attack.mitre.org/techniques/T1542/005/)
- [RFC 1350: The TFTP Protocol (Revision 2)](https://www.rfc-editor.org/rfc/rfc1350)
- [tftp-hpa](https://git.kernel.org/pub/scm/network/tftp/tftp-hpa.git/)
