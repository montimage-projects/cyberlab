# Mission: a network device's OS image fetched from, and overwritten on, an attacker-controlled TFTP server, vs a normal TFTP config fetch
- Scope: TFTP boot from a spoofed server (T1542.005): the image read (RRQ) and the image write (WRQ), plus a normal config fetch from the same server, for mmt-security, Snort 3 and Suricata 7 rules
- Consumer: the security-rule-generator skills, which replay the traces with test_rule.sh (attack must alert, benign must stay silent)
- Protocol: TFTP over UDP 69, transfers on server-chosen ephemeral ports
- Standards: T1542.005 Pre-OS Boot: TFTP Boot (https://attack.mitre.org/techniques/T1542/005/); no CVE
- Method: T1542.005 → an adversary points a network device at a TFTP server it controls and serves it a modified OS image, or writes the modified image to the server the device boots from. The rogue server is a real tftpd-hpa 5.2; the device or attacker is the real tftp-hpa 5.2 client fetching (octet RRQ) or writing (octet WRQ) a Cisco IOS image name; the benign device fetches its startup config (netascii RRQ). The SSH step that reconfigures the device's boot path is not part of a TFTP capture and is not produced. The images are inert: a text header then deterministic filler, not firmware
- Tool modes: real (tftpd-hpa + tftp-hpa) = tftp-os-image, tftp-os-upload, tftp-config; no reimplementation, so expect.json has no reimplementation or fidelity block
- Tool version: tftp-hpa 5.2 client and tftpd-hpa 5.2 server. Era: 2024-01..2026-05 (Ubuntu 24.04 packages)
- Traces: tftp-os-image.pcap — RRQ c2960x-universalk9-mz.152-7.E6.bin (octet) to UDP 69; 97 DATA blocks of an inert 48 KiB image from the server's ephemeral port, header "LAB-INERT-OS-IMAGE ... MODIFIED by rogue TFTP server", every block acknowledged
- Traces: tftp-os-upload.pcap — WRQ c2960x-universalk9-mz.152-7.E6.bin (octet); the server ACKs block 0, the client writes 33 DATA blocks of an inert modified image ("LAB-INERT-OS-IMAGE MODIFIED upload"), the server ACKs block 33
- Traces: tftp-config.pcap — RRQ startup-config.txt (netascii), one DATA block with a benign switch config; no image name, no write
- Generator: lab — real tftp-hpa client against a real tftpd-hpa server
- Server/client: victim builds ./server-image (tftpd-hpa 5.2+20150808-1.4build1 on ubuntu:24.04 pinned by digest); generator builds ./client-image (tftp-hpa 5.2+20150808-1.4build1 on the same base)
- Stand-ins: 198.51.100.130 = the rogue TFTP server (victim service, attacker-controlled); 198.51.100.140 = the network device or the attacker (generator service)
- Destination: skills/cyberlab/assets/labs/tftp (template from the US26 batch-3 G4 tftp lab, montimage-projects/security-rule-generator#91)
- Out of scope: the SSH reconfiguration of the device, IP takeover of a legitimate server, TFTP options (blksize, tsize), real firmware, the other G4 labs (ftp, snmp, ssh, scan, nc-exfil, dns)

## Log
- 2026-12-06: template from the US26 batch-3 G4 tftp lab (issue #79), trimmed to tftpd-hpa (server) and tftp-hpa (client), Ubuntu 24.04 packages pinned; python3 dropped from both images (the inert files are written by shell at build and at run). Same requests, modes, file sizes and block counts as the batch-3 traces (97 and 33 DATA blocks, one config block); the filler bytes differ (a sha256 chain over hex digests instead of raw digests) and the capture filter is "udp and host 198.51.100.140", so the batch-3 ARP frames are gone and the DGX host's IPv6 link-local mDNS, which a bare "udp" filter caught on the bridge (24 frames per trace in a first run), stays out (expect.json asserts no IPv6). Both ends are the real tools, so no fidelity entries apply; no generator fix was needed
