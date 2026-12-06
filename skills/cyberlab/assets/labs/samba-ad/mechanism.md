# samba-ad — mechanism

**Who is who**
- **victim** 203.0.113.100 (dc.lab.test) — a real Samba 4.19.5 Active Directory Domain Controller for the synthetic realm LAB.TEST, provisioned fresh at container start. Hosts SMB (445), LDAP (389), Kerberos (88), DCE/RPC (135 + named pipes) and a [data] file share with inert decoy files.
- **generator** 203.0.113.110 — a Debian 12 domain client with impacket 0.12.0, smbclient, ldap-utils and krb5-user; it issues one technique's client requests per mode and exits.
- **capture** — tcpdump in the cyberlab tools image, sharing the victim's network namespace, filtering host 203.0.113.110.

All accounts and passwords (Administrator:Passw0rd!Lab123, labuser) are throwaway lab values on an internal, egress-free Docker bridge. The DC answers or refuses each request; per the mission the **client request on the wire is the detection marker**. Two modes (dcshadow, winreg-modify) are reimplementations of Windows-only tools and carry source-cited fidelity entries.

```mermaid
sequenceDiagram
  participant C as Client (generator 203.0.113.110)
  participant DC as Samba DC (victim 203.0.113.100)
  C->>DC: DRSUAPI bind + DsGetNCChanges opnum 3 (T1003.006 DCSync)
  C->>DC: SVCCTL CreateServiceW / TSTS pipe / LDAP trust+GPO (T1569.002, T1033, T1482, T1615)
  C->>DC: SMB2 collection + WINREG SetValue opnum 22 (T1039, T1112)
  C->>DC: LDAP nTDSDSA add + DRSUAPI ReplicaAdd opnum 5 (T1207 DCShadow)
  DC-->>C: reply or refusal (the request is the marker)
```

## dcsync.pcap
Roles: client = generator, server = victim

T1003.006 DCSync: impacket secretsdump -just-dc-user krbtgt makes the DC replicate the krbtgt secret, then drsuapi_getncchanges.py sends a direct IDL_DRSGetNCChanges so the replication request is on the wire. Markers: DRSUAPI bind (e3514235-...) and opnum 3.

```mermaid
sequenceDiagram
  participant C as Client (generator 203.0.113.110)
  participant DC as Samba DC (victim 203.0.113.100)
  C->>DC: DRSUAPI bind (e3514235-...)
  C->>DC: IDL_DRSGetNCChanges opnum 3 (krbtgt)
  DC-->>C: replicated secret metadata
```

## psexec.pcap
Roles: client = generator, server = victim

T1569.002 remote service create: impacket services create/status/delete over the SVCCTL pipe. Markers: SVCCTL bind (367abb81-...), ROpenSCManagerW opnum 15, RCreateServiceW opnum 12 and the PSEXESVC service name in UTF-16LE. Samba refuses the create, the request is the marker.

```mermaid
sequenceDiagram
  participant C as Client (generator 203.0.113.110)
  participant DC as Samba DC (victim 203.0.113.100)
  C->>DC: SVCCTL bind (367abb81-...)
  C->>DC: ROpenSCManagerW opnum 15
  C->>DC: RCreateServiceW opnum 12 (PSEXESVC)
  DC-->>C: access denied (request is the marker)
```

## qwinsta.pcap
Roles: client = generator, server = victim

T1033 session enumeration: impacket tstool qwinsta opens the TSTS Local Session Manager named pipe (LSM_API_service). Samba has no TermSrv, so the pipe-open request itself is the marker.

```mermaid
sequenceDiagram
  participant C as Client (generator 203.0.113.110)
  participant DC as Samba DC (victim 203.0.113.100)
  C->>DC: SMB2 CREATE \\pipe\\LSM_API_service
  DC-->>C: STATUS_OBJECT_NAME_NOT_FOUND (request is the marker)
```

## trust-discovery.pcap
Roles: client = generator, server = victim

T1482 domain trust discovery: ldapsearch for (objectClass=trustedDomain) over a cleartext simple bind (filter visible), then a SASL GSSAPI sign+seal query and impacket GetADUsers for contrast.

```mermaid
sequenceDiagram
  participant C as Client (generator 203.0.113.110)
  participant DC as Samba DC (victim 203.0.113.100)
  C->>DC: LDAP simple bind + search (objectClass=trustedDomain)
  DC-->>C: search result (filter visible on the wire)
```

## share-removal.pcap
Roles: client = generator, server = victim

SMB tree connect then disconnect (net use /delete equivalent): smbclient connects netlogon and sysvol and disconnects. Markers: SMB2 TREE_CONNECT (cmd 3) then TREE_DISCONNECT (cmd 4).

```mermaid
sequenceDiagram
  participant C as Client (generator 203.0.113.110)
  participant DC as Samba DC (victim 203.0.113.100)
  C->>DC: SMB2 TREE_CONNECT netlogon/sysvol (cmd 3)
  C->>DC: SMB2 TREE_DISCONNECT (cmd 4)
  DC-->>C: ok
```

## smb-collection.pcap
Roles: client = generator, server = victim

T1039 data from a network shared drive: smbclient maps //dc/data, lists it, then recurses mget over every inert decoy (finance-2026.xlsx, clients.csv, passwords.txt, reports/report.docx, reports/q4-notes.txt). Markers: SMB2 TREE_CONNECT to data plus several CREATE/READ (bulk collection).

```mermaid
sequenceDiagram
  participant C as Client (generator 203.0.113.110)
  participant DC as Samba DC (victim 203.0.113.100)
  C->>DC: SMB2 TREE_CONNECT \\dc\data (cmd 3)
  C->>DC: SMB2 CREATE/READ of every decoy (cmd 5/8)
  DC-->>C: inert decoy file content
```

## smb-collection-benign.pcap
Roles: client = generator, server = victim

Benign SMB on the same share: a single expected get of report.docx (one normal file copy). Protocol present, no bulk file sweep.

```mermaid
sequenceDiagram
  participant C as Client (generator 203.0.113.110)
  participant DC as Samba DC (victim 203.0.113.100)
  C->>DC: SMB2 TREE_CONNECT \\dc\data (cmd 3)
  C->>DC: SMB2 CREATE/READ report.docx
  DC-->>C: one file
```

## winreg-modify.pcap
Roles: client = generator, server = victim

T1112 modify registry (MS-RRP): impacket reg add OpenKeys, then winreg_modify.py drives impacket rrp to force the write requests. Markers: WINREG bind (338cd001-...), BaseRegCreateKey opnum 6 and BaseRegSetValue opnum 22 over \\pipe\\winreg. Samba refuses the write (reimplementation of reg.exe's remote write; fidelity cites impacket rrp.py).

```mermaid
sequenceDiagram
  participant C as Client (generator 203.0.113.110)
  participant DC as Samba DC (victim 203.0.113.100)
  C->>DC: WINREG bind (338cd001-...)
  C->>DC: BaseRegCreateKey opnum 6
  C->>DC: BaseRegSetValue opnum 22 (Updater autorun)
  DC-->>C: access denied (request is the marker)
```

## winreg-query.pcap
Roles: client = generator, server = victim

Benign remote-registry read: impacket reg query — WINREG bind + OpenLocalMachine (opnum 2) + QueryValue only. No SetValue.

```mermaid
sequenceDiagram
  participant C as Client (generator 203.0.113.110)
  participant DC as Samba DC (victim 203.0.113.100)
  C->>DC: WINREG bind (338cd001-...)
  C->>DC: OpenLocalMachine + QueryValue
  DC-->>C: value data
```

## dcshadow.pcap
Roles: client = generator, server = victim

T1207 DCShadow reimplementation of mimikatz lsadump::dcshadow: an LDAP add of a rogue nTDSDSA/server object in the Configuration NC (rogue-DC registration) and a DRSUAPI bind (e3514235-...) + raw IDL_DRSReplicaAdd (opnum 5) replication push. impacket 0.12.0 has no DRSReplicaAdd stub, so opnum 5 is sent directly. Samba refuses both; the LDAP ADD (objectClass nTDSDSA) and the opnum-5 request PDU are the markers. Fidelity cites mimikatz, impacket and the Wireshark DRSUAPI dissector.

```mermaid
sequenceDiagram
  participant C as Client (generator 203.0.113.110)
  participant DC as Samba DC (victim 203.0.113.100)
  C->>DC: LDAP add rogue nTDSDSA object
  C->>DC: DRSUAPI bind (e3514235-...)
  C->>DC: IDL_DRSReplicaAdd opnum 5
  DC-->>C: refusal (the requests are the markers)
```

## gpo-discovery.pcap
Roles: client = generator, server = victim

T1615 Group Policy discovery, reproducing Get-GPO/gpresult wire behaviour with real tools: an LDAP search (objectClass=groupPolicyContainer) returning gPCFileSysPath, then an SMB2 read of \\dc\sysvol\lab.test\Policies\{31B2F340-...}\GPT.INI. The wire resembles legitimate Group Policy processing; writers decide whether to rule on it.

```mermaid
sequenceDiagram
  participant C as Client (generator 203.0.113.110)
  participant DC as Samba DC (victim 203.0.113.100)
  C->>DC: LDAP search (objectClass=groupPolicyContainer)
  DC-->>C: gPCFileSysPath
  C->>DC: SMB2 read SYSVOL GPT.INI
  DC-->>C: gpt.ini
```

## benign.pcap
Roles: client = generator, server = victim

Normal domain activity on the same DC: Kerberos logon (kinit), smbclient sysvol listing + file write/read, LDAP labuser lookup, samba-tool query. No WINREG / DRSUAPI opnum-5 / SVCCTL / groupPolicyContainer markers.

```mermaid
sequenceDiagram
  participant C as Client (generator 203.0.113.110)
  participant DC as Samba DC (victim 203.0.113.100)
  C->>DC: Kerberos AS/TGS logon
  C->>DC: SMB2 sysvol list + file I/O
  C->>DC: LDAP labuser lookup
  DC-->>C: normal replies
```


## References
- T1003.006 OS Credential Dumping: DCSync — https://attack.mitre.org/techniques/T1003/006/
- T1569.002 System Services: Service Execution — https://attack.mitre.org/techniques/T1569/002/
- T1033 System Owner/User Discovery — https://attack.mitre.org/techniques/T1033/
- T1482 Domain Trust Discovery — https://attack.mitre.org/techniques/T1482/
- T1039 Data from Network Shared Drive — https://attack.mitre.org/techniques/T1039/
- T1112 Modify Registry — https://attack.mitre.org/techniques/T1112/
- T1207 Rogue Domain Controller (DCShadow) — https://attack.mitre.org/techniques/T1207/
- T1615 Group Policy Discovery — https://attack.mitre.org/techniques/T1615/
- impacket (MS-DRSR drsuapi.py, MS-SCMR scmr.py, MS-RRP rrp.py) at tag impacket_0_12_0 — https://github.com/fortra/impacket/tree/db53482dc864fec69156898d52c1b595a777ca9a
- mimikatz lsadump::dcshadow — https://github.com/gentilkiwi/mimikatz/blob/893aecdeceb448646dab68439e9e58238c777f6b/mimikatz/modules/lsadump/kuhl_m_lsadump_dc.c
- Wireshark DRSUAPI dissector (opnum map) — https://github.com/wireshark/wireshark/blob/c719989bf97f85ab3f1334ca8e5d7642545a2860/epan/dissectors/packet-dcerpc-drsuapi.c
