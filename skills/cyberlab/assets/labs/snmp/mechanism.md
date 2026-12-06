# Mechanism: SNMP MIB dump with the default community (Metasploit snmp_enum), vs NMS polling

**Who is who:** the client is the `generator` service: the attacker running a reimplementation of Metasploit's `auxiliary/scanner/snmp/snmp_enum` (`snmp-enum`) or a network management station polling with the real net-snmp `snmpget` (the benign modes). The server is the `victim` service, the managed device: a real net-snmp 5.9.4 `snmpd` that grants read-only access to the communities `public` and `lab-nms-ro`. Docker gives them new addresses on every run: each trace's document opens with them.

```mermaid
sequenceDiagram
  participant G as Client (generator)
  participant V as SNMP agent (victim, snmpd)
  G->>V: GetRequest, community string, OIDs with NULL values (UDP 161)
  V-->>G: GetResponse with the values
  G->>V: GetNextRequest (table columns)
  V-->>G: GetResponse with the next row
  Note over G,V: the client repeats GetNext until the table ends
```

An SNMP agent that still answers the default read community hands out the device's configuration and state to anyone on the network ([T1602.001](https://attack.mitre.org/techniques/T1602/001/), [CVE-1999-0517](https://www.cve.org/CVERecord?id=CVE-1999-0517)). snmp_enum asks for the system group one scalar at a time, starting with sysName.0, then walks the interface, address, routing, TCP, UDP, storage, device, installed-software and process tables with SNMPv1 GetNext requests that carry every column of a table at once. A detector keys on that sequence: SNMPv1 with `public`, many GetNext requests in a short time from one host, a single GetNext naming all nine ifTable columns, and walks of the hrSWInstalled and hrSWRun tables. An NMS polls a few counters on a schedule and does not walk.

## snmp-enum.pcap
Roles: client = generator, server = victim

```mermaid
sequenceDiagram
  participant G as snmp_enum reimplementation (generator)
  participant V as net-snmp agent (victim)
  G->>V: GetRequest sysName.0 (v1, public)
  V-->>G: GetResponse lab-sw1
  G->>V: GetRequest sysDescr.0, sysContact.0 ... ipOutRequests.0 (14 more scalars)
  V-->>G: one GetResponse each
  loop each table until its index column leaves the table
    G->>V: GetNext ifTable 9 columns, then ipAddr, ipRoute, tcpConn, udp, hrStorage
    V-->>G: GetResponse with the next row
  end
  G->>V: GetRequest hrFS entry 1 (6 columns, one request each)
  loop hrDevice, hrSWInstalled, hrSWRun
    G->>V: GetNext with every column of the row
    V-->>G: GetResponse
  end
```

T1602.001: the attack trace. The request order, the columns of each walk, SNMPv1 with community `public`, the NULL request values, the walk continuation and the random first request id come from the module, the SNMPClient mixin and the ruby-snmp Manager at commit b461f08 (tag 6.4.0); each has a fidelity entry in `expect.json`. Reimplementation, real agent, real capture.

## snmp-nms.pcap
Roles: client = generator, server = victim

```mermaid
sequenceDiagram
  participant G as snmpget NMS poller (generator)
  participant V as net-snmp agent (victim)
  loop 5 polls, 2 s apart
    G->>V: GetRequest v2c, community lab-nms-ro: sysUpTime.0, ifInOctets.1, ifOutOctets.1
    V-->>G: GetResponse
  end
```

Normal monitoring: SNMPv2c with the NMS's own community, three counters per poll, no walk. A T1602.001 rule must stay silent. Real capture.

## snmp-nms-public.pcap
Roles: client = generator, server = victim

```mermaid
sequenceDiagram
  participant G as snmpget NMS poller (generator)
  participant V as net-snmp agent (victim)
  loop 5 polls, 2 s apart
    G->>V: GetRequest v1, community public: sysUpTime.0, ifInOctets.1
    V-->>G: GetResponse
  end
```

Hard negative: the attack's version and community, but a few polls, no GetNext and no enumeration sequence. A rule that fires on "SNMPv1 public" alone fires here. Real capture.

## References

- [MITRE ATT&CK T1602.001: Data from Configuration Repository: SNMP (MIB Dump)](https://attack.mitre.org/techniques/T1602/001/)
- [MITRE ATT&CK T1602: Data from Configuration Repository](https://attack.mitre.org/techniques/T1602/)
- [CVE-1999-0517: SNMP default community](https://www.cve.org/CVERecord?id=CVE-1999-0517)
- [Metasploit auxiliary/scanner/snmp/snmp_enum at b461f08 (tag 6.4.0)](https://github.com/rapid7/metasploit-framework/blob/b461f08ba3814614508938451552cffc33ac3c68/modules/auxiliary/scanner/snmp/snmp_enum.rb): the module the client reimplements
- [Metasploit SNMPClient mixin at b461f08](https://github.com/rapid7/metasploit-framework/blob/b461f08ba3814614508938451552cffc33ac3c68/lib/msf/core/exploit/remote/snmp_client.rb): COMMUNITY, VERSION, TIMEOUT, RETRIES defaults
- [ruby-snmp Manager vendored in Metasploit at b461f08](https://github.com/rapid7/metasploit-framework/blob/b461f08ba3814614508938451552cffc33ac3c68/lib/snmp/manager.rb): request ids, get, get_next, walk
- [RFC 1157: SNMPv1](https://www.rfc-editor.org/rfc/rfc1157), [RFC 3416: SNMPv2 protocol operations](https://www.rfc-editor.org/rfc/rfc3416)
- [Net-SNMP](http://www.net-snmp.org/)
