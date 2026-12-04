# Mechanism: NAT gateway in front of the victim (HTTP brute force and a scan seen behind NAT)

Many datasets are captured behind a NAT gateway or firewall: every outside client, attacker or not, reaches the inside under the gateway's own inside address (in CIC-IDS2017 every web attack shows as `172.16.0.1 -> 192.168.10.50`). A rule that counts per source then sees the attacker and the benign users as one host. This lab reproduces that: the outside sources talk only to the gateway, the gateway rewrites the destination (DNAT) and the source (SNAT), and the capture runs inside, on the victim.

**Who is who.** Outside network `198.51.100.192/27`: `router` (the gateway, `198.51.100.193`), `attacker-a` (`.194`), `attacker-b` (`.195`), `user-1`..`user-3` (`.196`-`.198`) and `generator` (`.199`, the gating coordinator, which sends nothing). Inside network `198.51.100.64/27`: `router` (`198.51.100.65`), `victim` (nginx, `.66`), the inside hosts `.67`-`.86` (addresses the `inside-hosts` sidecar adds to the victim's interface) and, in attack-one-to-one, the SNAT pool `.87`-`.91` (held by the router). Only the router is on both networks. Each trace document's *Address translation* table lists every source's original and translated address.

```mermaid
sequenceDiagram
  participant A as attacker-a 198.51.100.194
  participant R as router 198.51.100.193 / .65
  participant V as victim 198.51.100.66
  A->>R: SYN to 198.51.100.193:80
  Note over R: DNAT to 198.51.100.66:80 then SNAT source to 198.51.100.65
  R->>V: SYN from 198.51.100.65
  V-->>R: SYN/ACK to 198.51.100.65
  Note over R: conntrack reverses both translations
  R-->>A: SYN/ACK from 198.51.100.193
  A->>R: GET /admin/ with a guessed password
  R->>V: the same request from 198.51.100.65
  V-->>R: 401 Unauthorized
  R-->>A: 401 Unauthorized
```

The gateway is `router.sh` in a small Alpine image with iptables (`router-image/`). It sets the FORWARD policy to DROP and lets through only DNATed connections and their replies; it adds no route. Its rules for each mode:

| Rule | attack, benign, attack-scan | attack-one-to-one |
|---|---|---|
| port-forward | `198.51.100.193:80` → `198.51.100.66:80` | same |
| scan aliases | `198.51.100.201+k` → inside host `198.51.100.67+k`, k = 0..INSIDE_HOSTS-1 | same |
| SNAT | MASQUERADE: every source becomes `198.51.100.65` | the k-th source of `SOURCES` becomes `198.51.100.87+k` |

Why the gateway translates in both directions, and never only routes: Docker's internal network drops a frame whose destination is outside the bridge's own subnet. An outside client therefore cannot send to an inside address through the router, and an inside reply to an outside address would be dropped. Every frame stays inside its own bridge's subnet: clients address the gateway's outside addresses (DNAT), and the victim sees an inside source (SNAT). "SNAT off" is not possible here, so the twin that keeps one address per source is one-to-one SNAT: each source gets its own inside address, held by the router so that the victim's ARP finds it.

The router needs `net.ipv4.ip_forward = 1`. A container cannot set it (`/proc/sys` is read-only and compose `sysctls` are not allowed in a lab); containers inherit it from Docker's host, which sets it. `router.sh` checks it and exits non-zero before installing any rule if it is not 1, so the run fails instead of capturing untranslated traffic. Every address and knob comes from the router's environment in `docker-compose.yml`; the trace's provenance records the same mapping in its `nat` block (`trace_doc.py` applies the convention in `router.sh`'s header).

**Knobs and expect.json.** `expect.json` is pinned to the defaults. If you change a knob, update these values:

| Knob | Default | Values in expect.json that follow it |
|---|---|---|
| `ATTEMPTS` (per attacker) | 30 | attack: 401 `min` 2×ATTEMPTS and requests `min` 2×ATTEMPTS + 3×(USER_REQUESTS+1); attack-one-to-one: per-`ip.dst` 401 `min` and the per-address request `min` ATTEMPTS |
| `USER_REQUESTS` (per user) | 5 | attack and benign: 200 `min` 3×(USER_REQUESTS+1), and the attack request count above |
| `INSIDE_HOSTS` (1-20) | 20 | attack-scan: distinct `ip.dst` `min`/`max`, SYN `min` 5×INSIDE_HOSTS, the SYN/ACK and RST/ACK distinct `ip.src` `min`, and the `.67`-`.86` range filter |
| `PACE` (seconds between attempts or probes) | 0.2 | none |

`INSIDE_HOSTS` is capped at 20 because the inside hosts sit between the victim (`.66`) and the SNAT pool (`.87`) in the fixed inside `/27`: the victim plus 20 hosts make 21 inside hosts; `router.sh` rejects a larger value. To grow it, widen the inside subnet (moving `SNAT_POOL_FIRST` past the new hosts), keep the matching scan aliases free in the outside subnet, and update the addresses in `docker-compose.yml` and the thresholds in `expect.json`.

## attack.pcap

Roles: NAT gateway = 198.51.100.65, Victim = victim

```mermaid
flowchart LR
  a["attacker-a, attacker-b: 30 wrong logins each"]
  u["user-1 .. user-3: 5 page views and 1 login each"]
  r["router: DNAT and MASQUERADE"]
  v["victim 198.51.100.66"]
  a -- "to 198.51.100.193:80" --> r
  u -- "to 198.51.100.193:80" --> r
  r -- "all from 198.51.100.65" --> v
  v -- "401 to attackers, 200 to users" --> r
```

Inside, all 78 requests come from `198.51.100.65`: 60 basic-auth logins answered `401` and 18 user requests answered `200`. Only the User-Agent (five distinct values) tells the clients apart. A per-source brute-force threshold sees one source with 60 failures among 78 requests.

## benign.pcap

Roles: NAT gateway = 198.51.100.65, Server = victim

```mermaid
flowchart LR
  u["user-1 .. user-3"]
  r["router: DNAT and MASQUERADE"]
  v["victim 198.51.100.66"]
  u -- "5 page views and 1 login each" --> r
  r -- "from 198.51.100.65" --> v
  v -- "HTTP 200" --> r
```

The three users alone, still behind the one gateway address: 15 page views and 3 logins with the right password, sent pre-emptively, so no `401` appears.

## attack-one-to-one.pcap

Roles: Victim = victim

```mermaid
flowchart LR
  a["attacker-a, attacker-b"]
  u["user-1 .. user-3"]
  r["router: DNAT and one SNAT address per source"]
  v["victim 198.51.100.66"]
  a -- "to 198.51.100.193:80" --> r
  u -- "to 198.51.100.193:80" --> r
  r -- "from 198.51.100.87 .. 198.51.100.91" --> v
```

The same traffic as attack.pcap, but the gateway gives each source its own inside address: attacker-a `198.51.100.87`, attacker-b `.88`, user-1 `.89`, user-2 `.90`, user-3 `.91`. Each attacker address gets its 30 `401` responses, and the gateway's own address opens no connection: the twin shows what a per-source rule sees without a shared NAT address.

## attack-scan.pcap

Roles: NAT gateway = 198.51.100.65

```mermaid
sequenceDiagram
  participant A as attacker-a 198.51.100.194
  participant R as router
  participant H as inside host 198.51.100.67+k
  loop 20 hosts x 5 ports
    A->>R: SYN to scan alias 198.51.100.201+k
    R->>H: SYN from 198.51.100.65
    H-->>R: SYN/ACK on 80, RST/ACK on 22, 443, 445 and 3389
    R-->>A: the same answer from the alias
  end
```

attacker-a connect-scans the 20 scan aliases on ports 22, 80, 443, 445 and 3389. Inside, 100 SYNs from `198.51.100.65` reach the 20 inside hosts `198.51.100.67`-`.86` (addresses of the victim, so nginx answers on port 80 everywhere and the kernel resets the closed ports). A scan rule tuned on a few hosts can be checked here against a larger inside subnet, from a source that is the gateway.

## References

- [CWE-307: Improper Restriction of Excessive Authentication Attempts](https://cwe.mitre.org/data/definitions/307.html) — the weakness the brute force exploits.
- [CAPEC-49: Password Brute Forcing](https://capec.mitre.org/data/definitions/49.html) — the attack pattern the attackers follow (common passwords for a known user); it maps to ATT&CK T1110.001.
- [MITRE ATT&CK T1110.001: Brute Force: Password Guessing](https://attack.mitre.org/techniques/T1110/001/) — the technique and how it is detected.
- [MITRE ATT&CK T1046: Network Service Discovery](https://attack.mitre.org/techniques/T1046/) — the technique of the attack-scan trace.
- [CAPEC-301: TCP Connect Scan](https://capec.mitre.org/data/definitions/301.html) — the scan method of the attack-scan trace (a child of CAPEC-300 Port Scanning).
- [RFC 7617: The 'Basic' HTTP Authentication Scheme](https://www.rfc-editor.org/rfc/rfc7617) — the `Authorization: Basic` header and the `401` challenge.
- [RFC 3022: Traditional IP Network Address Translator](https://www.rfc-editor.org/rfc/rfc3022) — basic NAT and NAPT, the translation the gateway performs.
- [netfilter/iptables NAT HOWTO](https://www.netfilter.org/documentation/HOWTO/NAT-HOWTO.html) — DNAT, SNAT and MASQUERADE as `router.sh` uses them.
- [CIC-IDS2017 dataset](https://www.unb.ca/cic/datasets/ids-2017.html) — the dataset whose web attacks all appear from the firewall's inside address `172.16.0.1` (montimage-projects/security-rule-generator#90); it is the motivation only, and no threshold is tuned on it.
