# Mission brief and expectations

Read this in Steps 1–3. A **mission** is one task: one protocol or one attack, for one consumer. It has one lab directory and as many trace files as the task needs. Everything in the lab exists for that task; anything else is left out. Later requests on the same task add traces to the same lab.

Contents: [The brief](#the-brief) · [One task per lab](#one-task-per-lab) · [Output location](#output-location) · [Continue or start](#continue-or-start) · [Choose the generator](#choose-the-generator) · [Version-pinned tools](#version-pinned-tools-era-matched-traces) · [Real-tool labs](#real-tool-labs) · [Expectations](#expectations) · [Mechanism](#mechanism) · [Mermaid diagrams](#mermaid-diagrams) · [Mission shapes](#mission-shapes) · [Benign scenario library](#benign-scenario-library) · [Examples](#examples)

## The brief

Write `<lab>/mission.md` with exactly these lines (`ASSUMED:` in front of each value nobody stated):

```markdown
# Mission: <one sentence goal>
- Scope: <the task boundary later requests are tested against: protocol, attack or behaviour, server; e.g. "FTP brute force against vsftpd/proftpd, for an mmt-security rule">
- Consumer: <who uses the traces: a person, or a calling skill/agent and what it does with them>
- Protocol: <protocol, transport and port, e.g. FTP over TCP 21; for a new protocol, its parent selector, e.g. tcp:port=2208>
- Standards: <ID> <official name> (<where it comes from>); …  — the attack's CVE, CWE, CAPEC and ATT&CK entries, each checked at its source (references/standards.md); or none — <why, e.g. protocol capture, not an attack>
- Method: <the documented source the generator follows: catalogue entry and section, advisory or write-up> → <what this lab does>
- Tool modes: <tool> = <mode> — <public source>; …; <mode> — not traced: <why>   (only when the mission names a tool; every plausible mode from its public source or documentation)
- Tool version: <tool> = <version> (<tag or commit>)   (era-matched traces only: the tool version the dataset's capture date calls for; see *Version-pinned tools (era-matched traces)*)
- Era: <YYYY-MM>   (the benchmark dataset's capture month, when the mission is dated to one; optional, pairs with Tool version)
- Traces: <file name> — <tool mode it covers, when the brief has Tool modes>: <what must be visible in it>; [rule <N>: <its condition and threshold, e.g. >20 A-ASSOCIATE-RQ in 5 s>; fires | stays silent]   (one line per trace; as many as the task needs; the rule part when the consumer named a rule)
- Generator: <crafted | lab> — <why, from the table below>
- Server/client: <images or implementations used, with versions>   (lab only)
- Stand-ins: <TEST-NET address> = <real address it stands for>, …   (fake-WAN labs only: references/lab-authoring.md → *Fake-WAN addresses*)
- Addressing: private-to-outside   (optional: an RFC 1918 client alias talks to a fake-WAN server, for HOME_NET/EXTERNAL_NET rules; references/lab-authoring.md → *Private-to-outside addressing*)
- Destination: <lab directory> (<named by the requester | default: the invocation directory>); <where the consumer will copy the traces, if it said>
- Out of scope: <what this mission does not produce>

## Log
- <YYYY-MM-DD>: <request in one line> → <trace names added or regenerated>
```

The `## Log` keeps the history of a reused lab: one dated line per request, added at the end.

When the mission names a tool, the `Tool modes:` line lists every plausible mode found in the tool's public source or documentation before traces are chosen. Each item names its source. A mode not produced is marked `not traced: <why>` on the same line; never infer a mode from an evaluation capture. Each `Traces:` line then names the mode it covers, so the traces can be checked mode by mode. When no tool is named, omit the line.

When the request comes from another skill or agent, derive every line from that request and do not ask questions: the caller already knows what it needs. That includes `Standards:`, `Method:` and, when it names a tool, `Tool modes:`: take the IDs the request or its rule names, derive the rest through the catalogues (`references/standards.md`).

`ASSUMED:` marks a guess about the consumer's **need** (the protocol variant, a threshold, what must be visible). Implementation choices you make to serve a stated need (server image and version, client, ports) are decisions, not assumptions: write them on the `Generator:` and `Server/client:` lines with the reason, and do not mark them `ASSUMED:`. When a person asked and the protocol, the attack variant or the consumer is unknown, ask once in a single message; otherwise mark the value `ASSUMED:`.

## One task per lab

- One mission serves **one** task: one attack (its attack traces and the benign traffic it must stay silent on), or one protocol's traffic for a parser. Inside that task, add as many traces as the work needs: attack variants, thresholds, error cases, more benign profiles, another message type.
- A second attack, protocol or unrelated tool is a second mission with its own lab directory.
- A lab has **one victim, one capture** sidecar and a single gating **generator** the run waits on; a multi-source mission may add further source services (`client-a`, `attacker-1` …) alongside that generator, as `multi-client-baseline` and `ddos-multi-source` do. No IDS, DPI engine, SIEM or dashboard in the lab: the consumer replays the traces with its own tools afterwards.
- Prefer the template closest to the goal and change as little as possible.

## Output location

The lab directory holds everything the mission produces (`mission.md`, `mechanism.md`, the lab files, `out/`), so its location is where the output lands.

1. **Invocation directory:** the absolute path of the shell's working directory at Step 0 (`pwd`), recorded before any `cd`. It is the default location.
2. **Named:** the requester names a directory (or a lab) in the request → use it; ask nothing about the location.
3. **Ask:** a person asked for a new lab (no lab of *Continue or start* covers the request) and named no location → ask where to store the output, in the same single message as any other Step 1 question, offering the default: `<invocation directory>/<YYYYMMDD-HHMMSS>-<slug>`. Write nothing before the reply. A continued lab stays where it is: no question.
4. **Default, no question:** a calling skill or agent, or nobody to answer (a subagent, unattended or test run) → the default lab directory, `<invocation directory>/<YYYYMMDD-HHMMSS>-<slug>`. A person who replies without naming a location (or says "default", "here") gets the path offered in the question, timestamp included.
5. **Resolve a named location:**
   - it holds `mission.md` → it is a lab: apply *Continue or start* below;
   - it does not exist, or is empty → it becomes the lab directory;
   - otherwise (a project directory) → the lab goes in `<location>/<YYYYMMDD-HHMMSS>-<slug>`.
6. Write the result on the brief's `Destination:` line and name the lab directory in the hand-off report: the requester must be able to find the output.

`CYBERLAB_HOME` no longer chooses where new labs go: versions before 1.3.0 put them under `${CYBERLAB_HOME:-~/.cache/cyberlab}`, and `cyberlab labs` still lists that directory so those labs can be continued.

## Continue or start

Before writing a brief, look for a lab to continue:

1. The caller names a lab directory:
   - no `mission.md` there → start the mission there (*Output location*, step 5);
   - its `Scope:` covers the request → continue it;
   - it does not → never write into it: ask once (a person) or return BLOCKED naming the mismatch (a calling skill).
2. Otherwise run `cd <invocation directory> && cyberlab labs` (it lists the labs there and in the pre-1.3.0 location) and compare each `Scope:` line with the request.
   - Same protocol and same task (a new variant, threshold, error case or benign profile of it) → continue that lab.
   - Different protocol, different attack, or a consumer with an unrelated goal → start a new lab.
   - Unclear, and a person asked → ask once, naming the candidate lab and its scope. A calling skill never gets a question: if it named no lab, start a new one.
3. Continuing a lab:
   - Keep the goal and scope; a lab written before `Scope:` existed gets one now, derived from its goal and `Protocol:` lines (log it). A lab written before `Standards:` and `Method:` existed gets them now (`references/standards.md`), logged the same way; until it does, `cyberlab doc` warns on every trace. Add the new traces under `Traces:` and a `## Log` line.
   - Give each new trace a name not yet in `out/` that says what it shows (`attack-slow.pcap`, `benign-anon.pcap`, `capture-errors.pcap`). Reusing a name regenerates that trace and overwrites its file and provenance: do it only when asked.
   - Do not change what existing modes send or what existing expectations check; add new modes and new entries.
   - A request that would widen the scope (another server for the same attack, say) belongs to the lab only if the scope line already covers it; otherwise ask (a person) or start a new lab (a caller).

## Choose the generator

Take the first row that matches:

| The consumer needs… | Generator | Why |
|---|---|---|
| timing, rate, thresholds, request/response order, or several messages packed per TCP segment | **lab** with a real server (required) | real servers add delays and real stacks pack frames; crafted traces hide both |
| normal traffic of a protocol that has an open-source server/client image | **lab** | a real implementation is evidence; a crafted trace only shows how the spec was read |
| a rule keyed on IP addresses (an IoC list, a known C2 or scanner host) | **lab** with a fake-WAN subnet (`references/lab-authoring.md` → *Fake-WAN addresses*): the generator holds a TEST-NET stand-in for each IoC address, recorded on the `Stand-ins:` line | a real session from the address the rule matches, with real timing and framing; the consumer maps each stand-in to its IoC (rule variable or substitution) |
| only field values or payload patterns, one message per packet, and no runnable implementation (or the consumer asked for synthetic) | **crafted** (`cyberlab craft`) | deterministic, no network at all |

An IoC-keyed rule takes the fake-WAN lab row even when a crafted trace could carry the real address: craft it only when the literal public address must appear in the trace bytes and the consumer does not accept a stand-in, or in the crafted row's cases (`references/crafted.md` → *Crafted evidence traces*).

Crafted traces are **synthetic**: the provenance says so, the hand-off report repeats it, and so must every report downstream that uses them.

The brief's `Standards:` and `Method:` lines (`references/standards.md` → *The method*) shape the generator either way: a CVE pins the victim to an affected version (the NVD record's configurations or the vendor advisory), and the generator follows the documented steps the `Method:` line names (a CAPEC execution flow, an advisory's triggering request), with any departure said on that line.

## Version-pinned tools (era-matched traces)

Benchmarks are often years old, and tools change their wire format: a rule tuned on today's traffic can miss the form a 2017 dataset carries (montimage-projects/security-rule-generator#90 — the Metasploit Python Meterpreter stage was plain source in 4.14/4.15 and is base64+zlib today). When the traces are for a dated dataset, match the tool to the dataset's era instead of running today's version.

- **Pick the version from the capture date.** Read the dataset's capture date (e.g. CIC-IDS2017 was captured in July 2017) and choose the tool version current then. Record it on the brief's `Tool version:` line (`<tool> = <version> (<tag or commit>)`) and the month on `Era:`. A caller that names a version or era uses it as given.
- **Pin the image from source at that tag.** Build the generator image from the tagged source on a digest-pinned base, fetched by checksum, exactly as *Source-built tool images* describes (`references/lab-authoring.md`): `FROM <base>:<tag>@sha256:…` and `ADD --checksum=sha256:… https://…/archive/<commit>.tar.gz /src/`, with `org.opencontainers.image.revision` / `.version` labels. The pin, not a live build, is what makes the image reproducible; a 2017 language/toolchain that will not compile on a modern host is noted under Uncertainty rather than worked around.
- **Reproduce the era's wire format, not a weapon.** The trace needs the bytes a detector keys on for that era (the plain-source stage, the length-prefix framing), never a working exploit, reverse shell or runnable payload (`references/safety.md` rule 2). The reference lab `metasploit-stage-4x` shows the pattern: a pinned Metasploit 4.15.0 source image, a stage-transfer-only exchange, and `expect.json` filters that assert the version marker.
- **Provenance carries the version.** The `Tool version:` and `Era:` lines are recorded in each trace's provenance (`tool_version`, `era`) and shown in its document, so a downstream reader knows which era the trace matches. `verify` asserts the version-specific marker through an ordinary `expect.json` filter (e.g. plain-source Python, not base64+zlib).

## Real-tool labs

Some missions need the **real tool's own traffic**, because a reimplementation can miss a mode the tool actually sends (montimage-projects/security-rule-generator#89 missed SFuzz's UDP mode that way). Six templates sit here, each isolated on an internal network with no egress — four carry a real pinned-source tool, and two (`loic`, `hoic`) are clean-room reimplementations of a Windows-only tool that cannot be run safely or reproducibly (see below):

| Lab | Template | Modes | Provenance |
|---|---|---|---|
| SFuzz | `sfuzz` | attack-tcp, attack-udp, benign | real pinned-source image: `FROM` a digest-pinned Debian, `ADD --checksum` of a pinned Simple-Fuzzer commit, `org.opencontainers.image.revision`/`.source` labels |
| Saddam SSDP | `saddam-ssdp` | attack, benign | real pinned-source image: Saddam and its pinject dependency fetched by checksum at pinned commits on a digest-pinned Python 2.7 base, with OCI revision/source/licence labels |
| THC-SSL-DOS | `thc-ssl-dos` | attack, benign | real pinned-source image: the THC-SSL-DOS 1.4 binary built from a pinned source archive on a digest-pinned Debian, with OCI revision/source/licence labels |
| Mirai | `mirai-telnet` | scan, bruteforce, benign | clean-room reimplementation (see below): generator pinned **only** by its base-image digest; victim built from a digest-pinned Alpine |
| LOIC | `loic` | tcp, udp, http, benign | clean-room reimplementation (see below): a Windows GUI tool whose only unattended interface is HIVEMIND IRC C2 (out of scope); generator and nginx victim pinned **only** by `@sha256` digest, no real-tool source |
| HOIC | `hoic` | http, benign | clean-room reimplementation (see below): a closed-source RealBasic Windows GUI tool with no auditable/pinnable source; generator and nginx victim pinned **only** by `@sha256` digest, no real-tool source |

- **SFuzz, Saddam SSDP and THC-SSL-DOS are real pinned-source tool images.** Each is built from a pinned upstream source commit (or archive) fetched by `ADD --checksum=sha256:…`, on a base image pinned by digest, with `org.opencontainers.image.revision`/`.source` labels that the trace's provenance and document record (`references/lab-authoring.md` → *Source-built tool images*). AC2's "built from a pinned source commit, with its provenance recorded" is fully met for these three.
- **Mirai is a clean-room reimplementation, by design.** The issue's non-goal is any working Mirai bot or C2, so this lab reimplements only the documented scanner and telnet brute-force **wire behaviour** in Python; it never builds or runs Mirai's source. Its generator is therefore pinned **only** by its base-image digest, not built from a pinned Mirai commit — AC2's build-from-source clause does **not** apply to it. The `mirai/bot/scanner.c` commit it reimplements is recorded on the lab mission's `Method:` line as a **behavioural reference** (the documented behaviour it follows), never as build provenance: keep it off any `Tool version:` line, which `trace_doc.py` would pipe into the trace's `tool_version` provenance field.
- **LOIC and HOIC are clean-room reimplementations, by design.** Neither genuine tool can be run safely or reproducibly here: HOIC is closed-source RealBasic with no auditable source to build from, and LOIC is a Windows GUI tool whose only unattended interface is HIVEMIND IRC C2 (out of scope, `references/safety.md`); running an untrusted prebuilt Windows binary is forbidden (Docker is not a VM boundary). So each lab reimplements only the tool's documented flood **wire behaviour** in Python, honestly marked as a reimplementation on the mission's `Method:` line, with the generator pinned **only** by its base-image digest and **no** real-tool source archive — exactly as `mirai-telnet` does. AC2's build-from-source clause does **not** apply to them. To stay demonstrably LOIC/HOIC and not a duplicate of `ddos-multi-source`, each lab carries the tool's **distinct signature**: LOIC's "Low Orbit Ion Cannon" message in the TCP/UDP/HTTP payloads, and HOIC's booster-style rotation of many distinct User-Agents, Referers and randomized paths. The (currently unverified) reference path a *future* genuinely source-buildable Windows tool would take is documented in `references/lab-authoring.md` → *Windows-only tool images (Wine/Mono)*.
- **Requesting a real-tool lab.** A calling or generator skill requests one the same way as any lab: it writes a mission brief (*The brief* above) that names the tool on the `Method:` line, picks the matching template from the Templates table (`references/lab-authoring.md` → *Templates*), and lists the modes it needs. For a named tool, the brief's `Tool modes:` line enumerates every mode from the tool's public source before traces are chosen, so a mode the tool supports is never silently dropped.
- The generator skills' own request docs (`../security-rule-generator` `skills/{mmt,snort,suricata}-rule-generator/references/lab-traffic.md`) are updated in a companion pull request in that repository.

## Expectations

Write `<lab>/expect.json` **before** generating: `run` and `craft` refuse a trace with no expectation. Each trace lists tshark display filters with frame-count bounds:

```json
{
  "max_frames": 10000,
  "traces": {
    "attack.pcap": [
      {"filter": "ftp.response.code == 530", "min": 5},
      {"filter": "ftp", "min": 1, "endpoints": 2}
    ],
    "benign.pcap": [
      {"filter": "ftp", "min": 1, "endpoints": 2},
      {"filter": "ftp.response.code == 530", "max": 0}
    ]
  }
}
```

- `min` defaults to 1 (0 when `max` is given); `max` defaults to unbounded.
- `endpoints: N` requires N distinct sources among the matching frames: use 2 to prove both directions are present.
- `count_field` (and optional `count_value`) counts messages instead of packets: one TCP segment can carry many HTTP/2 frames, SCTP chunks or pipelined requests, and a frame count then undercounts. Example: `{"filter": "http2.type == 3", "count_field": "http2.type", "count_value": "3", "min": 90}`.
- `window`, `distinct` and `gap_min` / `gap_max` measure what a time-window rule keys on. `"window": T` bounds the most matches in any T-second window (counting `count_field` occurrences when that is set); `"distinct": "<field>"` bounds the number of distinct values of that field among the matches, e.g. `"distinct": "tcp.dstport"`. With either, `min` and `max` bound that measure, not the frame count, and the two cannot share one expectation: write two. `"gap_min": S` / `"gap_max": S` require every interval between consecutive matches to be at least / at most S seconds (2 matches needed), e.g. one attempt every 20 s: `"gap_min": 18, "gap_max": 22`. `"per": "<field>"` applies `min`/`max` per distinct value of the field (e.g. `"per": "tcp.stream"`): every group's count must satisfy the range, for per-connection thresholds such as renegotiations per connection; it cannot share an expectation with `window` or `distinct`. `count_field` and `distinct` take dissected fields only: tshark cannot print a byte slice such as `tcp.payload[0:2]`, so check such values with one filter per value. `"claim": "<sentence of the brief>"` names what the expectation proves; the result shows it.
- Relations between events measure what a learn-then-detect or host-tagging rule keys on. `"before_filter": "<filter>"` counts only matches before the first frame matching that filter; `"after_filter": "<filter>"` counts only matches after the last frame matching it, with optional `"after_min": S` / `"after_max": S` bounding the seconds since that reference frame (for an expiry); `"same_source_as": "<filter>"` counts only matches sharing `ip.src`, `ipv6.src` or `eth.src` with a frame matching that filter (the same host by IP or MAC).
- Every trace is also checked for a readable file, Ethernet / Linux cooked / raw IP link type, and 1..`max_frames` frames.
- A **benign** trace must assert that the protocol is present (`min` ≥ 1), not only that the attack is absent: an empty benign trace proves nothing.
- Write the filters from the mission, never from what a trace happened to contain.
- A claim the brief takes from a standard (the `Method:` line) names that source in its `"claim"`: `"claim": "CAPEC-49: one password guess after another for one account"`.
- **Every claim in a `Traces:` line gets an expectation**, tagged with `"claim"`. An unchecked claim is how a trace ends up showing something else than its description. Map each kind of claim to a check:

  | Claim in the brief | Expectation |
  |---|---|
  | a count ("8 failed logins", "1,024 SYNs") | `min` / `max` |
  | a rate or time window ("30 associations in 3 s", "100 CAM in 1 s") | `window` with `min` (most matches in any T-second window) |
  | a pacing ("one attempt every 20 s", "1 ms apart", "2 s later") | `gap_min` / `gap_max` |
  | variety ("different ports", "4 station IDs", "8 PORT arguments") | `distinct` with `min` |
  | a relation between fields ("to a third host", "spoofed source", "same NAS SQN") | a field comparison in the filter: `ftp.active.cip != ip.src`, `ip.src != 10.0.0.2` |
  | a variant or marker (each payload, each message type, each reply type) | one filtered expectation per variant |
  | both directions | `endpoints: 2` |

- **TLS record-layer traces.** A TLS trace's `Traces:` line names the cleartext fields each claim relies on, its `Method:` line pins the TLS version, and every expectation uses only fields visible without decryption: TCP metadata, TLS record-header fields such as `tls.record.content_type`, or handshake-message fields for messages sent before encryption under that version (`references/safety.md` rule 5). Payload-dependent detection over TLS stays BLOCKED; ask for the cleartext variant.
- **Rule thresholds.** When the consumer named a rule, read its condition (`Traces:` line, or the rule itself when you have it) and check it from both sides:
  - an attack trace exceeds the threshold inside the rule's own window, e.g. `{"filter": "<the rule's event>", "window": 5, "min": 21}` for ">20 in 5 s";
  - the mission's own benign or control trace (`benign.pcap` and its variants, from the same server) stays under every condition the rule tests, with the same filter and window and `"max": <threshold>`. The absence of the attack marker is not enough: a benign trace that meets the rule's condition is an attack trace for that rule. The shared benign scenario traces are not bound by this: they prove a benign behaviour and may cross a third-party rule's threshold ([Benign scenario library](#benign-scenario-library)).
  - If the rule's logic would match a benign trace whatever the traffic (a check on a field normal traffic always has), keep the trace, write `max` for what the trace really is, and report the rule's limit under Uncertainty.
- Check that a filter compiles and selects what you mean before relying on it (`$` followed by `{` starts a tshark macro: match `jndi:` instead of `${jndi:`; presence-flag fields such as `tcp.options.sack_perm` never equal 1, so test them bare; a filter like `ip.dst != ip.src` matches every frame): an expectation that matches nothing proves nothing (`max: 0` on a misspelt field always passes). Unknown keys fail the check.
- Check that a dissector and its fields exist before using them: `docker run --rm --network none cyberlab/tools:local tshark -G protocols | grep -i <proto>` (or `-G fields`). Reading the field list touches no trace.
- When the protocol has no tshark dissector, filter on the transport: `tcp.port == 2208 && tcp.len > 0`, or `tcp.payload contains "<marker>"`.
- **Fidelity (reimplementation labs).** An expectation written from what the generator sends verifies a wrong reimplementation green: US26 batch 3's FakeTLS lab zero-filled the ServerHello random, session id and key_share that the tool's `server.go` fills with `rand.Read`, and a rule was written on the zeros (montimage-projects/security-rule-generator#91; the trace was rebuilt twice). A lab whose generator reimplements a tool (or emulates part of one, like `metasploit-stage-4x`'s handler) therefore declares `"reimplementation": {"tool", "source", "traces": [...]}` in `expect.json`, and every wire marker those traces claim (a constant byte, a length, a header value, a URI, a "random" field) gets an entry under `"fidelity": {"<trace>": [...]}` with the field, the check, and the source it comes from: `source_url` pinned to a commit (never a branch or a tag) and `source_lines`. `cyberlab verify` fails a reimplementation trace without entries and an entry without a pinned citation, and evaluates each entry with tshark (`scripts/verify.py` lists the checks: `equals`, `length`, `length_min`, `matches_regex`, `not_all_zero`, `not_constant_across_runs`, `present`, `absent`). Write `expected` from the cited source at that commit, never from the generator's output or from memory. A field the source fills at random is checked for randomness, never for a value: `not_all_zero` always, and `not_constant_across_runs` (two runs of the mode, or two values in one trace, differ) only when the source seeds its generator per run. Read how it is seeded first: FakeTLS's client seeds `rand()` with `time(0)`, while its server calls Go's `math/rand` without a seed, so whether two runs differ depends on the Go toolchain; that field gets `not_all_zero` only. A real-tool lab may carry `fidelity` entries too (`msf-live-session`), without the `reimplementation` declaration.

  ```json
  "reimplementation": {"tool": "raykaryshyn/FakeTLS", "source": "https://github.com/raykaryshyn/FakeTLS/tree/a8895ce19251b648d2e215c9b960f34e03f7be2a", "traces": ["attack.pcap"]},
  "fidelity": {"attack.pcap": [
    {"field": "tls.handshake.random", "filter": "tls.handshake.type == 2", "check": "not_all_zero",
     "source_url": "https://github.com/raykaryshyn/FakeTLS/blob/a8895ce19251b648d2e215c9b960f34e03f7be2a/server.go",
     "source_lines": "59-60", "claim": "ServerHello random: rand.Read(ab)"}]}
  ```

## Mechanism

Write `<lab>/mechanism.md` in Step 4, and correct it in Step 6 against what each trace really holds. Every trace document (`out/<trace>.md`) shows it under **Mechanism**, so a reader learns what the attack is without leaving the trace. Each template ships one to adapt. Show before telling: a diagram carries the exchange, the text adds only what the diagram cannot (why it works, what a detector keys on). `cyberlab doc` prints a `WARN doc` line when the file, a trace's section, a diagram or the references are missing.

````markdown
# Mechanism: <attack or protocol name, with its CVE if it has one>

**Who is who:** the attacker (or client) is <the lab's `generator` service | an address, crafted traces>, <what it runs>; the victim (or server) is <the `victim` service | an address>, <what it runs>; <any other host and its part>. <Lab: "Docker gives them new addresses on every run: each trace's document opens with them." Fake-WAN lab: "the generator holds <stand-in>, standing in for IoC <address>.">

```mermaid
sequenceDiagram
  <the attack or protocol exchange between the roles above: requests, replies, loops with their counts, notes on timing>
```

<How it works: what the attacker sends, which protocol rule or weakness it abuses, and what that leads to.
What a detector keys on: the messages, fields, counts or timing that set it apart from normal traffic; for a rule the caller named, what that rule matches (read its source when you have it) and its thresholds.
How this lab produces it: the method of the brief's `Method:` line (which documented steps the generator follows), server, client, any change from the documented attack (e.g. cleartext instead of TLS).>

## <trace>.pcap
Roles: <role> = <lab service or address>, ...   (only when needed: see below)

```mermaid
sequenceDiagram
  <what this trace holds: the variant, with the counts and pacing it was captured with>
```

<what the diagram cannot show: the rule(s) it targets and the expected verdict (fires / stays silent); for a benign trace, why it must not trigger the rule; whether it is a real capture or synthetic>

## References
- [<title>](<url>) — <what this source supports>
````

- **Who is who comes first**, before any explanation: the reader learns which party is the attacker and which the victim before the details. The trace document then opens with the same parties and their actual addresses, MACs and frame counts, in its own *Who is who* section.
- **Never write a lab trace's IP address into `mechanism.md`**: Docker assigns addresses on each run, so the text would go stale. `cyberlab run` records them; the trace document shows them. The one exception is a fake-WAN stand-in pinned in `docker-compose.yml` (with the IoC it stands for): it does not change between runs.
- **`Roles:` line**, the first line of a trace section, names who is who where the trace document cannot know it: a `--script` crafted trace (`Roles: attacker = 10.9.0.7, victim = 10.9.0.2, zombie = 10.9.0.5`), or a lab host other than `generator` and `victim`. Targets are lab service names or addresses as they appear in the trace (IPv4, IPv6, MAC). A MAC whose host also sends IP frames names that host's address, unless the MAC sends from several addresses or another MAC sends from the same one (ARP spoofing, forwarding): `doc` then warns, and the host is named by its IP address. Lab captures need none: the generator is the attacker in attack traces and the client otherwise, the victim service the victim or server. `doc` warns when roles had to be inferred, or a `Roles:` target is not in the trace.
- A protocol capture describes the protocol instead: its messages and fields, and the cases the trace covers. Its parties are client and server.
- One `## <trace>.pcap` section per trace, each with its own diagram. A continued lab adds sections and leaves the others unchanged.
- References: link the primary sources first. That means the standard (RFC or 3GPP spec), then **every entry of the brief's `Standards:` line** at its official page (NVD CVE page, CWE, CAPEC, MITRE ATT&CK: `references/standards.md` → *The catalogues*; `cyberlab doc` warns about an entry `## References` does not cite), then the advisory or write-up the `Method:` line follows. For a detection rule, add the rule's own documentation if the caller gave it.
- Cite only what you know is real. When web access exists, open each link and check its content, not only its status. A 200 response can be a bot-check or home page, and PDFs have no title:
  - HTML page: its title or text names what you cite;
  - PDF or plain-text file: the fact you cite is in it;
  - NVD CVE page (`https://nvd.nist.gov/vuln/detail/CVE-…`): curl gets a bot page, so check the CVE with `https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-…` and link the detail page;
  - a rule or source file in a repository: link it only on a public branch where it exists.

  Drop a link that fails these checks. Without web access, put `(link not checked)` after each link. Never invent a URL, a CVE number or a technique ID. When there is no public source, write `No public reference found.` under `## References`.
- Describe the mechanism, not a working exploit. Give the bytes and behaviour a detector needs, and nothing more (`references/safety.md`).

## Mermaid diagrams

Every document a mission produces explains with diagrams first. `mechanism.md` carries the ones you write; `cyberlab doc` draws the rest into each `out/<trace>.md` from the trace itself: who is who (a flowchart of every address and the frames between them), the exchange (a sequence diagram of the first frames), traffic over time and the protocol mix.

- **Kinds:** `sequenceDiagram` for an exchange (the default for a mechanism), `flowchart LR` for a topology or a decision. Other kinds render in fewer viewers.
- **Participants by role**, matching *Who is who*: `participant A as Attacker (generator)`, `participant V as Victim (ProFTPD)`. Never an IP address of a lab trace.
- **Counts and timing in the diagram:** `loop 8 guesses, each on its own TCP connection`, `Note over A,V: one attempt every 20 s`, `alt port closed … else port open … end`. They must match what the trace holds (Step 6).
- **Small:** about 15 messages at most; group repetition in a `loop`.
- **Syntax that breaks rendering** (each one checked with mermaid-cli): a `;` in a sequence message ends the statement, so rephrase or write `#59;`; every `loop`, `alt`, `opt`, `par`, `critical`, `break`, `rect` needs its own `end` line, and a stray `end` line breaks the diagram; a flowchart label with parentheses needs quotes, `a["text (note)"]`. `doc` warns on these, but its check is no parser: keep to plain words.
- **No payloads:** name the marker (`Log4Shell lookup in User-Agent`), never paste an exploit string (`references/safety.md`).
- **Viewers without Mermaid** (a terminal, a plain editor) show the diagram source. Keep the facts a reader needs (counts, verdicts, who is who) in the text and tables too, and never only in a diagram. The hand-off report is plain text: it names the documents that hold the diagrams.

## Mission shapes

| Shape | Traces | Default expectations |
|---|---|---|
| **Attack pair** (detection rule) | `attack.pcap`, `benign.pcap` from the same server, plus the default benign set from the shared benign scenario library | attack: the attack messages with a minimum count (and `window` above the rule's threshold), both endpoints; benign: the protocol present with both endpoints, the attack marker `max: 0`, and the rule's event under its threshold in the same `window`; the default benign set keeps the library's own expectations |
| **Baseline then deviation** (learn-then-detect rule) | `attack.pcap` (or the deviation's name) and a benign twin from the same hosts | both: positive baseline evidence in the first T seconds; deviation: `max: 0` with `frame.time_relative < T` and `min` ≥ 1 with `frame.time_relative >= T`; benign twin: baseline present after T and deviation `max: 0` for the whole trace |
| **Protocol capture** (parser/plugin) | `capture.pcap` | the protocol's payload frames under its parent, `endpoints: 2` (both directions), each message type the consumer named, `max_frames` 10000 |
| **Variant set** (one attack, several encodings) | `attack.pcap` holding every variant, `benign.pcap` | one expectation per variant marker |
| **Growing set** (a reused lab) | the traces above plus one per later request: `attack-<variant>.pcap`, `benign-<profile>.pcap`, `capture-<case>.pcap` | each new trace gets its own entry; existing entries stay as they are |
| **Benign scenario library (shared)** (false-positive evidence for any attack mission) | one trace per scenario from the `benign-noise` template: `win-keepalive.pcap`, `tls-retry-reset.pcap`, `browser-cdn-burst.pcap`, `dns.pcap`, `rdp.pcap`, `smb.pcap`, `internet-scan.pcap`, `tls-retry-reset-nat.pcap` | each trace proves its benign behaviour (the scenario's messages with a minimum count, the server's replies, a subnet guard), never that a rule stays under its threshold |
| **NAT topology** (sources behind a NAT gateway or firewall) | the `nat-gateway` template: `attack.pcap` (attackers and benign users behind one NAT), `benign.pcap`, `attack-one-to-one.pcap` (one inside address per source), `attack-scan.pcap` (a scan of `INSIDE_HOSTS` inside hosts) | the inside view: a single inside source (`distinct: ip.src` `max: 1`) or one per source in the one-to-one twin, the translated addresses by filter, and a guard `max: 0` for any outside address |
| **Multi-source topology** (many sources, per-source rate) | `attack.pcap` with N pinned source services, `benign.pcap` single-source | attack: `per: ip.src` with `min` K and `endpoints: N`, a `distinct: ip.src` `min: N` guard, and a subnet guard `max: 0` for any ip.src outside the lab subnet; benign: a single-source positive and `distinct: ip.src` at most 1 |

A variant set fits one trace when the consumer wants all variants at once; split them into one trace per variant when the consumer tests them separately.

For **multi-source topology**, add N source services (`attacker-1` … `attacker-N`) alongside the single gating `generator` the run waits on, each pinned to a distinct address in the lab subnet (size the subnet for N hosts: a `/27` holds 30). Set the per-source rate and jitter through env (`ATTACK_RATE`, `JITTER`, `ATTACK_SECONDS`), so each source opens K = `ATTACK_RATE`×`ATTACK_SECONDS` connections with jitter applied only to the inter-arrival spacing and never to K, and `ATTACKERS` caps how many sources send so the count is a runtime knob. The `generator` coordinates the sources — waiting for every one via done-files on a shared volume — and opens no traffic itself, so the run still gates on one service while the flood comes from N sources. The provenance records the topology (source count and addresses) and the measured per-source rate read back from the pcap. Real per-source rates from a public dataset are design targets only; never tune a threshold on an evaluation capture, and report any re-run against one as post-hoc.

For **NAT topology**, use it when the consumer's dataset was captured behind a NAT gateway or firewall (one inside address stands for many outside clients, as `172.16.0.1` does in CIC-IDS2017). The `Stand-ins:` line records each source's original (outside) and translated (inside) address; the trace document's *Address translation* table shows both, and the consumer should expect one source address for the attacker and the benign users. Give per-source rules the one-to-one twin as the comparison, and a scan rule the `attack-scan` trace sized by `INSIDE_HOSTS`.

For **baseline then deviation**, state the learning-window length T on each `Traces:` line and check that exact boundary in `expect.json` with `frame.time_relative`: positive baseline evidence before T, the deviation absent before T and present after it, and a benign twin whose baseline continues after T without the deviation. When the deviation is a rate, use the same `window` width on both sides of the pair so the rate comparison is meaningful.

## Benign scenario library

Tidy benign traces let a rule look silent in the lab and then false-alarm on real traffic (montimage-projects/security-rule-generator#91: TCP keep-alives on idle web connections, HTTPS retries answered by resets, internet RDP and SMB scanning). The `benign-noise` template holds the noise real networks carry, one mode per scenario, and every attack mission attaches it as its **default benign set**.

- **One shared lab, reused.** The benign scenario library is its own mission: run `cyberlab new <dir> --from benign-noise` once, then `cyberlab run <dir> <mode>` for each of its twelve modes. Attack missions reference its traces by path (`<dir>/out/<scenario>.pcap`, with its `.provenance.json` and the lab's `out/verify.json`); they are never copied into the attack lab, which keeps one task per lab. Reuse the lab while its traces still verify; regenerate a trace only when the template changes.
- **The mission's own benign trace stays.** `benign.pcap` from the attack lab's server is still required and still meets the *Rule thresholds* rule above. The scenario traces are extra benign evidence across protocols.
- **Attached, by default.** Every scenario not excluded for the rule's attack class (table below) is passed to the consumer as an extra benign trace (`test_rule.sh --benign`), and the rule must raise 0 alerts on it: the point of the library is rules that stay silent on this traffic.
- **Excluded, reported only.** A scenario whose traffic is the rule's own signal cannot gate it (a port-scan rule must fire on scan noise). Pass an excluded scenario as a reported, non-gating trace (for example `test_rule.sh --extra` where the consumer's script has it) and name it in the hand-off under Uncertainty.

| Scenario | Exclude it for rules on | Rule classes it stresses |
|---|---|---|
| `win-keepalive` | HTTP keep-alive or slow-HTTP behaviour (slowloris-style idle connections) | — |
| `tls-retry-reset` | reset bursts: port scans (T1046) and RST-based DoS | — |
| `browser-cdn-burst` | HTTP floods and connection-rate limits on web servers | — |
| `dns` | DNS | — |
| `rdp` | RDP | — |
| `smb` | SMB | — |
| `internet-scan` | port and network scans (T1046) | — |
| `tls-retry-reset-nat` | reset bursts: port scans (T1046) and RST-based DoS | — |
| `dns-cdn` | none: it gates DNS rules too, as the look-alike a DNS heuristic must survive | `dns-heuristic` |
| `rdp-tls` | RDP rules whose signal is any RDP session | `tls-heuristic` |
| `tls-nosni` | none | `tls-heuristic` |
| `http-exe-download` | none | `file-download-policy` |

**Rule-class tags.** The last column names the rule classes a scenario measures a base rate for (issue #77): `dns-heuristic` (answer-shape DNS rules such as fast flux or DGA heuristics), `tls-heuristic` (handshake-shape TLS rules: missing SNI, certificate fields) and `file-download-policy` (rules that flag a file type crossing the wire). A tagged scenario is attached as gating like any other, except to a rule of its own class whose header line reads `Strength: policy` or `Strength: presence-only`: such a rule is meant to alert on that traffic (an executable-download policy rule on an executable download), so the scenario is passed as reported, non-gating, and its alert count is the rule's base rate, named under Uncertainty. A `Strength: heuristic`, `threshold` or `signature` rule of that class must stay silent on it. The four tagged scenarios reproduce false positives US26 batch 3 measured on the evaluation set after every lab gate had passed; their parameters come from public sources (the template's `mechanism.md`), and their replay is post-hoc.

Every scenario default comes from an OS, browser or protocol source cited in the template's `mechanism.md`; none is tuned on the US26/CIC-IDS2018 evaluation captures, and any re-run of the #91 rules over these traces is reported as post-hoc. The template pins its addresses (`198.51.100.160/28` as HOME_NET, the internet sources and the home router's outside address `.180` in `198.51.100.176/28`, the home LAN behind it in `198.51.100.224/28`): a consumer whose rule uses `HOME_NET`/`EXTERNAL_NET` sets `HOME_NET` to `198.51.100.160/28` when replaying them. Run one `benign-noise` lab at a time: its subnet is fixed.

## Capture profiles

A rule that passes on lab traces can still fail on the evaluation dataset for reasons that have nothing to do with its logic: offloaded TCP/UDP checksums, the pcapng format, frames cut to a snap length, nanosecond timestamps. When the consumer is a detection-rule skill, run `cyberlab profile <lab> --set rule-test` after the traces verify. It derives each trace under `checksum-bad` and `pcapng` into `out/profiles/<profile>/`, and the consumer runs its rule on those traces too. Add `snaplen-200` (reported, not gating) when the dataset cuts frames. `references/capture-profiles.md` lists the profiles, the flag each engine needs (Snort `-k none`, Suricata `-k none`, Zeek `-C`) and the `test_rule.sh` contract. Profiles are validated on lab traffic only, never tuned on the evaluation captures.

## Live-payload missions

Almost every mission follows rules 1–5 (`references/safety.md`): the generator sends detection
strings, never a working payload. A few missions need the **real post-exploitation session** an
emulator cannot produce (a live Meterpreter TLV session, shell I/O): those use **live-payload mode**,
a reviewed exception described in `references/safety.md` → *Live-payload mode*. It is off by default
and never chosen implicitly.

- Use it only when the consumer needs real session/shell traffic and says so, and only after
  reviewing the threat model and isolation checklist in `references/safety.md`.
- The mission opts in explicitly: the brief's `Generator:` line reads `lab (live payload)` with the
  reason, the lab directory holds a `LIVE-PAYLOAD` file, and the services carry the hardening
  checklist. The run is `cyberlab run <lab> <mode> --live-payload`; both the file and the flag are
  required, so the default never runs the payload.
- The captures **stay on the lab host**: the hand-off names `out/REMOTE-ONLY.txt` (the capture
  hashes) and the trace documents, never the pcaps. The provenance records `"live_payload": true`.
- Prefer the `msf-live-session` template.

## Examples

**A rule generator needs evidence for an FTP brute-force rule.** The caller states: FTP, failed logins in a time window, the rule must stay silent on a normal login.

- Mission: "Produce an attack/benign pair of FTP logins against a real FTP server: ≥5 failed logins in the attack, one successful login in the benign". Scope: "FTP brute force against a real FTP server, for an mmt-security rule".
- Standards: CWE-307, CAPEC-49 and ATT&CK T1110.001, each checked at its source; no CVE, since brute force is a generic technique. Method: CAPEC-49's execution flow with common passwords (`references/standards.md` → *Examples*).
- Generator: lab (a time window needs real server delays).
- Template: `ftp-bruteforce`; expectations as in the JSON above.
- A week later the caller wants a slow brute force (one attempt every 20 s) to test the rule's window. Same scope → same lab: add `attack-slow.pcap` to the brief, an `attack-slow` mode to the generator, its expectations, and a `## Log` line; `attack.pcap` and `benign.pcap` stay untouched.
- The caller then asks for an SSH brute force. Different protocol → a new mission and lab.

**A protocol-plugin generator needs a capture of OCI-P on TCP 2208.** The caller states: the parent selector, the message types to exercise, that no public capture exists.

- Mission: "Produce one capture of OCI-P requests and responses under `tcp:port=2208`". Standards: `none — protocol capture, not an attack`; Method: the message formats the caller supplied.
- Generator: crafted if no server implementation can be run (synthetic, said in the report), otherwise a lab with the implementation.
- Expectations: `tcp.port == 2208 && tcp.len > 0` with `endpoints: 2`, plus `tcp.payload contains "<command name>"` for each message type the caller listed.
