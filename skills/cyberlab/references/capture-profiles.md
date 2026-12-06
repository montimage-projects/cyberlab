# Capture profiles

Read this when a mission's traces feed a detection rule that will be evaluated on a benchmark dataset, or when a consumer asks for traces "as the dataset captured them". `cyberlab profile` rewrites a verified lab trace the way a benchmark capture differs from a lab capture, so the consumer can run its rule under that condition before the evaluation.

Why: a lab capture has right checksums, full frames, microsecond timestamps and the classic pcap format. Benchmark captures often do not, and engines react to that before any rule runs. In montimage-projects/security-rule-generator#91, Snort 2 skipped CIC-IDS2018 packets until it ran with `-k none`, because the capturing host offloaded its TCP/UDP checksums to the NIC; that dataset also ships as pcapng. Kitsune frames are cut to 200 bytes (montimage-projects/security-rule-generator#101).

## Profiles

| Profile | What it changes | The benchmark condition |
|---|---|---|
| `checksum-bad` | Every whole, unfragmented TCP and UDP segment over IPv4 or IPv6 gets a wrong, non-zero checksum (never 0, which in UDP means "no checksum"). IPv4 header checksums, payloads, lengths and timing stay as they were. A frame the capture already cut keeps its checksum, since it cannot be computed. | A capture taken on a host with TX checksum offload: the NIC fills in the checksum after the capture point. |
| `pcapng` | The file format: one SHB, one IDB (link type, snap length) and one EPB per frame. Frames and timestamps are unchanged. | Datasets published as pcapng (CIC-IDS2018). |
| `snaplen-N` | Each frame is cut to N bytes (1..262144). Its original length stays in the record, and the file's snap length is N. | Captures that keep only the start of each frame. `snaplen-200` matches the 200-byte frames of montimage-projects/security-rule-generator#101; that issue owns the snaplen evaluation. |
| `ts-ns` | Nanosecond timestamp resolution: pcap magic `a1b23c4d`, or `if_tsresol` 9 in pcapng. The values are the source's microseconds times 1000, so only the format changes, not the timing. | Captures written with nanosecond timestamps. |

Join profiles with `+` to combine them: `checksum-bad+pcapng` is a pcapng file with offloaded checksums, and `snaplen-200+pcapng` is a pcapng file of 200-byte frames. Each combination is written once, in its own directory.

**The `rule-test` set** is `checksum-bad`, then `pcapng`. These are the two profiles every rule should be run under before an evaluation, because neither one changes what a rule can see. `snaplen-N` is not in the set: cutting frames removes payload bytes, so a content rule is expected to miss on it. Run it only when the evaluation dataset is cut (`snaplen-200` for Kitsune).

## Running it

```bash
$S/cyberlab profile <lab> --set rule-test                  # every expect.json trace in out/, both profiles
$S/cyberlab profile <lab> checksum-bad+pcapng attack.pcap  # one combination, one trace
$S/cyberlab profile <lab> snaplen-200 attack.pcap benign.pcap
$S/cyberlab profile --list
```

- Source: `out/<trace>.pcap`. A trace is profiled only when the sha256 in its `out/<trace>.provenance.json` matches the file and every check of it in `out/verify.json` passed. Run `verify` first; regenerate a trace that changed.
- Output: `out/profiles/<profile>/<trace>.pcap` (or `.pcapng`) and `out/profiles/<profile>/<trace>.profile.json`. The record holds the source trace with its sha256, origin and verify result, the profile, what changed (`tcp`/`udp` checksums rewritten, frames `truncated`), the output's sha256, and the cross-checks. The same source gives the same bytes on any host.
- Checks: in the tools image, `capinfos` must read back the same number of frames, and for `checksum-bad` `tshark -o tcp.check_checksum:TRUE -o udp.check_checksum:TRUE` must flag exactly the rewritten frames that are still whole. Each check prints `PASS` or `FAIL`, then `RESULT PASS capture profiles`. A trace with no TCP or UDP segment at all (an ARP-only `nmap -sn` sweep, ICMP only) prints `SKIP checksum-bad <trace>: no TCP/UDP to rewrite`: the profile does not apply, nothing is written for it, and the result still passes (a trace whose TCP/UDP frames were all cut by the capture still fails).
- The original traces, `expect.json`, `verify` and the trace documents do not change. `verify` does not check profiled traces: profiles break the checksums, and cut frames on purpose. Their evidence is the `.profile.json` record.

## Per engine

Run the rule on the unprofiled trace and on each profile, and compare the verdicts. Run each engine both with its default checksum mode and with checksum checks off. The default run shows what the evaluation will see; the run with checks off shows whether checksums alone explain a difference.

| Engine | `checksum-bad` | `pcapng` | `snaplen-N` | `ts-ns` |
|---|---|---|---|---|
| Snort 2 | Checks all checksums by default and skips the packets that fail them. Turn checks off with `-k none`, or `config checksum_mode: none` in snort.conf (modes `all`, `noip`, `notcp`, `noudp`, `noicmp`, `none`). | Read through the DAQ's libpcap; libpcap 1.1 or later reads pcapng. | Content beyond N bytes is gone. Expect decoder alerts for truncated packets and misses for content rules. | Needs libpcap 1.5 or later. |
| Snort 3 | `-k none` (same modes as Snort 2). | DAQ `pcap` module (libpcap). | As Snort 2. | As Snort 2. |
| Suricata | `-k none` turns checksum checks off and `-k all` forces them. In pcap-file mode the default `checksum-checks: auto` guesses offload from the share of bad checksums, so a short trace may be judged differently from the full dataset. Use `-k all` to see the strict behaviour. | Read through libpcap (`-r`). | Decoder events for truncated packets; content beyond N is gone. | Read through libpcap. |
| Zeek | `-C` (`--no-checksums`) ignores checksums. Without it, Zeek reports bad checksums as weirds (`bad_TCP_checksum`, `bad_UDP_checksum`) and skips those packets in analysis. | Read through libpcap (`-r`). | Analyzers see only the first N bytes. | Read through libpcap. |
| mmt-probe / mmt-security | No checksum switch is documented here. Run the `checksum-bad` profile and compare its verdict with the original before relying on either. | Read through libpcap. | As above. | As above. |

The flags come from each engine's own documentation: Snort's README.decode (`checksum_mode`) and `snort -?`, Suricata's command-line options (`-k`) and `pcap-file.checksum-checks`, and Zeek's `zeek --help` (`-C`). Check the flag against the engine version you run.

## For a consumer (test_rule.sh)

The rule generators in montimage-projects/security-rule-generator test a rule with `test_rule.sh` on an attack and a benign trace. To run a rule under the profiles:

1. `$S/cyberlab profile <lab> --set rule-test`.
2. Run `test_rule.sh` once per profile, giving it `out/profiles/<profile>/<attack>.pcap|.pcapng` and `out/profiles/<profile>/<benign>.pcap|.pcapng` in place of the originals. Run each engine in its default checksum mode and again with the flag in the table above.
3. Expected: the same verdict as on the original traces. A rule that fires on the original but misses on `checksum-bad` in the default mode is what #91 saw, so record the flag the evaluation needs. A miss on `pcapng` points at the engine's reader, not the rule.
4. Treat `snaplen-N` as reported, not gating: only a rule whose match lies within the first N bytes is expected to fire.

Running these loops inside `test_rule.sh` belongs to the generator skills in that repository; cyberlab provides the traces and the commands above.

## Invariant

Profiles are validated on lab traffic or on another dataset, and they are never tuned on the US26 or CIC-IDS2018 evaluation captures. Their parameters are the conditions themselves (offload on or off, a format, a snap length), not values fitted to a capture. Any re-run of a rule over those evaluation captures is reported as post-hoc and is never used to set a profile or a threshold.
