# POST-HOC re-test — not used to set any parameter

The rules of montimage-projects/security-rule-generator#91 replayed over the seven traces of the cyberlab `benign-noise` template (#53), to check AC3 of #53: does each scenario reproduce the false-positive pattern #91 described?

This is a post-hoc check. It ran after the traces were captured (traces 14:09–14:12 UTC, replay 14:17–14:20 UTC on 2026-12-03). No template knob, script, expectation or rule was changed after seeing these results, and none will be changed because of them: the knob defaults stay the cited OS, browser and protocol values in `skills/cyberlab/assets/labs/benign-noise/mechanism.md`. No US26 or CIC-IDS2018 capture was read or replayed here.

## Result

Only the rules in #91's `evidence/replay/` were replayed (Snort 3 and Suricata 7, as #91 ran them). ET Open is outside AC3 and was not replayed, so the ET SIDs that #91 saw on RDP and SMB (2001330, 2012709, 2102465, 2102466) are not measured. The counts come from `results.tsv`, the output of `run.sh`.

Every mapped (scenario, SID) pair from mechanism.md's *Patterns from #91* table has a row. No other #91 SID fired on any trace: the 20 Snort and 14 Suricata rules gave 0 alerts on every row not listed here.

| Scenario | Engine | SID | Alerts | Verdict |
|---|---|---|---:|---|
| win-keepalive | Snort 3.7.3.0 | 1091053 | 1 | reproduced |
| tls-retry-reset | Snort 3.7.3.0 | 1091001 | 0 | not reproduced |
| tls-retry-reset | Suricata 7.0.17 | 1092002 | 0 | not reproduced |
| internet-scan | Snort 3.7.3.0 | 1091001 | 0 | not reproduced |
| internet-scan | Suricata 7.0.17 | 1092002 | 0 | not reproduced |
| rdp | both | any #91 rule | 0 | not applicable: no #91 rule maps to it (ET only) |
| smb | both | any #91 rule | 0 | not applicable: no #91 rule maps to it (ET only) |
| browser-cdn-burst | both | any #91 rule | 0 | no SID mapped; silent |
| dns | both | any #91 rule | 0 | no SID mapped; silent |

**AC3 holds for 1 of the 3 scenarios that have a mapped #91 rule.** With the cited defaults:

- **win-keepalive reproduces Snort 1091053.** The six pooled connections send their one-byte 0x00 keep-alives within 1 ms of each other at t = 45.002 s. The rule (`flow:to_server,established,no_stream; dsize:>0`, neither TLS nor an HTTP method) matches each one, and `detection_filter:track by_src, count 5, seconds 10` alerts on the sixth: the single alert is on the last probe, source port 37886.
- **tls-retry-reset does not reproduce 1091001 or 1092002.** The wire pattern is the one #91 described: 18 RST/ACK with sequence number 0 from the closed :443 to the workstation. They arrive as three bursts of 6, at t ≈ 0, 3 and 6 s, so no 3 s window holds more than 6 and no 5 s window more than 12. Snort 1091001 needs more than 30 in 3 s per destination and Suricata 1092002 20 in 5 s; the whole trace holds 18.
- **internet-scan does not reproduce 1091001 or 1092002.** Its 3 resets (from closed port 23) go to 3 different scanners, so each destination, which both rules track, sees 1.
- **rdp and smb:** #91's own rules have no rule for these patterns; the noise #91 reports there came from ET Open, which is outside this check.

## Traces and provenance

The traces are committed in `traces/` (about 60 KB in total) with the runner's `verify.json` (every expectation passed) and one `<trace>.provenance.json` each.

| Trace | sha256 |
|---|---|
| `browser-cdn-burst.pcap` | `634187332cfd1eea3e279fe8bab8d6df7eda99be63e2f3b8e13afe507c69a1ba` |
| `dns.pcap` | `a2850b79ff377825596b52adf4d752feb84d551d8c0fb6dcf0c2ab378017d5f0` |
| `internet-scan.pcap` | `8d563eef5fe1dc18f31e73aa1a196ff9635397f2087fbf8a20b20c218fe4426e` |
| `rdp.pcap` | `eaf83a699c2ea48d9453ffd154e6ecf094fa5e19dca9d8d42cc6eca8c0af625a` |
| `smb.pcap` | `6435d23028783b925ef2635605a8a678314840e5db9466ec1407f695ce1ad739` |
| `tls-retry-reset.pcap` | `fd9cc2760df04ef4bae395c70c0ee2a4f2a2b34f38b2f8f858fee28981ee44ae` |
| `win-keepalive.pcap` | `5ed7d5fdd45b585fc42110588f7ae0f48129411f3aa76fe28fb21ae93d143059` |

- Produced by `cyberlab run` (cyberlab 1.6.0) from the `benign-noise` template at cyberlab commit `af5475830a1e14d1dbe074f7cf9e1aae20cf0522`; no input of the traces has changed since (`benign_noise.py`, `docker-compose.yml`, `nginx.conf`, `expect.json`); the only later template edit is the sentence in `mechanism.md` that points to this report. The provenance input hashes of `benign_noise.py` and `nginx.conf` equal the template files. `docker-compose.yml` differs only in the compose project `name:` line, which `cyberlab new` sets to `cyberlab-<lab>` (here `cyberlab-benign-noise-lab`), so its recorded hash differs.
- Knob values in the provenance files are the template defaults: `KEEPALIVE_SECONDS=45`, `POOL_CONNECTIONS=6`, `PAGE_REQUESTS=71`, `SYN_RETRIES=2`, `SYN_RETRY_SECONDS=3`, `SCAN_PORTS=23,445,3389`.
- Regenerate: `cyberlab new <dir> --from benign-noise`, then `cyberlab run <dir> <mode>` for each mode (`skills/cyberlab/references/lab-authoring.md`, *Attaching benign scenarios*). New captures have new sequence numbers and timestamps, so their sha256 differ.

## Engines and rules

Same recipe as #91 (`examples/2026-12-02-attack-us26/evidence/scripts/run_one.sh`, rulesets `snort` and `suricata`):

| Engine | Image | How it is built |
|---|---|---|
| Snort 3.7.3.0 | `snort-rule-generator/snort:3.7.3.0` (id `60b994ef5bf0`, linux/arm64) | `skills/snort-rule-generator/scripts/snort.sh` builds it from `skills/snort-rule-generator/assets/snort.Dockerfile` (alpine:3.22 by digest, snort 3.7.3.0-r0, daq 3.0.19-r0); the image label holds that Dockerfile's sha256 `2889bb28e5c5ee791536d5c285cd3e6335f6163e64f4d317396bd2cad28f2add`. Stock `snort.lua` (`HOME_NET = 'any'`, stock `HTTP_PORTS`, which includes 80). |
| Suricata 7.0.17 | `jasonish/suricata:7.0.17@sha256:6f915ca62512c9859e888648765515b73b209dfa8a03a65edf1607f17e11fa51` (linux/arm64) | Pulled by digest by `skills/suricata-rule-generator/scripts/suricata.sh`; `HOME_NET=any EXTERNAL_NET=any`, `packet-alert-max=64`. |

Rules, read-only, from security-rule-generator commit `f5d3212` (PR #104), `examples/2026-12-02-attack-us26/evidence/replay/`:

| File | Rules | sha256 |
|---|---:|---|
| `snort.rules` | 20 | `80ea7dd2ed2bac511a27e1853684887eb598e16bedf554e113e5a5a2bcbd0df1` |
| `suricata.rules` | 14 | `031f1c57c1f5ae2ba27dab05bdae0119bcacbd8cb49926721ba4ed93866d2c51` |

The wrapper scripts, the Snort Dockerfile and these rule files are identical between that commit and the checkout used (`git diff f5d3212` is empty for them).

### Deviations from #91

- Host: Docker Desktop on arm64 (macOS) instead of #91's Linux replay host. Same Dockerfile (by sha256 label) and the same Suricata digest, built and run for arm64.
- Snort runs without `-y -U`, which #91 added only so alert timestamps carry the year in UTC for flow scoring; nothing here is scored by time.
- No HOME_NET deviation: none of the replayed rules uses `$HOME_NET` or `$EXTERNAL_NET`, and both engines kept #91's `any`. The template's suggested `HOME_NET=198.51.100.160/28` would change no rule here. Three Snort rules use `$HTTP_PORTS` (1091050, 1091051, 1091053), with the stock value, as in #91.
- Not replayed: ET Open (outside AC3), #91's MMT ruleset (`mmt-rules/*.xml`; not in `evidence/replay/` and no mapped row), and Snort 2.9.20, which #91 used only for the ET baselines.

## Reproduce

```bash
# needs Docker; engines run in containers only
examples/2026-12-03-benign-noise-posthoc/run.sh <security-rule-generator checkout at f5d3212 or later> /tmp/posthoc-out \
  > examples/2026-12-03-benign-noise-posthoc/results.tsv
```

`run.sh` checks the trace hashes, prints the rule hashes and engine versions on stderr, replays both rule files over each trace (`snort.sh replay`, `suricata.sh replay`) and writes one line per (engine, trace, gid:sid) with its alert count, or `-` and 0 when a trace raised no alert.
