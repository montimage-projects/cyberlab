# POST-HOC re-test — not used to set any parameter

The rules of montimage-projects/security-rule-generator#91 replayed over the seven traces of the cyberlab `benign-noise` template (#53), to check AC3 of #53: does each scenario reproduce the false-positive pattern #91 described? A [second post-hoc pass](#second-post-hoc-pass--a-variant-designed-after-the-first-replay) (#61) replays the same rules over these seven traces again plus one more, `tls-retry-reset-nat`, a variant designed after this first replay.

This is a post-hoc check. It ran after the traces were captured (traces 14:09–14:12 UTC, replay 14:17–14:20 UTC on 2026-12-03). No first-pass knob default, scenario, expectation or rule was changed after seeing these results, and none will be changed because of them: the knob defaults stay the cited OS, browser and protocol values in `skills/cyberlab/assets/labs/benign-noise/mechanism.md`. The one later addition is the second pass's new mode, disclosed below as designed after this replay. No US26 or CIC-IDS2018 capture was read or replayed here.

## Result (first pass, 2026-12-03)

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

## Second post-hoc pass — a variant designed after the first replay

**Post-hoc, like the first pass, and designed after it.** After the first replay above, issue #61 asked for variants that model separately documented sources, without raising any knob. `tls-retry-reset-nat` was designed on 2026-12-04 with the first-pass results in view: five tls-retry-reset workstations behind one home NAT router, starting at one instant. Its parameters, their sources and a prediction were committed (cyberlab commit `48be45e`) before the trace was captured (commit 08:03:19 UTC, capture 08:03:48 UTC). No parameter, script or expectation of the variant changed after the replay: `git diff 48be45e` is empty for `benign_noise.py`, `router.sh`, `router-image/` and `expect.json`, touches only comment lines in `docker-compose.yml`, and leaves the design section of `mechanism.md` byte-identical; later edits were comments and docs. One earlier capture of the variant, taken before a `Roles:` line in `mechanism.md` was corrected, was discarded without being replayed.

Replays, all with the same rules and engines: the variant alone at 08:04:45–08:04:51 UTC (its line was missing from `SHA256SUMS`, so `run.sh` did not check its hash), again at 08:06:39–08:06:43 UTC with every hash checked, and all eight traces at 08:13:30–08:13:48 UTC. All three gave the same variant rows. The eight-trace run is `results-pass2.tsv`: its seven first-pass rows equal `results.tsv` line for line, so the first-pass verdicts stand. The parameters and their sources are in `mechanism.md`, *Second-pass variant (designed after the first replay)*: 5 devices (the median home 2.4 GHz network, Grover et al., IMC 2013), the unchanged tls-retry-reset knobs per device, one shared address (RFC 3022 NAPT), and aligned starts, which are not a measured value but the alignment most favourable to a per-destination count. No first-pass trace was re-captured.

No internet-scan variant was built: with the cited scanner rates (masscan's default 100 packets/s, ZMap at gigabit line speed, 1.4 M packets/s), an internet-wide scan puts about 0.000001 and 0.016 probes on the lab's /28 in 3 s, far from the 21 or 31 resets per destination the rules need (`mechanism.md`, *No internet-scan variant*).

| Scenario | Engine | SID | Alerts | Verdict |
|---|---|---|---:|---|
| tls-retry-reset-nat | Snort 3.7.3.0 | 1091001 | 0 | not reproduced |
| tls-retry-reset-nat | Suricata 7.0.17 | 1092002 | 50 | reproduced |

The counts come from `results-pass2.tsv`, the output of `run.sh` with `TRACES` set to all eight traces; no other #91 SID fired on the variant, and the seven first-pass traces gave the first-pass counts again.

- **The wire pattern.** 90 RST/ACK with sequence number 0 from the closed :443 to one address, the router's 198.51.100.180, in three bursts of 30: t = 0.000–0.145 s, 3.0005–3.149 s and 6.0007–6.149 s, with the first reset of each burst in epoch seconds 1796371411, 1796371414 and 1796371417.
- **Suricata 1092002 fires: 50 alerts, as predicted.** `track by_dst, count 20, seconds 5`: the first burst crosses 20 (10 alerts), the second falls in the same 5 s window (30), and the third opens a new window and crosses 20 again (10).
- **Snort 1091001 stays silent (not predicted either way).** `track by_dst, count 30, seconds 3`. Snort 3.7.3.0 times a detection_filter window on whole-second packet timestamps ([`src/detection/detection_options.cc`](https://github.com/snort3/snort3/blob/3.7.3.0/src/detection/detection_options.cc) passes `p->pkth->ts.tv_sec`) and starts a new window once `dt >= seconds` ([`src/filters/sfthd.cc`](https://github.com/snort3/snort3/blob/3.7.3.0/src/filters/sfthd.cc)). The bursts fall in epoch seconds …411, …414 and …417, so each burst opens a new window holding exactly 30 resets, and none reaches 31. The Winsock retry gap is at least 3 s, so with 5 devices this holds wherever the bursts fall against second boundaries.
- **The other median does not change either verdict (arithmetic written after the replay, not a capture).** Grover et al. also give a median of 2 devices on the 5 GHz band; the variant takes the 2.4 GHz median of 5, which puts each burst at exactly Snort's count. With 2 devices the bursts hold 12. Suricata's 5 s window would hold the bursts at 0 and 3 s, 24 resets, and still alert, about 4 times. Snort would still see at most 12 per window and stay silent.
- **What this shows.** Benign retries from five devices that share one address can trip Suricata 1092002 when their retries coincide. Snort 1091001 stays silent even then. The trace is an upper bound: it does not measure how often real devices' retries line up, and with spread starts every window count can only drop.

## Third post-hoc pass — real-tool variants and the US26 batch-3 rules

**Post-hoc, and designed after the batch-3 measurements.** Issue #77 added four real-tool modes to `benign-noise` (`dns-cdn`, `rdp-tls`, `tls-nosni`, `http-exe-download`) after US26 batch 3 (montimage-projects/security-rule-generator#91) measured rules that passed every lab gate, these eight scenarios included, and then flagged benign traffic in the evaluation set: fast-flux DNS rules on resolver answers with several short-TTL A records, MMT 418 on RDP over TLS, and executable-download rules on installer downloads. Only those described behaviours were used; the parameters are public load-balancer documentation and the tools' own behaviour (`mechanism.md`, *Real-tool scenarios*), and no value was changed after this replay. The goal here is the opposite of the first two passes: the scenarios must reproduce the measured false positives, so a rule that fires on them would have been caught in the lab.

The traces were captured on 2026-12-06 (12:24–12:25 UTC, the provenance timestamps) on the DGX (Docker 29.2.1, linux/aarch64) with `cyberlab run` from this branch's template, and replayed at 12:31 UTC with `run.sh` and the batch-3 rules: `REPLAY=<batch-3 bundle>/evidence/replay TRACES="dns-cdn rdp-tls tls-nosni http-exe-download" run.sh <checkout>`. The output is `results-pass3.tsv`; the batch-3 files hold 38 Snort and 37 Suricata rules (`snort.rules` sha256 `e06ceb92d659a504bd75b7668faaab18936c2cd4172d333eda0e8e5668798ef0`, `suricata.rules` `e76f6f06e150eb19c671fc3f6a3723b7b294220ea044b32f015e3824c85c64c8`), checksum mode none. Deviation from the first two passes: this pass ran on the DGX (Linux arm64), not macOS Docker Desktop, so the engine images are the DGX builds of the same Dockerfile and digest (Snort 3.7.3.0 id `7a0cabd7a93c`, Suricata 7.0.17 id `0b51818c4e0a`), not the `60b994ef5bf0` Snort image of the Engines table below.

| Scenario | Engine | SID | Alerts | Verdict |
|---|---|---|---:|---|
| dns-cdn | Snort 3.7.3.0 | 1091620 | 6 | reproduced |
| dns-cdn | Suricata 7.0.17 | 1092596 | 4 | reproduced |
| http-exe-download | Snort 3.7.3.0 | 1091480 | 2 | reproduced |
| http-exe-download | Suricata 7.0.17 | 1092480 | 2 | reproduced |

- **dns-cdn.** Every A answer holds 8 records with TTL 60: Snort 1091620 (4 or more A records, TTL 180 s or less) alerts on each of the 6; Suricata 1092596 (5 or more such records, `detection_filter` by destination, count 2 in 120 s) alerts from the third answer on, 4 times.
- **http-exe-download.** Both downloads are 200 responses whose body opens with `MZ`, with content type application/octet-stream: Snort 1091480 and Suricata 1092480 alert on each.
- **rdp-tls and tls-nosni** raise no Snort or Suricata alert: no batch-3 Snort or Suricata rule keys on a missing SNI or a certificate without subjectAltName.
- **MMT (batch-3 `mmt-rules/`, MMT-Security 1.2.20 through the batch-3 Docker shim, outside this table's two engines):** dns-cdn → rule 440 (3 alerts, one per name once it reaches 10 distinct addresses); rdp-tls → rule 418 (1); tls-nosni → rule 418 (3); http-exe-download → rule 401 (2). These reproduce the batch-3 false positives of MMT 440 and 418 that issue #77 names.

## Traces and provenance

The traces are committed in `traces/` (about 130 KB in total) with the runner's `verify.json` for the first pass, `verify-pass2.json` for the second and `verify-pass3.json` for the third (every expectation passed) and one `<trace>.provenance.json` each.

| Trace | sha256 |
|---|---|
| `browser-cdn-burst.pcap` | `634187332cfd1eea3e279fe8bab8d6df7eda99be63e2f3b8e13afe507c69a1ba` |
| `dns.pcap` | `a2850b79ff377825596b52adf4d752feb84d551d8c0fb6dcf0c2ab378017d5f0` |
| `internet-scan.pcap` | `8d563eef5fe1dc18f31e73aa1a196ff9635397f2087fbf8a20b20c218fe4426e` |
| `rdp.pcap` | `eaf83a699c2ea48d9453ffd154e6ecf094fa5e19dca9d8d42cc6eca8c0af625a` |
| `smb.pcap` | `6435d23028783b925ef2635605a8a678314840e5db9466ec1407f695ce1ad739` |
| `tls-retry-reset.pcap` | `fd9cc2760df04ef4bae395c70c0ee2a4f2a2b34f38b2f8f858fee28981ee44ae` |
| `tls-retry-reset-nat.pcap` | `2a446b1487c7e051404838179cff867cabc4c35f4d940f05fd98a7ca0d135c90` |
| `win-keepalive.pcap` | `5ed7d5fdd45b585fc42110588f7ae0f48129411f3aa76fe28fb21ae93d143059` |
| `dns-cdn.pcap` | `2c8715dff03d6b5464735fbc3ef2ccf2661a9c862986329af384c67f7f7c03f4` |
| `rdp-tls.pcap` | `a049bfbd09f0c7cd7ff4b3335586da89f527e0ac7ad54789cc40239b561f0406` |
| `tls-nosni.pcap` | `1be8ccb3501b14730caf9e95488fccb97df7188d20fd42ec03dc025572b7e373` |
| `http-exe-download.pcap` | `6ca344f319519d1bb13ef6a348ee79cc6c43bb3ecf5f04b3b0e6dd96d0983137` |

- The seven first-pass traces were produced by `cyberlab run` (cyberlab 1.6.0) from the `benign-noise` template at cyberlab commit `af5475830a1e14d1dbe074f7cf9e1aae20cf0522`. No input of those traces changed through `b93a6cf` (the #53 merge): there, `benign_noise.py` and `nginx.conf` equal their recorded provenance hashes, and `docker-compose.yml` differs only in the compose project `name:` line, which `cyberlab new` sets to `cyberlab-<lab>` (here `cyberlab-benign-noise-lab`). The only template edit in between was the sentence in `mechanism.md` that points to this report. Commit `48be45e` (#61) then changed `benign_noise.py`, `docker-compose.yml` and `expect.json` and added `router.sh` and `router-image/` for the new mode. The first-pass modes' code paths are unchanged, but the first-pass provenance hash of `benign_noise.py` now matches the `b93a6cf` file, not the current one.
- `tls-retry-reset-nat.pcap` (second pass) was produced by `cyberlab run` (cyberlab 1.6.0) from the template at cyberlab commit `48be45e`; its provenance records the inputs `benign_noise.py`, `docker-compose.yml`, `nginx.conf`, `router.sh` and `router-image/Dockerfile`. `benign_noise.py`, `nginx.conf`, `router.sh` and the Dockerfile equal the template files. The recorded `docker-compose.yml` hash differs in the compose project `name:` line (here `cyberlab-bn61`) and in comment lines (the `# summary:` line and the header note on the router) added after the capture.
- The four third-pass traces were produced by `cyberlab run` (cyberlab 1.9.0) from the template of issue #77 on the DGX (lab `us26-improve-labs-benign`, tools image `cyberlab/tools:us26-improve-labs`); their knobs are the defaults `CDN_TTL=60` and `CDN_RECORDS=8`.
- Knob values in the provenance files are the template defaults: `KEEPALIVE_SECONDS=45`, `POOL_CONNECTIONS=6`, `PAGE_REQUESTS=71`, `SYN_RETRIES=2`, `SYN_RETRY_SECONDS=3`, `SCAN_PORTS=23,445,3389`.
- Regenerate: `cyberlab new <dir> --from benign-noise`, then `cyberlab run <dir> <mode>` for each mode (`skills/cyberlab/references/lab-authoring.md`, *Attaching benign scenarios*). New captures have new sequence numbers and timestamps, so their sha256 differ. Since #61 every mode builds and starts the home NAT router, which needs NET_ADMIN and `net.ipv4.ip_forward=1` from Docker's host.

## Engines and rules

Same recipe as #91 (`examples/2026-12-02-attack-us26/evidence/scripts/run_one.sh`, rulesets `snort` and `suricata`):

| Engine | Image | How it is built |
|---|---|---|
| Snort 3.7.3.0 | `snort-rule-generator/snort:3.7.3.0` (id `60b994ef5bf0`, linux/arm64) | `skills/snort-rule-generator/scripts/snort.sh` builds it from `skills/snort-rule-generator/assets/snort.Dockerfile` (alpine:3.22 by digest, snort 3.7.3.0-r0, daq 3.0.19-r0); the image label holds that Dockerfile's sha256 `2889bb28e5c5ee791536d5c285cd3e6335f6163e64f4d317396bd2cad28f2add`. Stock `snort.lua` (`HOME_NET = 'any'`, stock `HTTP_PORTS`, which includes 80). |
| Suricata 7.0.17 | `jasonish/suricata:7.0.17@sha256:6f915ca62512c9859e888648765515b73b209dfa8a03a65edf1607f17e11fa51` (linux/arm64) | Pulled by digest by `skills/suricata-rule-generator/scripts/suricata.sh`; `HOME_NET=any EXTERNAL_NET=any`, `packet-alert-max=64`. |

Rules, read-only, from security-rule-generator commit `f5d3212` (PR #104), `examples/2026-12-02-attack-us26/evidence/replay/`. The second pass ran from a checkout at `3d87ff9`; `git diff f5d3212 3d87ff9` is empty for the rule files, the wrapper scripts and the Snort Dockerfile, and the rule hashes and engine image ids below are the ones both passes printed:

| File | Rules | sha256 |
|---|---:|---|
| `snort.rules` | 20 | `80ea7dd2ed2bac511a27e1853684887eb598e16bedf554e113e5a5a2bcbd0df1` |
| `suricata.rules` | 14 | `031f1c57c1f5ae2ba27dab05bdae0119bcacbd8cb49926721ba4ed93866d2c51` |

The first pass ran from a checkout where `git diff f5d3212` was empty for the wrapper scripts, the Snort Dockerfile and these rule files.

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

The second pass: `TRACES="win-keepalive tls-retry-reset browser-cdn-burst dns rdp smb internet-scan tls-retry-reset-nat" examples/2026-12-03-benign-noise-posthoc/run.sh <checkout> /tmp/posthoc2-out > examples/2026-12-03-benign-noise-posthoc/results-pass2.tsv`.

`run.sh` checks the trace hashes, prints the rule hashes and engine versions on stderr, replays both rule files over each trace (`snort.sh replay`, `suricata.sh replay`) and writes one line per (engine, trace, gid:sid) with its alert count, or `-` and 0 when a trace raised no alert.
