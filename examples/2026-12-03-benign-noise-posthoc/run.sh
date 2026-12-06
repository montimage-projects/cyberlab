#!/usr/bin/env bash
# POST-HOC re-test: replay the #91 rules over the benign-noise traces. Not used to set any parameter.
# Runs Snort 3 and Suricata 7 in containers only, through the security-rule-generator wrappers that
# #91 used (skills/snort-rule-generator/scripts/snort.sh, skills/suricata-rule-generator/scripts/suricata.sh).
#
# Usage: run.sh <security-rule-generator checkout> [out dir]
#   The checkout must contain examples/2026-12-02-attack-us26/evidence/replay/{snort,suricata}.rules
#   (security-rule-generator PR #104, commit f5d3212). Out dir defaults to ./out (git-ignored).
#   TRACES (env) picks the traces to replay; the default is the seven first-pass traces. The second
#   post-hoc pass ran all eight, the seven plus tls-retry-reset-nat (README.md, *Second post-hoc pass*).
#   REPLAY (env) is the directory holding snort.rules and suricata.rules; the default is #91's first
#   batch above. The third pass replayed the US26 batch-3 rules on the four real-tool traces (README.md,
#   *Third post-hoc pass*).
# Writes <out>/<engine>/<trace>/ (engine logs, alerts) and prints one TSV line per
# (engine, trace, gid:sid, alerts), plus "<engine> <trace> - 0" when a trace raised no alert.
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
SRG="$(cd "${1:?usage: run.sh <security-rule-generator checkout> [out dir]}" && pwd)"
OUT="${2:-$HERE/out}"
REPLAY="${REPLAY:-$SRG/examples/2026-12-02-attack-us26/evidence/replay}"
SNORT="$SRG/skills/snort-rule-generator/scripts/snort.sh"
SURICATA="$SRG/skills/suricata-rule-generator/scripts/suricata.sh"
TRACES="${TRACES:-win-keepalive tls-retry-reset browser-cdn-burst dns rdp smb internet-scan}"
mkdir -p "$OUT"
( cd "$HERE/traces" && shasum -a 256 -c SHA256SUMS ) >&2
shasum -a 256 "$REPLAY/snort.rules" "$REPLAY/suricata.rules" >&2
"$SNORT" info >&2
"$SURICATA" info >&2
printf 'engine\ttrace\tgid:sid\talerts\n'
for t in $TRACES; do
  p="$HERE/traces/$t.pcap"
  # Snort 3.7.3.0: stock snort.lua, as #91's run_one.sh (no -y -U: alert times are not scored here)
  "$SNORT" replay --rules "$REPLAY/snort.rules" --pcap "$p" --out "$OUT/snort/$t" >&2
  # Suricata 7.0.17: the wrapper's defaults HOME_NET=any EXTERNAL_NET=any, as #91's run_one.sh
  "$SURICATA" replay --rules "$REPLAY/suricata.rules" --pcap "$p" --out "$OUT/suricata/$t" >&2
  for e in snort suricata; do
    if [ "$e" = snort ]; then c="$("$SNORT" count --alerts "$OUT/snort/$t/alert_json.txt")"
    else c="$("$SURICATA" count --alerts "$OUT/suricata/$t/eve.json")"; fi
    if [ -z "$c" ]; then printf '%s\t%s\t-\t0\n' "$e" "$t"
    else printf '%s\n' "$c" | while read -r k n; do printf '%s\t%s\t%s\t%s\n' "$e" "$t" "$k" "$n"; done; fi
  done
done
