#!/bin/sh
# c2-http generator dispatcher: pick the per-family client by MODE and point it at the victim (198.51.100.34).
# Every mode runs a clean-room reimplementation or a benign same-protocol client; no tool binary runs here.
HOST="${1:-198.51.100.34}"; MODE="${2:-faketls}"
case "$MODE" in
  faketls|tls-benign)
    python /lab/faketls_client.py "$HOST" "$MODE" ;;
  sandcat)
    python /lab/sandcat_agent.py "http://$HOST:8888" ;;
  sandcat-benign)
    python /lab/http_replay.py "$HOST" 8888 /lab/payloads/sandcat-benign.jsonl ;;
  msf-http)
    python /lab/msf_http_client.py "$HOST" ;;
  covenant|regsvr32|http-benign)
    python /lab/http_replay.py "$HOST" 80 "/lab/payloads/$MODE.jsonl" ;;
  xmrig|xmrig-benign)
    python /lab/xmrig_client.py "$HOST" "$MODE" ;;
  *)
    echo "unknown mode '$MODE' (faketls, tls-benign, sandcat, sandcat-benign, covenant, msf-http, regsvr32, http-benign, xmrig, xmrig-benign)" >&2
    exit 2 ;;
esac
