#!/bin/bash
# http-delivery HTTP generator. Arg1=server host, Arg2=mode. curl sends the real HTTP requests; the
# server holds the inert web-delivery artifacts (HTA page, MZ stub, cloned login, inert cmd= CGI).
set -u
HOST="${1:-victim}"; MODE="${2:-benign-browse}"
UA_IE="Mozilla/5.0 (Windows NT 10.0; Trident/7.0; rv:11.0) like Gecko"
UA_FF="Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:115.0) Gecko/20100101 Firefox/115.0"
sleep 3   # let tcpdump start
G() { curl -sS --max-time 20 "$@"; }
case "$MODE" in
  driveby-html-compiler)   # T1189 HTML Exploit I: drive-by that serves an HTA (HTML Application)
    G -A "$UA_IE" "http://$HOST/" -o /dev/null
    G -A "$UA_IE" "http://$HOST/update.hta" -o /dev/null -D - ;;
  driveby-exe-download)    # T1189 HTML Exploit II: page that triggers an executable download (inert MZ)
    G -A "$UA_IE" "http://$HOST/download.html" -o /dev/null
    G -A "$UA_IE" "http://$HOST/payload.exe" -o /dev/null -D - ;;
  webshell)                # T1505.003 web shell: attacker drives an inert CGI web shell (cmd= param)
    G -A "curl/7.88.1" "http://$HOST/cgi-bin/shell.cgi?cmd=id" -D -
    G -A "curl/7.88.1" "http://$HOST/cgi-bin/shell.cgi?cmd=whoami" -o /dev/null
    G -A "curl/7.88.1" --data "cmd=cat%20/etc/passwd" "http://$HOST/cgi-bin/shell.cgi" -o /dev/null ;;
  phish-link-download)     # T1566.002 spearphishing link: victim follows a link and downloads payload
    G -A "$UA_FF" "http://$HOST/login/" -o /dev/null
    G -A "$UA_FF" "http://$HOST/invoice.pdf.exe" -o /dev/null -D - ;;
  benign-browse)           # benign: ordinary intranet browsing
    G -A "$UA_FF" "http://$HOST/" -o /dev/null
    G -A "$UA_FF" "http://$HOST/index.html" -o /dev/null
    G -A "$UA_FF" "http://$HOST/style.css" -o /dev/null ;;
  *) echo "unknown mode $MODE" >&2; exit 2 ;;
esac
echo "mode $MODE done"
