#!/bin/bash
# smtp-delivery SMTP generator. Arg1=server host, Arg2=mode. swaks sends the real SMTP transactions;
# smtp_enum.py is the Metasploit smtp_enum recipient-enumeration reimplementation (email-enum mode).
set -u
HOST="${1:-victim}"; MODE="${2:-benign-mail}"
sleep 3   # let tcpdump start
S() { swaks --server "$HOST" --timeout 25 "$@"; }
case "$MODE" in
  internal-phish)
    S --from mallory@lab.test --to alice@lab.test --ehlo ws-mallory.lab.test \
      --h-Subject "IT Security: verify your mailbox now" \
      --body "Your mailbox will be locked. Verify now: http://198.51.100.20/owa/login within 24 hours." ;;
  phish-attachment)
    S --from billing@supplier-invoices.test --to alice@lab.test --ehlo smtp.supplier-invoices.test \
      --h-Subject "Invoice 884213 past due" \
      --body "Please see the attached invoice for payment." \
      --attach-type application/vnd.ms-word.document.macroEnabled.12 \
      --attach-name invoice-884213.docm --attach @/lab/invoice-884213.docm ;;
  email-enum)
    python3 /lab/smtp_enum.py "$HOST" ;;
  email-bomb)
    n=0
    for i in $(seq 1 100); do
      if S --from "flood${i}@spam.test" --to alice@lab.test --ehlo bomber.spam.test \
           --h-Subject "YOU HAVE BEEN SUBSCRIBED #${i}" --body "mailbomb message ${i}" >/dev/null 2>&1; then
        n=$((n+1))
      fi
    done
    echo "email-bomb: delivered $n messages"
    [ "$n" -ge 50 ] || { echo "Error: too few messages delivered ($n)"; exit 1; } ;;
  benign-mail)
    S --from alice@lab.test --to bob@lab.test --ehlo ws-alice.lab.test \
      --h-Subject "Lunch tomorrow?" \
      --body "Hi Bob, are you free for lunch tomorrow at noon? -- Alice" ;;
  *) echo "unknown mode $MODE" >&2; exit 2 ;;
esac
