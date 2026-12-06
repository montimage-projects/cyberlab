#!/bin/bash
# FTP victim: ftp-c2-download runs the Metasploit FTP server reimplementation on 21, every other mode the real
# vsftpd 3.0.5. /tmp/ready (the healthcheck) appears once port 21 accepts connections.
set -u
if [ "${MODE:-}" = ftp-c2-download ]; then
  python3 /lab/msf_ftp_server.py /srv/msfftp &
else
  /usr/sbin/vsftpd /etc/vsftpd.conf &
fi
for i in $(seq 1 30); do
  if (exec 3<>/dev/tcp/127.0.0.1/21) 2>/dev/null; then touch /tmp/ready; break; fi
  sleep 1
done
[ -f /tmp/ready ] || { echo "FTP server did not start" >&2; exit 2; }
wait
