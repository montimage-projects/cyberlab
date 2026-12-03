#!/bin/bash
# Start the s_server pool (one sequential TLS 1.2 endpoint per loopback port,
# each accepting client-initiated renegotiation) and haproxy on :443 in front.
set -u
for port in 10443 10444 10445 10446 10447 10448 10449 10450; do
    openssl s_server -accept "127.0.0.1:$port" \
        -cert /etc/lab-tls/server.crt -key /etc/lab-tls/server.key \
        -tls1_2 -client_renegotiation -no_ticket -www \
        </dev/null >>/var/log/s_server.log 2>&1 &
done
exec haproxy -f /etc/lab/haproxy.cfg
