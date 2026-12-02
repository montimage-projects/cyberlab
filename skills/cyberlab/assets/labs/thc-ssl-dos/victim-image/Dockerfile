# TLS 1.2 server accepting client-initiated renegotiation. openssl s_server
# serves one connection at a time, so a small pool of s_server processes sits
# behind an haproxy TCP round-robin on :443 — each of the generator's parallel
# connections reaches a live TLS session. The self-signed certificate is
# generated inside the image at build time (safety rule 5) and never leaves it.
FROM debian:12-slim@sha256:e67eeead736ff7bbe258ef088bff683635c561b1fcfefad0806c1df4ab49ce0e
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
    openssl=3.0.22-1~deb12u2 libssl3=3.0.22-1~deb12u2 haproxy=2.6.12-1+deb12u4 \
    && rm -rf /var/lib/apt/lists/* \
    && mkdir -p /etc/lab-tls \
    && openssl req -x509 -newkey rsa:2048 -nodes -days 3650 \
        -subj "/CN=victim.invalid" -addext "subjectAltName=DNS:victim.invalid" \
        -keyout /etc/lab-tls/server.key -out /etc/lab-tls/server.crt \
    && chmod 600 /etc/lab-tls/server.key
COPY haproxy.cfg /etc/lab/haproxy.cfg
COPY start.sh /lab/start.sh
ENTRYPOINT ["/bin/bash", "/lab/start.sh"]
