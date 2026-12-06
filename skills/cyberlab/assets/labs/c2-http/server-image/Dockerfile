# C2 pack server image: the Python of python:3.12-slim (Debian 12, pinned by digest) runs the FakeTLS
# server reimplementation (faketls mode) or a real TLS 1.2 server (tls-benign). The tls-benign certificate is
# self-signed and generated here at build time (references/safety.md rule 5), never copied from the host.
FROM python:3.12-slim-bookworm@sha256:44cf1793efa7c7a476bb0f2cff81443f4a072c90c1cb127e2924933daa3e8c64
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
      openssl=3.0.22-1~deb12u2 \
    && rm -rf /var/lib/apt/lists/* \
    && mkdir -p /etc/lab-tls \
    && openssl req -x509 -newkey rsa:2048 -nodes -days 3650 -subj "/CN=www.example.invalid" \
         -addext "subjectAltName=DNS:www.example.invalid" \
         -keyout /etc/lab-tls/server.key -out /etc/lab-tls/server.crt 2>/dev/null \
    && chmod 644 /etc/lab-tls/server.key
