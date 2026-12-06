# Workstation image for the benign-noise generator: the Python of python:3.12-slim (Debian 12 variant,
# pinned by digest) runs benign_noise.py in every mode, and the real-tool modes (issue #77) drive real
# clients: dig (BIND 9 utilities) for dns-cdn, rdesktop under Xvfb for rdp-tls, curl for tls-nosni and
# http-exe-download. Every package is pinned to its Debian 12 (bookworm) version.
# rdesktop, not FreeRDP: FreeRDP 2.11 (bookworm) and 3.15 (trixie) put the IP literal in the ClientHello
# server_name, which RFC 6066 section 3 forbids and Windows' mstsc does not do; rdesktop's GnuTLS client
# sends no server_name to an IP address (checked on the DGX before this template was written).
FROM python:3.12-slim-bookworm@sha256:44cf1793efa7c7a476bb0f2cff81443f4a072c90c1cb127e2924933daa3e8c64
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
      bind9-dnsutils=1:9.18.49-1~deb12u3 \
      rdesktop=1.9.0-2+b1 \
      xvfb=2:21.1.7-3+deb12u13 xauth=1:1.1.2-1 \
      curl=7.88.1-10+deb12u15 \
    && rm -rf /var/lib/apt/lists/*
