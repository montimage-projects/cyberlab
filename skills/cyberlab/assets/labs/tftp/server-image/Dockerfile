# TFTP victim for the tftp lab: Ubuntu 24.04 pinned by digest, tftpd-hpa pinned to noble. The attacker-controlled
# ("spoofed") TFTP server; trimmed from the US26 batch-3 G4 all-in-one server image to tftpd-hpa only.
FROM ubuntu:24.04@sha256:168a88cc61bdd95c8f871e3903d4e0a525e340c2b28a70dadd6d1503ecc7c391
ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update && apt-get install -y --no-install-recommends \
      tftpd-hpa=5.2+20150808-1.4build1 \
    && rm -rf /var/lib/apt/lists/*
COPY entrypoint.sh mkfiles.sh /lab/
# Inert files written at build, never committed: a text-headed filler "OS image" and a benign config.
RUN bash /lab/mkfiles.sh
ENTRYPOINT ["/bin/sh", "/lab/entrypoint.sh"]
