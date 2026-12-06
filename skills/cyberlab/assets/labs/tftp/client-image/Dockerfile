# tftp-hpa client for the tftp lab: Ubuntu 24.04 pinned by digest, tftp-hpa pinned to noble.
FROM ubuntu:24.04@sha256:168a88cc61bdd95c8f871e3903d4e0a525e340c2b28a70dadd6d1503ecc7c391
ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update && apt-get install -y --no-install-recommends \
      tftp-hpa=5.2+20150808-1.4build1 \
    && rm -rf /var/lib/apt/lists/*
COPY gen.sh /lab/gen.sh
ENTRYPOINT ["/bin/bash", "/lab/gen.sh"]
