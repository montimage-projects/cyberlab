# tnftp client for the ftp lab: Ubuntu 24.04 pinned by digest, tnftp pinned to noble.
FROM ubuntu:24.04@sha256:168a88cc61bdd95c8f871e3903d4e0a525e340c2b28a70dadd6d1503ecc7c391
ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update && apt-get install -y --no-install-recommends \
      tnftp=20230507-2build3 \
    && rm -rf /var/lib/apt/lists/*
COPY gen.sh /lab/gen.sh
ENTRYPOINT ["/bin/bash", "/lab/gen.sh"]
