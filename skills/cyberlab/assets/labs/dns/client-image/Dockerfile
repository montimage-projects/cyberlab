# dig client for the dns lab: Debian 12 pinned by digest, BIND 9 utilities pinned to bookworm.
FROM debian:12-slim@sha256:e67eeead736ff7bbe258ef088bff683635c561b1fcfefad0806c1df4ab49ce0e
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
      bind9-dnsutils=1:9.18.49-1~deb12u3 \
    && rm -rf /var/lib/apt/lists/*
COPY gen.sh /lab/gen.sh
ENTRYPOINT ["/bin/sh", "/lab/gen.sh"]
