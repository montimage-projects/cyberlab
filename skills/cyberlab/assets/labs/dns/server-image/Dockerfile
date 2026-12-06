# BIND 9 authoritative server for the dns lab: Debian 12 pinned by digest, packages pinned to bookworm.
FROM debian:12-slim@sha256:e67eeead736ff7bbe258ef088bff683635c561b1fcfefad0806c1df4ab49ce0e
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
      bind9=1:9.18.49-1~deb12u3 bind9-utils=1:9.18.49-1~deb12u3 bind9-dnsutils=1:9.18.49-1~deb12u3 \
    && rm -rf /var/lib/apt/lists/* \
    && mkdir -p /run/named /var/lib/bind && chown bind:bind /run/named /var/lib/bind
COPY named.conf /etc/bind/named.conf.lab
COPY zones/ /etc/bind/lab-zones/
COPY entrypoint.sh /lab/entrypoint.sh
ENTRYPOINT ["/bin/sh", "/lab/entrypoint.sh"]
