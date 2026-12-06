# Real servers for the benign-noise real-tool modes (issue #77), run in the victim's network namespace by
# servers.sh: BIND 9 (dns-cdn), xrdp with TLS security (rdp-tls) and an nginx appliance UI on :8443
# (tls-nosni). Debian 12 base pinned by digest, every package pinned to its bookworm version.
# Both certificates are self-signed and generated here at build time (references/safety.md rule 5): never
# copied from the host, never written to the lab directory. Neither carries a subjectAltName extension:
# openssl req -x509 adds only the subject/authority key identifiers and basicConstraints.
FROM debian:12-slim@sha256:e67eeead736ff7bbe258ef088bff683635c561b1fcfefad0806c1df4ab49ce0e
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
      bind9=1:9.18.49-1~deb12u3 bind9-utils=1:9.18.49-1~deb12u3 bind9-dnsutils=1:9.18.49-1~deb12u3 \
      xrdp=0.9.21.1-1+deb12u3 \
      nginx-light=1.22.1-9+deb12u12 \
      openssl=3.0.22-1~deb12u2 libssl3=3.0.22-1~deb12u2 \
    && rm -rf /var/lib/apt/lists/* /etc/nginx/sites-enabled/default \
    && openssl req -x509 -newkey rsa:2048 -nodes -days 3650 -subj "/CN=ws-lab-01" \
         -keyout /etc/xrdp/key.pem -out /etc/xrdp/cert.pem 2>/dev/null \
    && mkdir -p /etc/lab-tls \
    && openssl req -x509 -newkey rsa:2048 -nodes -days 3650 -subj "/CN=nas-lab-01" \
         -keyout /etc/lab-tls/appliance.key -out /etc/lab-tls/appliance.crt 2>/dev/null \
    && chmod 600 /etc/xrdp/key.pem /etc/lab-tls/appliance.key \
    && sed -i 's/^security_layer=.*/security_layer=tls/; s/^ssl_protocols=.*/ssl_protocols=TLSv1.2/; s#^certificate=.*#certificate=/etc/xrdp/cert.pem#; s#^key_file=.*#key_file=/etc/xrdp/key.pem#' /etc/xrdp/xrdp.ini \
    && grep -qx 'security_layer=tls' /etc/xrdp/xrdp.ini && grep -qx 'ssl_protocols=TLSv1.2' /etc/xrdp/xrdp.ini \
    && mkdir -p /run/named /var/lib/bind && chown bind:bind /run/named /var/lib/bind
COPY named.conf /etc/bind/named.conf.lab
COPY cdn.invalid.db /etc/bind/cdn.invalid.db
COPY appliance.conf /etc/nginx/appliance.conf
COPY servers.sh /lab/servers.sh
