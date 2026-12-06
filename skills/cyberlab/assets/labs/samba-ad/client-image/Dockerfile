# Domain client: version-pinned impacket 0.12.0 (released 2024-05, matching the US26 2024-01..2026-05
# window) plus smbclient, ldap-utils (ldapsearch/ldapadd) and krb5-user (kinit), on a digest-pinned
# Debian 12 base. Build has network; the running lab has none. The small drsuapi_*.py / winreg_modify.py
# clients are lab code that drives impacket as a library (no impacket source is vendored).
# Packages pinned to bookworm (versions from a build + dpkg-query -W on the DGX).
FROM debian:12-slim@sha256:734a72b3d6142a71993b4bc580ca01d8ca687f77a2c422d96a961d3376b179bc
ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update \
 && apt-get install -y --no-install-recommends \
      python3=3.11.2-1+b1 python3-pip=23.0.1+dfsg-1 python3-venv=3.11.2-1+b1 \
      smbclient=2:4.17.12+dfsg-0+deb12u4 ldap-utils=2.5.13+dfsg-5 krb5-user=1.20.1-2+deb12u5 libsasl2-modules-gssapi-mit=2.1.28+dfsg-10+deb12u1 \
      samba-common-bin=2:4.17.12+dfsg-0+deb12u4 python3-samba=2:4.17.12+dfsg-0+deb12u4 ca-certificates=20250419~deb12u2 \
 && rm -rf /var/lib/apt/lists/*
# impacket 0.12.0 in an isolated venv (CLAUDE.md: isolate Python deps).
RUN python3 -m venv /opt/venv \
 && /opt/venv/bin/pip install --no-cache-dir impacket==0.12.0
ENV PATH="/opt/venv/bin:${PATH}"
LABEL org.opencontainers.image.source="https://github.com/fortra/impacket" \
      org.opencontainers.image.version="impacket_0_12_0"
COPY krb5.conf /etc/krb5.conf
COPY run.sh /lab/run.sh
COPY dcshadow.ldif /lab/dcshadow.ldif
COPY drsuapi_dcshadow.py /lab/drsuapi_dcshadow.py
COPY winreg_modify.py /lab/winreg_modify.py
COPY drsuapi_getncchanges.py /lab/drsuapi_getncchanges.py
RUN chmod 0755 /lab/run.sh
ENTRYPOINT ["/bin/bash","/lab/run.sh"]
