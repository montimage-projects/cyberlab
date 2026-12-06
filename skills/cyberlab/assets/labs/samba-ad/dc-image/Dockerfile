# Samba Active Directory Domain Controller (synthetic realm LAB.TEST) on a digest-pinned Ubuntu 24.04
# base (Samba 4.19.x, matching the US26 2024-01..2026-05 window). The AD database is provisioned at
# container start by entrypoint.sh (deterministic: fixed host-ip and hostname), so the image carries no
# state and needs no network at run time. All accounts and passwords are throwaway synthetic lab values
# on an internal, egress-free network. A [data] file share with inert decoy files backs the SMB-collection
# trace. Packages pinned to noble (versions from a build + dpkg-query -W on the DGX).
FROM ubuntu:24.04@sha256:168a88cc61bdd95c8f871e3903d4e0a525e340c2b28a70dadd6d1503ecc7c391
ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update \
 && apt-get install -y --no-install-recommends \
      samba=2:4.19.5+dfsg-4ubuntu9.9 samba-ad-provision=2:4.19.5+dfsg-4ubuntu9.9 samba-dsdb-modules=2:4.19.5+dfsg-4ubuntu9.9 samba-vfs-modules=2:4.19.5+dfsg-4ubuntu9.9 winbind=2:4.19.5+dfsg-4ubuntu9.9 \
      smbclient=2:4.19.5+dfsg-4ubuntu9.9 ldb-tools=2:2.8.0+samba4.19.5+dfsg-4ubuntu9.9 ldap-utils=2.6.10+dfsg-0ubuntu0.24.04.1 krb5-config=2.7 krb5-user=1.20.1-6ubuntu2.12 \
      python3-samba=2:4.19.5+dfsg-4ubuntu9.9 iproute2=6.1.0-1ubuntu6.4 ca-certificates=20261130ubuntu0.24.04.1 \
 && rm -rf /var/lib/samba/private/* /etc/samba/smb.conf /var/lib/apt/lists/*
COPY entrypoint.sh /entrypoint.sh
RUN chmod 0755 /entrypoint.sh
EXPOSE 53 88 135 139 389 445 464 3268
ENTRYPOINT ["/entrypoint.sh"]
