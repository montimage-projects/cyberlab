#!/bin/bash
# Provision a fresh Samba AD DC for the synthetic realm LAB.TEST, then run it in the foreground.
# Deterministic: the compose file pins this container's hostname (dc) and address (203.0.113.100),
# so provisioning is reproducible and needs no network. (attack-us26-b3 G1, re-addressed from b2.)
set -e
REALM=LAB.TEST
DOMAIN=LAB
DC_IP=203.0.113.100
ADMINPASS='Passw0rd!Lab123'

grep -q 'dc.lab.test' /etc/hosts || echo "${DC_IP} dc.lab.test dc" >> /etc/hosts

if [ ! -f /var/lib/samba/private/sam.ldb ]; then
  rm -f /etc/samba/smb.conf
  samba-tool domain provision \
    --use-rfc2307 \
    --option="posix:eadb=/var/lib/samba/eadb.tdb" \
    --option="ldap server require strong auth=no" \
    --realm="${REALM}" \
    --domain="${DOMAIN}" \
    --server-role=dc \
    --dns-backend=SAMBA_INTERNAL \
    --adminpass="${ADMINPASS}" \
    --host-name=dc \
    --host-ip="${DC_IP}" \
    --option="dns forwarder=" \
    --option="interfaces=lo eth0" \
    --option="bind interfaces only=no"
  cp -f /var/lib/samba/private/krb5.conf /etc/krb5.conf
  grep -q 'ldap server require strong auth' /etc/samba/smb.conf || \
    sed -i 's/^\[global\]/[global]\n\tldap server require strong auth = no\n\tserver smb encrypt = off\n\tsmb encrypt = off/' /etc/samba/smb.conf
  samba-tool user setexpiry Administrator --noexpiry || true
  samba-tool user create labuser 'LabUser#2026' --given-name=Lab --surname=User || true
  samba-tool user setexpiry labuser --noexpiry || true

  # A [data] file share with inert decoy "files of interest" for the T1039 SMB-collection trace.
  mkdir -p /srv/data/reports
  printf 'LAB inert decoy workbook (not a real xlsx) %s\n' "$(date)" > /srv/data/finance-2026.xlsx
  printf 'name,email,balance\nAcme,acme@lab.test,100\nGlobex,ops@lab.test,200\n' > /srv/data/clients.csv
  printf 'LAB inert decoy: no real credentials.\nsvc-account: see vault (placeholder)\n' > /srv/data/passwords.txt
  printf 'LAB inert decoy document body (not a real docx).\n' > /srv/data/reports/report.docx
  printf 'LAB inert decoy quarterly notes.\n' > /srv/data/reports/q4-notes.txt
  chmod -R a+rX /srv/data
  cat >> /etc/samba/smb.conf <<'EOF'

[data]
	path = /srv/data
	read only = no
	guest ok = no
EOF
fi

echo "[entrypoint] starting samba for ${REALM} at ${DC_IP}"
exec samba --interactive --debug-stdout --debuglevel=1
