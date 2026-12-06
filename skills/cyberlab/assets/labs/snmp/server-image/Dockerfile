# SNMP victim for the snmp lab: Ubuntu 24.04 pinned by digest, snmpd pinned to noble. The managed device's
# net-snmp agent; trimmed from the US26 batch-3 G4 all-in-one server image to snmpd only.
FROM ubuntu:24.04@sha256:168a88cc61bdd95c8f871e3903d4e0a525e340c2b28a70dadd6d1503ecc7c391
ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update && apt-get install -y --no-install-recommends \
      snmpd=5.9.4+dfsg-1.1ubuntu3.3 \
    && rm -rf /var/lib/apt/lists/*
COPY snmpd.conf entrypoint.sh /lab/
ENTRYPOINT ["/bin/sh", "/lab/entrypoint.sh"]
