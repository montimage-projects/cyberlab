# SNMP client for the snmp lab: Ubuntu 24.04 pinned by digest, packages pinned to noble. net-snmp snmpget (the NMS
# poller of the benign modes) and python3 for the Metasploit snmp_enum reimplementation (snmp-enum).
FROM ubuntu:24.04@sha256:168a88cc61bdd95c8f871e3903d4e0a525e340c2b28a70dadd6d1503ecc7c391
ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update && apt-get install -y --no-install-recommends \
      snmp=5.9.4+dfsg-1.1ubuntu3.3 python3=3.12.3-0ubuntu2.1 \
    && rm -rf /var/lib/apt/lists/*
COPY gen.sh snmp_enum_reimpl.py /lab/
ENTRYPOINT ["/bin/bash", "/lab/gen.sh"]
