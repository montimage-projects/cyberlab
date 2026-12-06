# SMTP client generator for the smtp-delivery lab: swaks (real open-source SMTP transaction tool, the
# dataset's T1667 tool) plus python3 (the Metasploit smtp_enum recipient-enumeration reimplementation),
# on a digest-pinned Debian 12 base. invoice-884213.docm is an INERT stand-in: only the MIME
# filename/type is the marker -- no macro, no VBA, no payload.
FROM debian:12-slim@sha256:734a72b3d6142a71993b4bc580ca01d8ca687f77a2c422d96a961d3376b179bc
ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update \
 && apt-get install -y --no-install-recommends swaks=20201014.0-2 perl=5.36.0-7+deb12u4 python3=3.11.2-1+b1 \
 && rm -rf /var/lib/apt/lists/* \
 && mkdir -p /lab \
 && printf 'PK\003\004 INERT LAB DOCUMENT -- not a real macro-enabled document, no VBA, no payload.\n' > /lab/invoice-884213.docm
COPY run.sh /lab/run.sh
COPY smtp_enum.py /lab/smtp_enum.py
RUN chmod 0755 /lab/run.sh
LABEL org.opencontainers.image.title="smtp-delivery smtp client (swaks + python)" \
      org.opencontainers.image.source="https://github.com/jetmore/swaks"
ENTRYPOINT ["/bin/bash","/lab/run.sh"]
