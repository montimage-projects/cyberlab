# FTP victim for the ftp lab: Ubuntu 24.04 pinned by digest, packages pinned to noble. vsftpd 3.0.5 (the real
# server of the lateral-transfer and benign modes) and python3 for the Metasploit FTP server reimplementation
# (ftp-c2-download). Trimmed from the US26 batch-3 G4 all-in-one server image to these two.
FROM ubuntu:24.04@sha256:168a88cc61bdd95c8f871e3903d4e0a525e340c2b28a70dadd6d1503ecc7c391
ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update && apt-get install -y --no-install-recommends \
      vsftpd=3.0.5-0ubuntu3.1 python3=3.12.3-0ubuntu2.1 \
    && rm -rf /var/lib/apt/lists/*
COPY vsftpd.conf /etc/vsftpd.conf
COPY entrypoint.sh mkfiles.py msf_ftp_server.py /lab/
# Throwaway lab account (exists only in this container); inert files written at build, never committed.
RUN useradd -m -s /bin/bash ftpuser && echo 'ftpuser:ftppass' | chpasswd \
    && mkdir -p /var/run/vsftpd/empty /srv/msfftp /home/ftpuser/files \
    && python3 /lab/mkfiles.py \
    && chown -R ftpuser:ftpuser /home/ftpuser/files
ENTRYPOINT ["/bin/bash", "/lab/entrypoint.sh"]
