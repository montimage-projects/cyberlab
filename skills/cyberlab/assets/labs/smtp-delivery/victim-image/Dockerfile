# Postfix mail victim for the smtp-delivery lab, on a digest-pinned Debian 12 base. Serves domain
# lab.test with three throwaway local mailboxes (alice, bob, hr) that exist only in this container on
# the lab's internal network; unknown recipients are rejected at RCPT time (smtpd_reject_unlisted_recipient),
# the oracle SMTP recipient enumeration relies on. No secrets, no payload.
FROM debian:12-slim@sha256:734a72b3d6142a71993b4bc580ca01d8ca687f77a2c422d96a961d3376b179bc
ENV DEBIAN_FRONTEND=noninteractive
RUN echo "postfix postfix/main_mailer_type string 'Internet Site'" | debconf-set-selections \
 && echo "postfix postfix/mailname string lab.test" | debconf-set-selections \
 && apt-get update \
 && apt-get install -y --no-install-recommends postfix=3.7.11-0+deb12u1 \
 && rm -rf /var/lib/apt/lists/* \
 && useradd -m alice && useradd -m bob && useradd -m hr
COPY entrypoint.sh /entrypoint.sh
RUN chmod 0755 /entrypoint.sh
LABEL org.opencontainers.image.title="smtp-delivery postfix mail victim"
EXPOSE 25
ENTRYPOINT ["/entrypoint.sh"]
