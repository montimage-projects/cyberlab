# The lab's own operator image (issue #70): the official Metasploit Framework image, pinned by tag
# AND digest, so this lab does not depend on any other cyberlab issue for its image. The digest is
# the docker.io manifest of metasploitframework/metasploit-framework:6.5.14 (and :latest) on
# 2026-12-04, resolved read-only with 'docker buildx imagetools inspect'. It is a single amd64
# manifest: on an arm64 host the image runs under emulation (compose sets platform: linux/amd64).
# Metasploit Framework is BSD-3-Clause licensed.
#
# Adaptations for the live-payload hardening (references/safety.md, "Live-payload mode"); none of
# them adds a capability or opens a route:
# - upstream ENTRYPOINT docker/entrypoint.sh runs addgroup/adduser/su-exec, which a read_only rootfs
#   with cap_drop ALL cannot do, so the entrypoint is cleared and compose runs msfconsole directly;
# - upstream grants ruby and nmap file capabilities (setcap cap_net_raw,cap_net_bind_service=+eip);
#   an exec of a file-capability binary fails under cap_drop ALL, and the handler needs neither cap
#   (LPORT 4444 is unprivileged), so they are removed;
# - msfconsole writes ~/.msf4, so HOME points at the /msf tmpfs compose mounts;
# - msfconsole/msfvenom live in APP_HOME, which upstream leaves off PATH.
# This Dockerfile has not been built in CI: building it and the live run happen only on a
# live-payload-approved host (payload/README.md).
FROM --platform=linux/amd64 metasploitframework/metasploit-framework:6.5.14@sha256:bec4e92cb203ae8a99883b424aaa063cd566b25a791be8bbe53facdc91995bda

LABEL org.opencontainers.image.source="https://github.com/rapid7/metasploit-framework" \
      org.opencontainers.image.version="6.5.14" \
      org.opencontainers.image.base.name="docker.io/metasploitframework/metasploit-framework:6.5.14" \
      org.opencontainers.image.base.digest="sha256:bec4e92cb203ae8a99883b424aaa063cd566b25a791be8bbe53facdc91995bda" \
      org.opencontainers.image.licenses="BSD-3-Clause" \
      org.cyberlab.tool="metasploit-framework" \
      org.cyberlab.tool.version="6.5.14"

RUN /usr/sbin/setcap -r "$(command -v ruby)" && /usr/sbin/setcap -r "$(command -v nmap)"

ENV HOME=/msf \
    PATH=/usr/src/metasploit-framework:/usr/local/bundle/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
WORKDIR /usr/src/metasploit-framework
ENTRYPOINT []
CMD ["msfconsole", "-q", "-n"]
