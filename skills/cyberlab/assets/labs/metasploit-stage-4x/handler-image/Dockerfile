FROM ruby:2.4.1-slim@sha256:61f83980ba8b01c7c46906d9b1092433a11ce2e2910dfc7fee5ae01ca5fdf217

# Pinned Metasploit Framework 4.15.0 source (tag 4.15.0, commit 6793dd2,
# released 2017-07-13). The archive is fetched by checksum so the exact upstream revision the wire
# format follows is recorded (no built-image digest is); Metasploit Framework is BSD-3-Clause licensed.
ARG MSF_COMMIT=6793dd27ab3e6c6babb7d19bf1a467ba4a501cb4
ARG MSF_VERSION=4.15.0
ARG MSF_SHA256=75078fe77bc50fa0d5866fce40b8ffc00f5ff175afec9822ad2b35e7dcd59073

LABEL org.opencontainers.image.revision="${MSF_COMMIT}" \
      org.opencontainers.image.source="https://github.com/rapid7/metasploit-framework" \
      org.opencontainers.image.version="${MSF_VERSION}" \
      org.opencontainers.image.licenses="BSD-3-Clause" \
      org.cyberlab.tool="metasploit-framework" \
      org.cyberlab.tool.version="${MSF_VERSION}" \
      org.cyberlab.era="2017-07"

# The pinned source is attested, not compiled: the 2017 Ruby 2.4 / gem toolchain does not build
# reproducibly on modern multi-arch hosts (mission.md, mechanism.md). The lab reproduces the
# documented 4.15.0 reverse_tcp staging WIRE FORMAT from this pinned source with send_stage.rb
# (plain Ruby, no gems); it never runs the framework and sends no working payload (references/safety.md).
ADD --checksum=sha256:${MSF_SHA256} \
    https://github.com/rapid7/metasploit-framework/archive/${MSF_COMMIT}.tar.gz \
    /src/metasploit-framework-${MSF_VERSION}.tar.gz

COPY send_stage.rb /opt/send_stage.rb

ENV MSF_VERSION=4.15.0
CMD ["ruby", "/opt/send_stage.rb", "python-stage"]
