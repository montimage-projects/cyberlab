# THC-SSL-DOS 1.4 (GPL-3.0-only, see LICENSE in the source archive), built from a
# pinned source archive against Debian 12's pinned OpenSSL 3.0.22. The archive's
# bundled config.guess/config.sub (2009) do not know aarch64, so the build copies
# the current ones from the pinned autotools-dev package; the tool's own code is
# not patched. openssl (CLI) is installed for the benign mode's s_client sessions.
FROM debian:12-slim@sha256:e67eeead736ff7bbe258ef088bff683635c561b1fcfefad0806c1df4ab49ce0e
ARG THC_COMMIT=d08518f2cc24eee9b238e508ee4ffcb5203c6abf
ARG THC_SHA256=9d00c3d459b5fc88b9851d14a751fe7d54e430e6ba6ec9b0eaa621fa8734f700
ADD --checksum=sha256:${THC_SHA256} https://github.com/ArchAssault-Project/thc-ssl-dos/archive/${THC_COMMIT}.tar.gz /src/thc-ssl-dos.tar.gz
LABEL org.opencontainers.image.revision="${THC_COMMIT}" \
      org.opencontainers.image.source="https://github.com/ArchAssault-Project/thc-ssl-dos" \
      org.opencontainers.image.licenses="GPL-3.0-only"
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
    gcc make libc6-dev autotools-dev libssl-dev=3.0.22-1~deb12u2 openssl=3.0.22-1~deb12u2 \
    && rm -rf /var/lib/apt/lists/* \
    && mkdir -p /src/thc && tar -xzf /src/thc-ssl-dos.tar.gz -C /src/thc --strip-components=1 && cd /src/thc \
    && cp /usr/share/misc/config.guess /usr/share/misc/config.sub config/ \
    && ./configure && make all \
    && cp src/thc-ssl-dos /usr/local/bin/thc-ssl-dos
COPY run.sh /lab/run.sh
ENTRYPOINT ["/bin/bash", "/lab/run.sh"]
