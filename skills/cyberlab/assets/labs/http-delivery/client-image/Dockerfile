# HTTP client generator for the http-delivery lab: curl (a real HTTP client, the dataset's HTTP
# client) on a digest-pinned Debian 12 base. Each mode is a few curl requests with an
# era-appropriate browser User-Agent. No secrets, no payload (the server holds the inert artifacts).
FROM debian:12-slim@sha256:734a72b3d6142a71993b4bc580ca01d8ca687f77a2c422d96a961d3376b179bc
ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update \
 && apt-get install -y --no-install-recommends curl=7.88.1-10+deb12u15 ca-certificates=20250419~deb12u2 bash=5.2.15-2+b13 \
 && rm -rf /var/lib/apt/lists/* \
 && mkdir -p /lab
COPY run.sh /lab/run.sh
RUN chmod 0755 /lab/run.sh
LABEL org.opencontainers.image.title="http-delivery http client (curl)" \
      org.opencontainers.image.source="https://curl.se/"
ENTRYPOINT ["/bin/bash","/lab/run.sh"]
