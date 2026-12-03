FROM debian:12-slim@sha256:e67eeead736ff7bbe258ef088bff683635c561b1fcfefad0806c1df4ab49ce0e
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
    python3=3.11.2-1+b1 \
    python3-gi=3.42.2-3+b1 \
    python3-gst-1.0=1.22.0-2 \
    gir1.2-gst-rtsp-server-1.0=1.22.0-2 \
    gstreamer1.0-rtsp=1.22.0-2 \
    gstreamer1.0-plugins-base=1.22.0-3+deb12u7 \
    gstreamer1.0-plugins-good=1.22.0-5+deb12u4 \
    gstreamer1.0-plugins-ugly=1.22.0-2+deb12u2 \
    gstreamer1.0-tools=1.22.0-2+deb12u1 \
    iproute2=6.1.0-3 \
    && rm -rf /var/lib/apt/lists/*
