FROM python:2.7.18-slim-buster@sha256:6c1ffdff499e29ea663e6e67c9b6b9a3b401d554d2c9f061f9a45344e3992363

ARG SADDAM_COMMIT=5e3a67b2d5af277b361278f70a6b07f7df3ccf09
ARG SADDAM_SHA256=fc1c440bd677e003484176282384c7018892fd368bbe79f10bdad91eb18704c0
ARG PINJECT_COMMIT=a7e4f9120eafcebbe8701d52adf3627ee2c82a86
ARG PINJECT_SHA256=cb9292bb2e58107045c649ce217e70a1ab48bc5865499725d7bf8830712bae8e

LABEL org.opencontainers.image.revision="${SADDAM_COMMIT}" \
      org.opencontainers.image.source="https://github.com/OffensivePython/Saddam" \
      org.opencontainers.image.licenses="Apache-2.0 AND MIT" \
      org.cyberlab.pinject.revision="${PINJECT_COMMIT}" \
      org.cyberlab.pinject.source="https://github.com/OffensivePython/Pinject" \
      org.cyberlab.pinject.license="MIT"

ADD --checksum=sha256:${SADDAM_SHA256} https://github.com/OffensivePython/Saddam/archive/${SADDAM_COMMIT}.tar.gz /src/
ADD --checksum=sha256:${PINJECT_SHA256} https://github.com/OffensivePython/Pinject/archive/${PINJECT_COMMIT}.tar.gz /src/

# Saddam is Apache-2.0 and Pinject is MIT; both licences ship in the pinned archives.
RUN mkdir -p /opt/saddam /opt/pinject \
    && tar -xzf "/src/${SADDAM_COMMIT}.tar.gz" -C /opt/saddam --strip-components=1 \
    && tar -xzf "/src/${PINJECT_COMMIT}.tar.gz" -C /opt/pinject --strip-components=1 \
    && cp /opt/pinject/pinject.py /opt/saddam/pinject.py \
    && rm -rf /src

ENV SADDAM_DIR=/opt/saddam
CMD ["python", "/opt/saddam/Saddam.py", "--help"]
