# SFuzz generator built from the pinned upstream source archive.
# Upstream licence: BSD 3-Clause (Simple Fuzz, Copyright 2009-2011 Aaron Conole);
# the required notice is copied to /usr/local/share/sfuzz/LICENSING in the final image.
# The generated Makefile's -Werror is removed because upstream 0.7.1 has unused-variable
# warnings with current GCC; the warning is not part of the fuzzer's wire behaviour.
ARG SFUZZ_COMMIT=9c01dab0806e16d8aaa981e8757d3868fe67a489
ARG SFUZZ_SHA256=e31bf8831b85b53020c2d9835b7eefcf79bfe0120fdf6e9e43501c83f826bf78

FROM debian:12-slim@sha256:734a72b3d6142a71993b4bc580ca01d8ca687f77a2c422d96a961d3376b179bc AS sfuzz-build
ARG SFUZZ_COMMIT
ARG SFUZZ_SHA256
ADD --checksum=sha256:${SFUZZ_SHA256} https://github.com/apconole/Simple-Fuzzer/archive/${SFUZZ_COMMIT}.tar.gz /src/sfuzz.tar.gz
LABEL org.opencontainers.image.revision="${SFUZZ_COMMIT}" \
      org.opencontainers.image.source="https://github.com/apconole/Simple-Fuzzer"
RUN apt-get update \
    && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends gcc make libc6-dev \
    && rm -rf /var/lib/apt/lists/*
RUN tar -xzf /src/sfuzz.tar.gz -C /src \
    && mv "/src/Simple-Fuzzer-${SFUZZ_COMMIT}" /src/sfuzz
WORKDIR /src/sfuzz
RUN ./configure --disable-plugins --prefix=/opt/sfuzz \
    && sed -i 's/ -Werror//' Makefile \
    && make sfuzz \
    && ./sfuzz -V

FROM debian:12-slim@sha256:734a72b3d6142a71993b4bc580ca01d8ca687f77a2c422d96a961d3376b179bc
ARG SFUZZ_COMMIT
LABEL org.opencontainers.image.revision="${SFUZZ_COMMIT}" \
      org.opencontainers.image.source="https://github.com/apconole/Simple-Fuzzer"
COPY --from=sfuzz-build /src/sfuzz/sfuzz /usr/local/bin/sfuzz
COPY --from=sfuzz-build /src/sfuzz/LICENSING /usr/local/share/sfuzz/LICENSING
COPY run_sfuzz.sh sfuzz-tcp.cfg sfuzz-udp.cfg sfuzz-benign-tcp.cfg sfuzz-benign-udp.cfg /opt/sfuzz/
RUN chmod 755 /opt/sfuzz/run_sfuzz.sh /usr/local/bin/sfuzz
CMD ["/opt/sfuzz/run_sfuzz.sh", "victim", "attack-tcp"]
