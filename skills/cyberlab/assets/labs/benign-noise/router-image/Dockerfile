# NAT router image for the benign-noise lab's tls-retry-reset-nat mode: iptables and iproute2 only
# (router.sh is bind-mounted). Pinned like assets/tools/Dockerfile: the base by digest, each package to
# its Alpine 3.20 release line.
FROM alpine:3.20@sha256:d9e853e87e55526f6b2917df91a2115c36dd7c696a35be12163d44e6e2a4b6bc
RUN apk add --no-cache 'iptables~1.8' 'iproute2~6.9'
