# Telnet victim: BusyBox telnetd on a pinned Alpine base. admin:admin is a throwaway
# lab-only account chosen because that pair is in Mirai's public credential table; it is not a secret.
FROM alpine:3.20@sha256:d9e853e87e55526f6b2917df91a2115c36dd7c696a35be12163d44e6e2a4b6bc
RUN apk add --no-cache 'busybox-extras~1.36' \
    && adduser -D -s /bin/sh admin \
    && echo 'admin:admin' | chpasswd \
    && printf 'cyberlab telnet victim\\n' > /etc/issue
EXPOSE 23
CMD ["telnetd", "-F", "-p", "23", "-l", "/bin/login"]
