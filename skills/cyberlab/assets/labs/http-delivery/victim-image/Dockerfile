# Apache web victim for the http-delivery lab, on a digest-pinned Debian 12 base (the dataset's T1189
# tool is Apache). It serves an HTA drive-by page, an INERT executable stub (an MZ header followed by
# text and no code), a cloned login page with a double-extension inert payload, and an INERT CGI
# web-shell stand-in that only echoes a fixed string (it never executes anything). No secrets.
FROM debian:12-slim@sha256:734a72b3d6142a71993b4bc580ca01d8ca687f77a2c422d96a961d3376b179bc
ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update \
 && apt-get install -y --no-install-recommends apache2=2.4.71-1~deb12u1 bash=5.2.15-2+b13 \
 && rm -rf /var/lib/apt/lists/* \
 && a2enmod cgid >/dev/null
COPY site/ /var/www/html/
COPY cgi/shell.cgi /usr/lib/cgi-bin/shell.cgi
COPY apache-lab.conf /etc/apache2/conf-enabled/lab.conf
RUN chmod 0755 /usr/lib/cgi-bin/shell.cgi \
 && printf 'MZ\220\000 INERT lab stub -- not a real executable, no code, no payload.\n' > /var/www/html/payload.exe \
 && cp /var/www/html/payload.exe /var/www/html/invoice.pdf.exe
LABEL org.opencontainers.image.title="http-delivery apache web victim"
EXPOSE 80
CMD ["bash","-c","mkdir -p /var/run/apache2/socks && . /etc/apache2/envvars && exec apache2 -D FOREGROUND"]
