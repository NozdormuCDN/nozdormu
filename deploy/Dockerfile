FROM debian:13-slim
COPY ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
COPY nozdormu-dns /usr/local/bin/nozdormu-dns
RUN chmod 0755 /usr/local/bin/nozdormu-dns
EXPOSE 53/udp 53/tcp 9153/tcp
ENTRYPOINT ["/usr/local/bin/nozdormu-dns"]
