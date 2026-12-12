FROM alpine:3.22
RUN apk add --no-cache iptables
COPY --chmod=755 firewall.sh /firewall.sh
ENTRYPOINT ["/firewall.sh"]
CMD ["run"]
