# Build from the repository root:
#   docker build -f src/go/conf/remote_gateway/Dockerfile -t zabbix-remote-gateway .
FROM golang:1.25 AS build
WORKDIR /src
COPY src/go/ ./src/go/
WORKDIR /src/src/go
RUN CGO_ENABLED=0 go build \
    -ldflags "-X main.applicationName=zabbix_remote_gateway -X main.confDefault=/etc/zabbix/zabbix_remote_gateway.conf" \
    -o /out/zabbix_remote_gateway golang.zabbix.com/agent2/cmd/zabbix_remote_gateway

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/zabbix_remote_gateway /usr/sbin/zabbix_remote_gateway
# Supply the gateway configuration at runtime only.
# Run as uid/gid 65532 (nonroot). Mount read-only, files must be readable by 65532
# (owner 65532 mode 0400 or group 65532 mode 0440 on the host), e.g.:
#   -v /srv/rdgw/zabbix_remote_gateway.conf:/etc/zabbix/zabbix_remote_gateway.conf:ro
#   -v /srv/rdgw/tls:/etc/zabbix/tls:ro      (TLSCertFile/TLSKeyFile point to /etc/zabbix/tls/...)
# The config must set LogType=console and ListenWeb=0.0.0.0:10061 (inside the container).
# Publish 10061 only to the reverse proxy: -p 127.0.0.1:10061:10061 ; 10060 for agents: -p 10060:10060
EXPOSE 10060 10061
USER nonroot
ENTRYPOINT ["/usr/sbin/zabbix_remote_gateway"]
