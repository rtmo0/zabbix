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
COPY src/go/conf/zabbix_remote_gateway.conf /etc/zabbix/zabbix_remote_gateway.conf
# Mount a config with LogType=console, ListenWeb=0.0.0.0:10061, TLS files and secrets:
#   -v ./zabbix_remote_gateway.conf:/etc/zabbix/zabbix_remote_gateway.conf:ro
# Publish 10061 only to the reverse proxy (e.g. -p 127.0.0.1:10061:10061).
EXPOSE 10060 10061
USER nonroot
ENTRYPOINT ["/usr/sbin/zabbix_remote_gateway"]
