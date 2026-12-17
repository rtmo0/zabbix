FROM ubuntu:24.04 AS build
RUN apt-get -o Acquire::Retries=3 update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
    build-essential autoconf automake libtool pkg-config libpq-dev libpcre2-dev libevent-dev \
    libcurl4-openssl-dev libssl-dev libxml2-dev zlib1g-dev ca-certificates
WORKDIR /src
COPY . .
RUN autoreconf -fi && ./configure --enable-server --enable-agent --with-postgresql --with-openssl \
    --with-libcurl --with-libxml2 && make -j2

FROM ubuntu:24.04
RUN apt-get -o Acquire::Retries=3 update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
    libpq5 libevent-core-2.1-7t64 libevent-extra-2.1-7t64 libevent-pthreads-2.1-7t64 \
    libcurl4t64 libxml2 ca-certificates && rm -rf /var/lib/apt/lists/* \
    && useradd --system --no-create-home zabbix
COPY --from=build /src/src/zabbix_server/zabbix_server /usr/sbin/
COPY --from=build /src/src/zabbix_agent/zabbix_agentd /usr/sbin/
COPY --from=build /src/src/zabbix_sender/zabbix_sender /usr/bin/
COPY deploy/remote-desktop/storage/server.sh /usr/local/bin/server.sh
RUN zabbix_server -V && zabbix_agentd -V
ENTRYPOINT ["/bin/sh", "/usr/local/bin/server.sh"]
