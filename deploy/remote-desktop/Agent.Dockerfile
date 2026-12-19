FROM golang:1.25-bookworm AS build
RUN apt-get update && apt-get install -y --no-install-recommends \
    autoconf automake libtool libpcre2-dev libssl-dev zlib1g-dev pkg-config && rm -rf /var/lib/apt/lists/*
WORKDIR /src
COPY . .
RUN autoreconf -fi && ./configure --enable-agent2 --with-openssl --sysconfdir=/etc/zabbix \
    && make -j2 && src/go/bin/zabbix_agent2 -V

FROM scratch AS bundle
COPY --from=build /src/src/go/bin/zabbix_agent2 /zabbix_agent2
COPY deploy/remote-desktop/install-x11.sh deploy/remote-desktop/*.service /
