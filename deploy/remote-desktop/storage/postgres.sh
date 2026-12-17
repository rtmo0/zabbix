#!/bin/sh
set -eu
cd /bootstrap/input
install -o postgres -g postgres -m 0600 admin server.crt server.key /run/pg-private/
install -o postgres -g postgres -m 0600 ./*.sql /docker-entrypoint-initdb.d/
cd /
exec /usr/local/bin/docker-entrypoint.sh postgres -c ssl=on \
    -c ssl_cert_file=/run/pg-private/server.crt -c ssl_key_file=/run/pg-private/server.key
