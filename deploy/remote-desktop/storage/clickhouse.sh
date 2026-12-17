#!/bin/bash
set -eu
install -o clickhouse -g clickhouse -m 0600 /bootstrap/input/admin /run/ch-private/
install -o clickhouse -g clickhouse -m 0600 /bootstrap/input/schema.sql /docker-entrypoint-initdb.d/
exec /entrypoint.sh
