#!/bin/sh
set -eu
install -d -m 0750 -o www-data -g www-data /run/zabbix
for file in /bootstrap/*; do
    install -m 0400 -o www-data "$file" /run/zabbix/
done
exec apache2ctl -D FOREGROUND
