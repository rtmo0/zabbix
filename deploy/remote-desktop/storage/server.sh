#!/bin/sh
set -eu
install -d -m 0750 -o zabbix -g zabbix /run/zabbix
install -m 0400 -o zabbix /bootstrap/postgres.crt /run/zabbix/postgres.crt
umask 077
{
    printf '%s\n' 'LogType=console' 'PidFile=/run/zabbix/server.pid' 'SocketDir=/run/zabbix' 'EnableGlobalScripts=0'
    awk '/^DBHost=/{print "DBHost=postgres";next} /^DBPort=/{print "DBPort=5432";next} /^DBTLSCAFile=/{print "DBTLSCAFile=/run/zabbix/postgres.crt";next} {print}' /bootstrap/postgres.conf
    if [ -f /bootstrap/clickhouse.conf ]; then
        awk '{gsub("127[.]0[.]0[.]1:18123","clickhouse:8123");print}' /bootstrap/clickhouse.conf
    fi
} > /run/zabbix/server.conf
chown zabbix:zabbix /run/zabbix/server.conf
exec /usr/sbin/zabbix_server -f -c /run/zabbix/server.conf
