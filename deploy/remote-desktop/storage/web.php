<?php
require __DIR__.'/zabbix.conf.php.example';
require '/run/zabbix/postgres.php';
$DB['SERVER'] = 'postgres';
$DB['PORT'] = '5432';
$DB['CA_FILE'] = '/run/zabbix/postgres.crt';
$ZBX_SERVER = 'server';
$ZBX_SERVER_PORT = '10051';
$ZBX_SERVER_NAME = 'Zabbix · Colima';
if (file_exists('/run/zabbix/clickhouse.php')) {
    require '/run/zabbix/clickhouse.php';
    $HISTORY_PROVIDERS[0]['url'] = 'http://clickhouse:8123';
    $TELEMETRY_PROVIDERS[0]['url'] = 'http://clickhouse:8123';
}
if (file_exists('/run/zabbix/frontend.php')) {
    require '/run/zabbix/frontend.php';
}
