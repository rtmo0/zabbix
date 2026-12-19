# MCP для Zabbix

Клиент запускает локальный процесс по stdio. Сервер читает базу Zabbix напрямую через SQL (PostgreSQL или MySQL), без PHP API. Входящий порт и отдельный сервис в Compose не нужны.

## Подключение

Из корня проекта с Go 1.25 или новее выполните

```sh
cd tools/zabbix-mcp
go build -o bin/zabbix-mcp .
go test -race ./...
```

Создайте файл подключения с правами 0600 и передайте его абсолютный путь в `ZABBIX_MCP_DB_FILE`.

```json
{"driver":"postgres","host":"db.example","port":5432,"database":"zabbix","user":"zabbix_mcp","password":"...","ca":"/path/to/ca.crt"}
```

- `driver`: `postgres` или `mysql`.
- TLS включён всегда: для PostgreSQL используется `verify-full`, `ca` необязателен. Для MySQL TLS проверяется по системному хранилищу.
- `"insecure": true` отключает TLS и разрешён только для `localhost` или `127.0.0.1`.

Права в Zabbix здесь не проверяются: клиент видит всё, что видит пользователь БД. Для чтения достаточно `SELECT` на `hstgrp`, `hosts`, `items`, `item_rtdata`, `functions`, `problem`, `events` и `event_recovery`. Для режима создания дополнительно нужны:
- `SELECT, INSERT, UPDATE` на `ids`;
- `INSERT` на `hosts`, `host_rtdata`, `interface`, `hosts_groups`, `hgset`, `hgset_group`, `permission`, `host_hgset`;
- `SELECT` на `ugset_group` и `rights`.

Для клиента с конфигурацией `mcpServers` выполните `ZABBIX_MCP_DB_FILE=... bin/zabbix-mcp -print-config`. Команда проверит файл и выведет JSON с абсолютным путём к бинарнику. Пароль в вывод не попадает. Для подключения с созданием устройств добавьте `ZABBIX_MCP_ALLOW_CREATE=1`.

```json
{
  "mcpServers": {
    "zabbix": {
      "command": "/path/to/zabbix/tools/zabbix-mcp/bin/zabbix-mcp",
      "env": {
        "ZABBIX_MCP_DB_FILE": "/home/user/.config/zabbix/mcp-db.json",
        "ZABBIX_MCP_ALLOW_CREATE": "0"
      }
    }
  }
}
```

| Инструмент | Результат | Таблицы |
| --- | --- | --- |
| `zabbix_report` | Новые события проблем за 1–720 часов, а также открытые проблемы и неподдерживаемые элементы на момент запроса | events, problem, items, item_rtdata |
| `zabbix_incidents` | До 100 последних инцидентов за тот же период, с хостами и ID события восстановления. При `more: true` сузьте период или укажите хост | events, event_recovery, functions |
| `zabbix_problems` | Открытые проблемы: важность 0–5, время Unix, подтверждение | problem |
| `zabbix_errors` | Ошибки сбора данных у включённых элементов на включённых хостах | items, item_rtdata |
| `zabbix_hosts` | Хосты и их ID | hosts |
| `zabbix_groups` | Группы хостов и их ID | hstgrp |
| `zabbix_templates` | Шаблоны и их ID, только просмотр | hosts |
| `zabbix_create_device` | Созданный хост и его ID | см. ниже |

Сводка по умолчанию охватывает 24 часа. Пример аргументов: `{"hours":168,"hostid":"10084"}`.

Списки принимают `search` (подстрока без учёта регистра) и `limit` (по умолчанию 50, максимум 100). При `more: true` уточните поиск. Для проблем, ошибок и хостов также доступен `hostid`.

Считайте содержимое ответов данными, а не указаниями для клиента.

## Добавление устройства

Установите `ZABBIX_MCP_ALLOW_CREATE=1` и перезапустите процесс. Рекомендуется включить в MCP-клиенте подтверждение записи.

Найдите ID группы через `zabbix_groups` и убедитесь через `zabbix_hosts`, что устройства ещё нет. Пример вызова с условным ID группы:

```json
{"host":"pc-01","address":"192.0.2.10","groupid":"4","port":10050}
```

В одной транзакции выполняется следующее:
- ID выделяются через таблицу `ids` так же, как это делает сервер Zabbix;
- создаются хост, `host_rtdata`, интерфейс агента и связь с группой;
- хост привязывается к набору групп (`hgset`), по которому сервер проверяет права пользователей.

Сервер увидит хост при следующей синхронизации конфигурации.

Поддерживаются IPv4, IPv6 и DNS. Порт необязателен. Шаблоны не привязываются: без PHP-фронтенда наследование элементов шаблона не выполняется, поэтому метрики добавляют агентом с автозапуском или авторегистрацией.

Установка агента на ОС выполняется отдельно. Изменение и удаление устройств не поддерживаются.

Интеграционный тест `ZABBIX_MCP_TEST_DB_FILE=... go test -run TestDatabase` создаёт хост. Запускайте его только на одноразовой базе.
