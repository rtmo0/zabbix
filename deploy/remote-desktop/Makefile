# Run from deploy/remote-desktop after prepare.py init.
.DEFAULT_GOAL := up
STORAGE = docker compose -f storage/compose.yaml
APPLICATION = $(STORAGE) -f storage/application.yaml
APPLICATION_CH = $(APPLICATION) -f storage/application-ch.yaml --profile clickhouse
.PHONY: app-build app-pg app-ch app-ps app-stop

app-build:
	$(APPLICATION) build server web

app-pg: app-build
	@test -s state/storage/pg/05-reader.sql
	$(APPLICATION) up -d --wait --no-build

app-ch: app-build
	@test -s state/storage/ch/schema.sql
	$(APPLICATION_CH) up -d --wait --no-build

app-ps:
	$(APPLICATION_CH) ps

app-stop:
	$(APPLICATION_CH) stop agent web server

STACK = docker compose -f compose.yaml -f portal.yaml -f storage/portal.yaml
.PHONY: storage-init storage-pg storage-ch storage-down portal-pg portal-ch

storage-init:
	python3 -B storage/prepare_storage.py

storage-pg:
	@test -s state/storage/pg/05-reader.sql
	$(STORAGE) up -d --wait postgres

storage-ch:
	@test -s state/storage/ch/schema.sql
	$(STORAGE) --profile clickhouse up -d --wait

storage-down:
	$(APPLICATION_CH) down

portal-pg: check
	@test -s state/storage/portal-db.json && test -s state/portal-token
	$(STACK) config -q
	$(STACK) up --build -d --wait

portal-ch: check
	@test -s state/storage/portal-db.json && test -s state/storage/clickhouse.json && test -s state/portal-token
	$(STACK) -f storage/history.yaml config -q
	$(STACK) -f storage/history.yaml up --build -d --wait

.PHONY: up agent check down portal portal-down portal-db
PORTAL_DB_COMPOSE = docker compose -f compose.yaml -f portal.yaml -f database.yaml

portal-db: check
	@test -s state/portal-token && test -s state/portal-db.json || \
		{ echo 'Missing portal credentials. See database/README.md'; exit 1; }
	$(PORTAL_DB_COMPOSE) config -q
	$(PORTAL_DB_COMPOSE) up --build -d --wait

portal: check
	@test -s state/portal-token
	docker compose -f compose.yaml -f portal.yaml config -q
	docker compose -f compose.yaml -f portal.yaml up --build -d --wait

portal-down:
	docker compose -f compose.yaml -f portal.yaml down
up: check
	docker compose up --build -d --wait

check:
	@test -s state/gateway/zabbix_remote_gateway.conf && test -s state/web/server.key || \
		{ echo 'Run python3 prepare.py init <gateway-dns> <host> first'; exit 1; }
	docker compose config -q

agent:
	docker build --target bundle -f Agent.Dockerfile --output type=local,dest=out ../..

down:
	docker compose down
