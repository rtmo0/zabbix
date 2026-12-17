"""Prepare a fresh storage stack. Never connect to or migrate an existing database."""
import json
import os
from pathlib import Path
import secrets
import shutil
import subprocess
import tempfile

DEPLOY = Path(__file__).resolve().parents[1]
ROOT = DEPLOY.parents[1]


def save(file, value):
    with file.open("x", encoding="utf-8") as output:
        output.write(value + "\n")


def postgres(base):
    pg = base / "pg"
    pg.mkdir()
    owner, reader = secrets.token_hex(32), secrets.token_hex(32)
    save(pg / "admin", secrets.token_hex(32))
    subprocess.run(["openssl", "req", "-newkey", "rsa:2048", "-nodes", "-x509", "-days", "365",
                    "-subj", "/CN=postgres", "-addext", "subjectAltName=DNS:postgres,DNS:localhost,IP:127.0.0.1",
                    "-addext", "basicConstraints=critical,CA:FALSE", "-keyout", str(pg / "server.key"),
                    "-out", str(pg / "server.crt")], check=True, stderr=subprocess.PIPE)
    save(pg / "01-roles.sql", f"""CREATE ROLE zabbix LOGIN PASSWORD '{owner}';
CREATE ROLE zabbix_portal_reader LOGIN PASSWORD '{reader}';
ALTER DATABASE zabbix OWNER TO zabbix;
REVOKE CREATE ON SCHEMA public FROM PUBLIC;
GRANT USAGE, CREATE ON SCHEMA public TO zabbix;
GRANT USAGE ON SCHEMA public TO zabbix_portal_reader;
ALTER ROLE zabbix_portal_reader SET default_transaction_read_only = on;""")
    src = ROOT / "create/src"
    with (pg / "02-schema.sql").open("xb") as out:
        out.write(b"SET ROLE zabbix;\n")
        out.flush()  # The Perl subprocess writes directly to the same file descriptor.
        subprocess.run(["perl", "create/bin/gen_schema.pl", "postgresql"], cwd=ROOT, stdout=out, check=True)
    with (pg / "03-images.sql").open("xb") as out:
        out.write(b"SET ROLE zabbix;\n")
        with (ROOT / "database/postgresql/images.sql").open("rb") as images:
            shutil.copyfileobj(images, out)
    with tempfile.TemporaryFile() as inp, (pg / "04-data.sql").open("xb") as out:
        for path in [src / "data.tmpl", *sorted(src.glob("templates-*.tmpl")), src / "dashboards.tmpl"]:
            with path.open("rb") as part:
                shutil.copyfileobj(part, inp)
        inp.seek(0)
        out.write(b"SET ROLE zabbix;\n")
        out.flush()
        subprocess.run(["perl", "create/bin/gen_data.pl", "postgresql"], cwd=ROOT, stdin=inp, stdout=out, check=True)
    save(pg / "05-reader.sql", "SET ROLE zabbix;\n" + (DEPLOY / "database/postgres.sql").read_text())
    save(base / "portal-db.json", json.dumps(dict(driver="postgres", host="postgres", port=5432,
         database="zabbix", user="zabbix_portal_reader", password=reader, bundledCA=True)))
    save(base / "postgres.conf", f"""DBHost=127.0.0.1
DBPort=15432
DBName=zabbix
DBUser=zabbix
DBPassword={owner}
DBTLSConnect=verify_full
DBTLSCAFile=/etc/zabbix/storage-postgres.crt""")
    save(base / "postgres.php", f"""<?php
$DB['TYPE'] = 'POSTGRESQL';
$DB['SERVER'] = '127.0.0.1';
$DB['PORT'] = '15432';
$DB['DATABASE'] = 'zabbix';
$DB['USER'] = 'zabbix';
$DB['PASSWORD'] = '{owner}';
$DB['ENCRYPTION'] = true;
$DB['CA_FILE'] = '/etc/zabbix/storage-postgres.crt';
$DB['VERIFY_HOST'] = true;""")


def clickhouse(base):
    ch = base / "ch"
    ch.mkdir()
    save(ch / "admin", secrets.token_hex(32))
    writer, reader, web = (secrets.token_hex(32) for _ in range(3))
    with (ch / "schema.sql").open("xb") as sql:
        sql.write(b"CREATE DATABASE IF NOT EXISTS zabbix;\n")
        sql.flush()
        for script in ("history_all.sh", "otel_all.sh"):
            subprocess.run([str(ROOT / "database/clickhouse" / script), "--print-sql", "-d", "zabbix"],
                           check=True, stdout=sql)
        sql.write(f"""CREATE USER zabbix_writer IDENTIFIED WITH sha256_password BY '{writer}';
CREATE USER zabbix_reader IDENTIFIED WITH sha256_password BY '{reader}';
CREATE USER zabbix_web IDENTIFIED WITH sha256_password BY '{web}';
GRANT SELECT, INSERT ON zabbix.* TO zabbix_writer;
GRANT SELECT ON zabbix.* TO zabbix_web;
GRANT SELECT ON zabbix.history TO zabbix_reader;
GRANT SELECT ON zabbix.history_uint TO zabbix_reader;
""".encode())
    save(base / "clickhouse.json", json.dumps(dict(url="http://clickhouse:8123", database="zabbix",
         user="zabbix_reader", password=reader)))
    url = "http://127.0.0.1:18123"
    params = f"url={url},db=zabbix,username=zabbix_writer,password={writer}"
    save(base / "clickhouse.conf", f"""HistoryProvider=clickhouse;value_types="uint,dbl,str,log,text,json",{params}
TelemetryProvider=clickhouse;{params}""")
    save(base / "clickhouse.php", f"""<?php
$provider = ['provider' => 'clickhouse', 'url' => '{url}', 'db' => 'zabbix',
    'username' => 'zabbix_web', 'password' => '{web}'];
$HISTORY_PROVIDERS[] = ['types' => ['uint', 'dbl', 'str', 'log', 'text', 'json']] + $provider;
$TELEMETRY_PROVIDERS[] = $provider;
unset($provider);""")


def prepare(state):
    os.umask(0o077)
    state.mkdir(exist_ok=True)
    target = state / "storage"
    if target.exists():
        raise FileExistsError("Storage configuration already exists. Credentials preserved.")
    with tempfile.TemporaryDirectory(dir=state) as work:
        base = Path(work)
        postgres(base)
        clickhouse(base)
        base.rename(target)


if __name__ == "__main__":
    try:
        prepare(DEPLOY / "state")
    except (OSError, subprocess.CalledProcessError) as error:
        raise SystemExit(str(error))
    print("Storage configuration ready in state/storage. No services started.")
