import json
from pathlib import Path
import tempfile
import unittest

from prepare_storage import prepare


class StorageTest(unittest.TestCase):
    def test_initialization(self):
        with tempfile.TemporaryDirectory() as work:
            state = Path(work)
            prepare(state)
            storage = state / "storage"
            pg = storage / "pg"
            ch = storage / "ch"
            for name in ("02-schema.sql", "03-images.sql", "04-data.sql", "05-reader.sql"):
                with (pg / name).open() as sql_file:
                    self.assertEqual(sql_file.readline(), "SET ROLE zabbix;\n")
            self.assertIn("CREATE TABLE hosts", (pg / "02-schema.sql").read_text())
            self.assertIn("INSERT INTO users ", (pg / "04-data.sql").read_text())
            self.assertIn("CREATE VIEW portal_identity", (pg / "05-reader.sql").read_text())
            sql = (ch / "schema.sql").read_text()
            self.assertTrue(sql.startswith("CREATE DATABASE IF NOT EXISTS zabbix;\n"))
            self.assertEqual(sql.count("CREATE TABLE "), 12)
            self.assertIn("clock_ns DateTime64(9)", sql)
            self.assertIn("otel_metrics_gauge", sql)
            self.assertNotIn("$CH_", sql)
            self.assertIn("HistoryProvider=clickhouse;", (storage / "clickhouse.conf").read_text())
            self.assertIn("TelemetryProvider=clickhouse;", (storage / "clickhouse.conf").read_text())
            for config, init, admin in [("portal-db.json", pg / "01-roles.sql", pg / "admin"),
                                        ("clickhouse.json", ch / "schema.sql", ch / "admin")]:
                data = json.loads((storage / config).read_text())
                self.assertIn(data["password"], init.read_text())
                self.assertNotEqual(data["password"], admin.read_text().strip())
                self.assertNotIn(data["password"], (storage / "clickhouse.conf").read_text())
            for path in storage.rglob("*"):
                self.assertEqual(path.stat().st_mode & 0o077, 0)
            original = (pg / "admin").read_bytes()
            with self.assertRaises(FileExistsError):
                prepare(state)
            self.assertEqual(original, (pg / "admin").read_bytes())


if __name__ == "__main__":
    unittest.main()
