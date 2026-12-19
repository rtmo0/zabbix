// SPDX-License-Identifier: AGPL-3.0-only
package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"net/url"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// TestStorageLive checks only the loopback ports of the optional local Compose stack.
func TestStorageLive(t *testing.T) {
	dir := os.Getenv("ZABBIX_TEST_STORAGE")
	if dir == "" {
		t.Skip("set ZABBIX_TEST_STORAGE to the generated storage directory")
	}
	dir, err := filepath.Abs(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Run("PostgreSQL", func(t *testing.T) {
		data, err := os.ReadFile(filepath.Join(dir, "portal-db.json"))
		var cfg databaseConfig
		if err != nil || json.Unmarshal(data, &cfg) != nil || cfg.Driver != "postgres" {
			t.Fatal("invalid local PostgreSQL configuration")
		}
		endpoint := url.URL{Scheme: "postgres", Host: "127.0.0.1:15432", Path: "/" + cfg.Database,
			User: url.UserPassword(cfg.User, cfg.Password)}
		endpoint.RawQuery = url.Values{"sslmode": {"verify-full"}, "sslrootcert": {filepath.Join(dir, "pg/server.crt")}}.Encode()
		db, err := sql.Open("postgres", endpoint.String())
		if err != nil {
			t.Fatal("invalid PostgreSQL connection settings")
		}
		defer db.Close()
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		var period string
		var hosts int
		var writable, passwords bool
		// Password hashes are readable only through portal_user, never from the users table itself.
		err = db.QueryRowContext(ctx, `SELECT value_str, (SELECT count(hostid) FROM hosts),
			has_table_privilege('hosts','UPDATE'), has_column_privilege('users','passwd','SELECT')
			FROM portal_history_period`).Scan(&period, &hosts, &writable, &passwords)
		if err != nil {
			t.Fatal(err)
		}
		if hosts == 0 || writable || passwords {
			t.Fatal("unexpected seed data or privileges")
		}
		t.Logf("verified TLS, hosts=%d, history period=%s", hosts, period)
	})
	t.Run("ClickHouse", func(t *testing.T) {
		ch, err := openHistory(filepath.Join(dir, "clickhouse.json"))
		if err != nil {
			t.Fatal(err)
		}
		ch.URL = "http://127.0.0.1:18123"
		for _, table := range []string{"history", "history_uint"} {
			if err := ch.latest(context.Background(), table, []any{"1"}, time.Now().Unix()-60,
				map[any]params{"1": {}}); err != nil {
				t.Errorf("%s: %v", table, err)
			}
		}
		if os.Getenv("ZABBIX_TEST_LIVE_AGENT") == "1" {
			// The bundled Zabbix server host has agent.ping at item 42237.
			const id = "42237"
			items := map[any]params{id: {}}
			if err := ch.latest(context.Background(), "history_uint", []any{id},
				time.Now().Add(-3*time.Minute).Unix(), items); err != nil {
				t.Fatal(err)
			}
			if items[id]["lastvalue"] != "1" {
				t.Fatal("no successful agent.ping in ClickHouse in the last three minutes")
			}
			t.Logf("agent.ping=1 at %s", items[id]["lastclock"])
		}
	})
}
