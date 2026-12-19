// SPDX-License-Identifier: AGPL-3.0-only
package main

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

func connect(t *testing.T, z *zbx, write bool) *mcp.ClientSession {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	t.Cleanup(cancel)
	left, right := mcp.NewInMemoryTransports()
	srv, err := z.server(write).Connect(ctx, left, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { srv.Close() })
	session, err := mcp.NewClient(&mcp.Implementation{Name: "test", Version: "1"}, nil).Connect(ctx, right, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { session.Close() })
	return session
}

func TestToolsAndWriteGate(t *testing.T) {
	z := &zbx{driver: "postgres"}
	ctx := context.Background()
	ro := connect(t, z, false)
	tools, err := ro.ListTools(ctx, nil)
	if err != nil || len(tools.Tools) != 7 {
		t.Fatalf("tools: %v", err)
	}
	for _, tool := range tools.Tools {
		if !tool.Annotations.ReadOnlyHint {
			t.Fatal(tool.Name)
		}
	}
	req := &mcp.CallToolParams{Name: "zabbix_create_device", Arguments: fields{"host": "pc-1", "address": "pc-1.example", "groupid": "4"}}
	if r, err := ro.CallTool(ctx, req); err == nil && !r.IsError {
		t.Fatal("write allowed")
	}
	rw := connect(t, z, true)
	for _, bad := range []fields{
		{"host": "pc-1", "address": "https://bad", "groupid": "4"},
		{"host": "pc-1", "address": "10.0.0.1", "groupid": "x"},
		{"host": " pc", "address": "10.0.0.1", "groupid": "4"},
		{"host": "pc-1", "address": "10.0.0.1", "groupid": "4", "port": 70000},
	} {
		req.Arguments = bad
		if r, err := rw.CallTool(ctx, req); err == nil && !r.IsError {
			t.Fatalf("accepted %v", bad)
		}
	}
}

func TestValidation(t *testing.T) {
	z := &zbx{driver: "postgres"}
	if _, err := z.incidents(context.Background(), period{Hours: 721}); err == nil {
		t.Fatal("invalid hours accepted")
	}
	if _, err := z.list(context.Background(), "groups", query{Host: "1"}); err == nil {
		t.Fatal("hostid on groups accepted")
	}
	if _, err := z.list(context.Background(), "hosts", query{Limit: 101}); err == nil {
		t.Fatal("limit accepted")
	}
	d := device{Host: "pc", Address: "pc.example", Group: "4"}
	if useip, ip, dns, err := d.check(); err != nil || useip != 0 || ip != "" || dns != "pc.example" || d.Port != 10050 {
		t.Fatal("dns device")
	}
	if got := z.bind("a=? AND b=?"); got != "a=$1 AND b=$2" {
		t.Fatal(got)
	}
	if like(`50%_a\`) != `%50\%\_a\\%` {
		t.Fatal(like(`50%_a\`))
	}
}

func TestConfigFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "db.json")
	write := func(body string, mode os.FileMode) {
		if err := os.WriteFile(path, []byte(body), mode); err != nil {
			t.Fatal(err)
		}
		os.Chmod(path, mode)
	}
	write(`{"driver":"postgres","host":"127.0.0.1","port":5432,"database":"zabbix","user":"z","password":"p","insecure":true}`, 0600)
	c, err := readConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	if s, _ := dsn(c); s != "postgres://z:p@127.0.0.1:5432/zabbix?connect_timeout=5&sslmode=disable" {
		t.Fatal(s)
	}
	write(`{"driver":"postgres","host":"db.example","port":5432,"database":"zabbix","user":"z","insecure":true}`, 0600)
	if _, err := readConfig(path); err == nil {
		t.Fatal("insecure remote accepted")
	}
	write(`{"driver":"sqlite","host":"h","port":1,"database":"d","user":"u"}`, 0600)
	if _, err := readConfig(path); err == nil {
		t.Fatal("driver accepted")
	}
	write(`{"driver":"mysql","host":"h","port":1,"database":"d","user":"u"}`, 0644)
	if _, err := readConfig(path); err == nil {
		t.Fatal("public file accepted")
	}
}

// TestDatabase runs against a disposable Zabbix database named by ZABBIX_MCP_TEST_DB_FILE.
// It creates a host, so never point it at production.
func TestDatabase(t *testing.T) {
	path := os.Getenv("ZABBIX_MCP_TEST_DB_FILE")
	if path == "" {
		t.Skip("ZABBIX_MCP_TEST_DB_FILE not set")
	}
	z, err := open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer z.db.Close()
	ctx := context.Background()
	for _, kind := range []string{"groups", "templates", "hosts", "errors", "problems"} {
		if _, err := z.list(ctx, kind, query{Search: "a"}); err != nil {
			t.Fatal(kind, err)
		}
	}
	if _, err := z.incidents(ctx, period{Hours: 720}); err != nil {
		t.Fatal(err)
	}
	if _, err := z.report(ctx, period{Hours: 24}); err != nil {
		t.Fatal(err)
	}
	groups, err := z.list(ctx, "groups", query{Search: "linux"})
	if err != nil || len(groups["rows"].([]fields)) == 0 {
		t.Fatal("no Linux group", err)
	}
	group := fmt.Sprint(groups["rows"].([]fields)[0]["groupid"])
	name := fmt.Sprintf("mcp-test-%d", time.Now().UnixNano())
	out, err := z.create(ctx, device{Host: name, Address: "192.0.2.10", Group: group})
	if err != nil {
		t.Fatal(err)
	}
	hostid := out["hostid"]
	var n int
	if err = z.db.QueryRow(z.bind("SELECT COUNT(*) FROM hosts h JOIN interface i ON i.hostid=h.hostid JOIN hosts_groups g ON g.hostid=h.hostid"+
		" JOIN host_hgset s ON s.hostid=h.hostid JOIN host_rtdata r ON r.hostid=h.hostid WHERE h.hostid=?"), hostid).Scan(&n); err != nil || n != 1 {
		t.Fatal("host rows", n, err)
	}
	if _, err := z.create(ctx, device{Host: name, Address: "192.0.2.10", Group: group}); err == nil {
		t.Fatal("duplicate accepted")
	}
	if list, _ := z.list(ctx, "hosts", query{Host: fmt.Sprint(hostid)}); len(list["rows"].([]fields)) != 1 {
		t.Fatal("created host not listed")
	}
}
