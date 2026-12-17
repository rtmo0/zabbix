// SPDX-License-Identifier: AGPL-3.0-only
package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

func connect(t *testing.T, a *api, write bool) *mcp.ClientSession {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	t.Cleanup(cancel)
	left, right := mcp.NewInMemoryTransports()
	srv, err := a.server(write).Connect(ctx, left, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { srv.Close() })
	c := mcp.NewClient(&mcp.Implementation{Name: "test", Version: "1"}, nil)
	session, err := c.Connect(ctx, right, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { session.Close() })
	return session
}
func TestTools(t *testing.T) {
	var writes atomic.Int32
	mock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer test" {
			t.Error("wrong authorization")
		}
		var q struct {
			Method string
			Params fields
		}
		if err := json.NewDecoder(r.Body).Decode(&q); err != nil {
			t.Error(err)
			return
		}
		var result any
		switch q.Method {
		case "host.create":
			writes.Add(1)
			b, _ := json.Marshal(q.Params)
			want := `{"groups":[{"groupid":"4"}],"host":"pc-1","interfaces":[{"dns":"pc-1.example","ip":"","main":1,"port":"10050","type":1,"useip":0}],"templates":[{"templateid":"12"}]}`
			if string(b) != want {
				t.Errorf("unexpected create: %s", b)
			}
			result = fields{"hostids": []string{"42"}}
		case "event.get", "item.get", "problem.get":
			if q.Params["countOutput"] != true {
				t.Error("not a count")
			}
			result = "123"
		default:
			t.Errorf("unexpected method %s", q.Method)
		}
		json.NewEncoder(w).Encode(fields{"id": 1, "jsonrpc": "2.0", "result": result})
	}))
	defer mock.Close()
	a, _ := newAPI(mock.URL, "test")
	ctx := context.Background()
	ro := connect(t, a, false)
	tools, err := ro.ListTools(ctx, nil)
	if err != nil || len(tools.Tools) != 7 {
		t.Fatalf("tools: %v", err)
	}
	for _, tool := range tools.Tools {
		if !tool.Annotations.ReadOnlyHint {
			t.Fatal(tool.Name)
		}
	}
	req := &mcp.CallToolParams{Name: "zabbix_create_device", Arguments: fields{"host": "pc-1", "address": "pc-1.example", "groupid": "4", "templateid": "12"}}
	if r, err := ro.CallTool(ctx, req); err == nil && !r.IsError {
		t.Fatal("write allowed")
	}
	rw := connect(t, a, true)
	r, err := rw.CallTool(ctx, req)
	if err != nil || r.IsError || fmt.Sprint(r.StructuredContent.(map[string]any)["hostid"]) != "42" {
		t.Fatalf("create: %v %v", r, err)
	}
	req.Arguments = fields{"host": "pc-1", "address": "https://bad", "groupid": "4"}
	if r, err = rw.CallTool(ctx, req); err == nil && !r.IsError {
		t.Fatal("bad address accepted")
	}
	if writes.Load() != 1 {
		t.Fatal("unexpected writes")
	}
	r, err = ro.CallTool(ctx, &mcp.CallToolParams{Name: "zabbix_report", Arguments: fields{"hours": 24}})
	if err != nil || r.IsError || fmt.Sprint(r.StructuredContent.(map[string]any)["new_incidents"]) != "123" {
		t.Fatalf("report: %v %v", r, err)
	}
}
func TestEndpoint(t *testing.T) {
	for _, s := range []string{"http://example.org", "https://user:pass@example.org", "file:///tmp/url", "https://example.org/?token=x"} {
		if _, err := newAPI(s, "token"); err == nil {
			t.Error(s)
		}
	}
}

func TestPrivateToken(t *testing.T) {
	path := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(path, []byte("example\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if got, err := readToken("", path); err != nil || got != "example" {
		t.Fatal("private token rejected")
	}
	if _, err := readToken("other", path); err == nil {
		t.Fatal("ambiguous token accepted")
	}
	if err := os.Chmod(path, 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := readToken("", path); err == nil {
		t.Fatal("public token file accepted")
	}
}

func TestIncidentWindow(t *testing.T) {
	mock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Method string
			Params fields
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			t.Error(err)
			return
		}
		p := req.Params
		if req.Method != "event.get" || fmt.Sprint(p["hostids"]) != "[42]" || fmt.Sprint(p["value"]) != "[1]" ||
			p["time_till"].(float64)-p["time_from"].(float64) != 7200 {
			t.Error("wrong incident scope")
		}
		json.NewEncoder(w).Encode(fields{"result": make([]fields, 101)})
	}))
	defer mock.Close()
	a, _ := newAPI(mock.URL, "test")
	out, err := a.incidents(context.Background(), period{Host: "42", Hours: 2})
	if err != nil || out["more"] != true || len(out["rows"].([]fields)) != 100 {
		t.Fatal("incident limit")
	}
	if _, err := a.incidents(context.Background(), period{Hours: 721}); err == nil {
		t.Fatal("invalid hours accepted")
	}
}
