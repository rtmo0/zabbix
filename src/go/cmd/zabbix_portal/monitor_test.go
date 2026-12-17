// SPDX-License-Identifier: AGPL-3.0-only
package main

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestMonitoring(t *testing.T) {
	const origin = "https://rd.example.org:8443"
	var pages []params
	var calls []string
	var denyEvent bool
	var last params
	transport := roundTrip(func(req *http.Request) (*http.Response, error) {
		if req.Header.Get("Authorization") != "Bearer test-session" {
			t.Fatal("request did not use the operator session")
		}
		var rpc struct {
			Method string
			Params params
		}
		if err := json.NewDecoder(req.Body).Decode(&rpc); err != nil {
			t.Fatal(err)
		}
		var result any
		switch rpc.Method {
		case "user.get":
			result = []params{{"userid": "11", "roleid": "2", "username": "user"}}
		case "role.get":
			result = []params{{"roleid": "2", "rules": params{"ui": pages, "actions": []params{}}}}
		default:
			calls = append(calls, rpc.Method)
			last = rpc.Params
			switch rpc.Method {
			case "host.get":
				result = make([]params, 101)
			case "item.get":
				result = []params{{"itemid": "100", "lastvalue": "9.1"}}
			case "problem.get":
				result = []params{{"eventid": "9007199254740993", "severity": "4"}}
			case "event.get":
				if denyEvent {
					return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(`{"error":{"code":-32602}}`))}, nil
				}
				result = []params{{"eventid": "9007199254740993", "hosts": []params{{"name": "test pc"}}}}
			default:
				t.Fatal("unexpected method", rpc.Method)
			}
		}
		data, _ := json.Marshal(params{"result": result})
		return &http.Response{StatusCode: 200, Body: io.NopCloser(bytes.NewReader(data))}, nil
	})
	p := portal{api: api{"https://example.org/api_jsonrpc.php", &http.Client{Transport: transport}}, origin: origin, sessions: map[string]entry{
		"cookie": {session{ID: "test-session", User: "11"}, time.Now().Add(time.Hour)},
	}}
	h := p.handler(t.TempDir())
	post := func(body string, status int) string {
		t.Helper()
		calls = nil
		r := httptest.NewRequest("POST", origin+"/api/monitor", strings.NewReader(body))
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Origin", origin)
		r.AddCookie(&http.Cookie{Name: cookieName, Value: "cookie"})
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != status {
			t.Fatalf("%s: got %d want %d", body, w.Code, status)
		}
		return w.Body.String()
	}
	post(`{"page":"hosts"}`, 403)
	if len(calls) != 0 {
		t.Fatal("unprivileged data query")
	}
	pages = []params{{"name": "monitoring.hosts", "status": "1"}}
	var hosts struct {
		Rows []params
		More bool
	}
	if err := json.Unmarshal([]byte(post(`{"page":"hosts","search":"test"}`, 200)), &hosts); err != nil || len(hosts.Rows) != 100 || !hosts.More || last["searchByAny"] != true {
		t.Fatal("host limit or search")
	}
	post(`{"page":"problems"}`, 403)
	post(`{"page":"latest","hostid":"1"}`, 403)
	post(`{"page":"events","hours":8760}`, 400)
	post(`{"page":"hosts","nopermissions":true}`, 400)
	post(`{"page":"latest"}`, 400)
	post(`{"page":"latest","hostid":"abc"}`, 400)
	pages = []params{{"name": "monitoring.problems", "status": 1}, {"name": "monitoring.latest_data", "status": "1"}}
	if !strings.Contains(post(`{"page":"problems"}`, 200), "test pc") || strings.Join(calls, ",") != "problem.get,event.get" {
		t.Fatal("missing problem host")
	}
	denyEvent = true
	if !strings.Contains(post(`{"page":"problems"}`, 200), "9007199254740993") {
		t.Fatal("lost problems without event permission")
	}
	post(`{"page":"events","hours":24}`, 403)
	denyEvent = false
	post(`{"page":"events","hours":1,"hostid":"123"}`, 200)
	if last["hostids"].([]any)[0] != "123" || last["time_from"].(float64) < float64(time.Now().Unix()-3602) {
		t.Fatal("event filters")
	}
	post(`{"page":"latest","hostid":"123"}`, 200)
	if calls[0] != "item.get" || last["monitored"] != true || last["filter"] == nil {
		t.Fatal("item filters")
	}
	pages = nil
	post(`{"page":"latest","hostid":"123"}`, 403)
	if len(calls) > 0 {
		t.Fatal("revoked permission still effective")
	}
}
