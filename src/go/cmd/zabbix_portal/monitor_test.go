//go:build cgo

// SPDX-License-Identifier: AGPL-3.0-only
package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestMonitoring(t *testing.T) {
	const origin = "https://rd.example.org:8443"
	st, s, _ := testStore(t)
	exec := func(statement string) {
		t.Helper()
		if _, err := st.db.Exec(statement); err != nil {
			t.Fatal(err)
		}
	}
	// No page rule and no default: every portal page is closed.
	exec("INSERT INTO portal_role_rule VALUES(4,'ui.default_access',0,'')")
	p := portal{store: st, origin: origin, sessions: map[string]entry{"cookie": {s, time.Now().Add(time.Hour)}}}
	h := p.handler(t.TempDir())
	post := func(body string, status int) string {
		t.Helper()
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
	exec("INSERT INTO portal_role_rule VALUES(4,'ui.monitoring.hosts',1,'')")
	var hosts struct {
		Rows   []params
		Source string
	}
	if err := json.Unmarshal([]byte(post(`{"page":"hosts","search":"b"}`, 200)), &hosts); err != nil || len(hosts.Rows) != 1 || hosts.Source != "" {
		t.Fatal("host search", err, hosts)
	}
	post(`{"page":"problems"}`, 403)
	post(`{"page":"latest","hostid":"1"}`, 403)
	post(`{"page":"events","hours":8760}`, 400)
	post(`{"page":"hosts","nopermissions":true}`, 400)
	post(`{"page":"latest"}`, 400)
	post(`{"page":"latest","hostid":"abc"}`, 400)
	// With the default open, a page is closed only by its own rule.
	exec("UPDATE portal_role_rule SET value_int=1 WHERE name='ui.default_access'; UPDATE portal_role_rule SET value_int=0 WHERE name='ui.monitoring.hosts'")
	post(`{"page":"hosts"}`, 403)
	if !strings.Contains(post(`{"page":"problems"}`, 200), `"Allowed"`) {
		t.Fatal("missing problem")
	}
	post(`{"page":"latest","hostid":"1"}`, 200)
	// A revoked page closes the next request.
	exec("INSERT INTO portal_role_rule VALUES(4,'ui.monitoring.problems',0,'')")
	post(`{"page":"problems"}`, 403)
}
