//go:build cgo

// SPDX-License-Identifier: AGPL-3.0-only
package main

import (
	"bytes"
	"encoding/json"
	rd "golang.zabbix.com/agent2/pkg/remotedesktop"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/bcrypt"
)

func TestPortal(t *testing.T) {
	const origin = "https://rd.example.org:8443"
	st, _, _ := testStore(t)
	hash, _ := bcrypt.GenerateFromPassword([]byte("test"), bcrypt.MinCost)
	exec := func(statement string, args ...any) {
		t.Helper()
		if _, err := st.db.Exec(statement, args...); err != nil {
			t.Fatal(err)
		}
	}
	exec(`INSERT INTO portal_user VALUES(42,'operator',?,2,1);
 INSERT INTO portal_role_rule VALUES(2,'ui.default_access',1,''),(2,'actions.remote_desktop_view',1,'');
 INSERT INTO hosts VALUES(7,'ПК','office',0,0,0); INSERT INTO host_hgset VALUES(7,70);
 INSERT INTO permission VALUES(420,70,2); INSERT INTO user_ugset VALUES(42,420);
 INSERT INTO host_tag VALUES(7,'device','computer')`, string(hash))
	setRule := func(name string, on bool) {
		exec("DELETE FROM portal_role_rule WHERE roleid=2 AND name=?", name)
		if on {
			exec("INSERT INTO portal_role_rule VALUES(2,?,1,'')", name)
		}
	}
	setWritable := func(on bool) {
		perm := 2
		if on {
			perm = 3
		}
		exec("UPDATE permission SET permission=? WHERE ugsetid=420", perm)
	}
	setKind := func(kinds ...string) {
		exec("DELETE FROM host_tag WHERE hostid=7")
		for _, k := range kinds {
			exec("INSERT INTO host_tag VALUES(7,'device',?)", k)
		}
	}
	p := portal{store: st, sessions: map[string]entry{}, origin: origin, secret: bytes.Repeat([]byte{1}, 32), gateway: "rd.example.org:10060"}
	handler := p.handler(t.TempDir())
	var cookie *http.Cookie
	post := func(path, body, source string, want int) *httptest.ResponseRecorder {
		t.Helper()
		r := httptest.NewRequest("POST", origin+"/api/"+path, strings.NewReader(body))
		r.Header.Set("Origin", source)
		r.Header.Set("Content-Type", "application/json")
		if cookie != nil {
			r.AddCookie(cookie)
		}
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		if w.Code != want {
			t.Fatalf("%s: got %d want %d", path, w.Code, want)
		}
		if strings.Contains(w.Body.String(), "$2a$") {
			t.Fatal("password hash leak")
		}
		return w
	}
	const login = `{"username":"operator","password":"test"}`
	const view = `{"hostid":"7","mode":"view","host":"other","userid":"1"}`
	const control = `{"hostid":"7","mode":"control"}`
	post("login", login, "https://other.example.org", 403)
	post("computers", "{}", origin, 401)
	post("login", `{"username":"operator","password":"wrong"}`, origin, 401)
	post("login", `{"username":"nobody","password":"test"}`, origin, 401)
	cookie = post("login", login, origin, 204).Result().Cookies()[0]
	if !cookie.Secure || !cookie.HttpOnly || cookie.SameSite != http.SameSiteStrictMode || len(cookie.Value) != 32 {
		t.Fatal("unsafe cookie")
	}
	if !strings.Contains(post("computers", "{}", origin, 200).Body.String(), `"control":false`) {
		t.Fatal("unexpected modes")
	}
	post("connect", control, origin, 403)
	post("connect", view, "https://other.example.org", 403)
	post("connect", `{"hostid":"8","mode":"view"}`, origin, 403)
	post("connect", `{"hostid":"7","mode":"admin"}`, origin, 400)
	var last string
	for range 2 {
		var reply struct{ Token string }
		if err := json.Unmarshal(post("connect", view, origin, 200).Body.Bytes(), &reply); err != nil {
			t.Fatal(err)
		}
		payload, err := rd.Verify(reply.Token, p.secret, time.Now())
		if err != nil || payload.Host != "office" || payload.UserID != "42" || payload.Mode != "view" || payload.Nonce == last {
			t.Fatal("invalid grant", err)
		}
		last = payload.Nonce
	}
	setRule("actions.remote_desktop_control", true)
	post("connect", control, origin, 403)
	setWritable(true)
	post("connect", control, origin, 200)
	setKind()
	post("connect", control, origin, 403)
	setKind("computer")
	setRule("actions.remote_desktop_view", false)
	post("connect", view, origin, 403)
	setRule("actions.remote_desktop_control", false)
	post("connect", control, origin, 403)
	// Mobile enrollment: needs a mobile-tagged host and the control right on it.
	setRule("actions.remote_desktop_view", true)
	setRule("actions.remote_desktop_control", true)
	setWritable(true)
	post("mobile/enroll", `{"hostid":"7"}`, origin, 403)
	setKind("mobile")
	post("mobile/enroll", `{"hostid":"x"}`, origin, 400)
	post("mobile/enroll", `{"hostid":"7"}`, "https://other.example.org", 403)
	setWritable(false)
	post("mobile/enroll", `{"hostid":"7"}`, origin, 403)
	setWritable(true)
	var enrolled struct {
		Token, Gateway, Payload string
		Expires                 int64
	}
	if err := json.Unmarshal(post("mobile/enroll", `{"hostid":"7","mode":"view"}`, origin, 200).Body.Bytes(), &enrolled); err != nil {
		t.Fatal(err)
	}
	ep, err := rd.VerifyEnroll(enrolled.Token, p.secret, time.Now())
	if err != nil || ep.Host != "office" || ep.UserID != "42" || ep.HostID != "7" || enrolled.Gateway != "rd.example.org:10060" ||
		enrolled.Expires > time.Now().Add(16*time.Minute).Unix() || !strings.HasPrefix(enrolled.Payload, "zabbix-mobile://enroll?gw=rd.example.org%3A10060&host=office&token=") {
		t.Fatal("invalid enrollment", err, enrolled)
	}
	if _, err := rd.Verify(enrolled.Token, p.secret, time.Now()); err == nil {
		t.Fatal("enrollment token accepted as session token")
	}
	// A mobile host is listed with its kind and gets session tokens with the rights checked as for computers.
	var list struct{ Computers []computer }
	if err := json.Unmarshal(post("computers", "{}", origin, 200).Body.Bytes(), &list); err != nil || len(list.Computers) != 1 ||
		list.Computers[0].Kind != "mobile" || !list.Computers[0].View || !list.Computers[0].Control {
		t.Fatal("mobile host not listed", err, list)
	}
	var grant struct{ Token string }
	if err := json.Unmarshal(post("connect", control, origin, 200).Body.Bytes(), &grant); err != nil {
		t.Fatal(err)
	}
	if payload, err := rd.Verify(grant.Token, p.secret, time.Now()); err != nil || payload.Mode != "control" || payload.Host != "office" {
		t.Fatal("invalid mobile grant", err)
	}
	post("connect", view, origin, 200)
	setWritable(false)
	post("connect", control, origin, 403) // control needs write permission on the mobile host as well
	post("connect", view, origin, 200)
	setRule("actions.remote_desktop_view", false)
	post("connect", view, origin, 403)
	setRule("actions.remote_desktop_view", true)
	setWritable(true)
	// A host tagged both ways is one computer, never two entries.
	setKind("computer", "mobile")
	list.Computers = nil
	if err := json.Unmarshal(post("computers", "{}", origin, 200).Body.Bytes(), &list); err != nil || len(list.Computers) != 1 || list.Computers[0].Kind != "computer" {
		t.Fatal("host with both tags must be one computer", err, list)
	}
	post("mobile/enroll", `{"hostid":"7"}`, origin, 403) // tagged both ways = computer: no enrollment
	setKind("mobile")
	p.gateway = ""
	post("mobile/enroll", `{"hostid":"7"}`, origin, 500)
	// A user removed from the reader view (disabled group, MFA, LDAP) loses access at once.
	exec("DELETE FROM portal_user WHERE userid=42")
	post("computers", "{}", origin, 403)
	exec("INSERT INTO portal_user VALUES(42,'operator',?,2,1)", string(hash))
	post("logout", "{}", origin, 204)
	post("computers", "{}", origin, 401)
	// Password guessing is throttled per user name, even for the right password afterwards.
	cookie = nil
	for range maxFailures {
		post("login", `{"username":"operator","password":"guess"}`, origin, 401)
	}
	post("login", login, origin, 429)
}
