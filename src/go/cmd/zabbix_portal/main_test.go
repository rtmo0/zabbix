// SPDX-License-Identifier: AGPL-3.0-only
package main

import (
	"bytes"
	"encoding/json"
	rd "golang.zabbix.com/agent2/pkg/remotedesktop"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

type roundTrip func(*http.Request) (*http.Response, error)

func (f roundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestPortal(t *testing.T) {
	const origin = "https://rd.example.org:8443"
	var writable, allowControl, allowView, tagged, loggedOut bool
	var mfa int
	tagged = true
	allowView = true
	hostKind := "computer"
	transport := roundTrip(func(r *http.Request) (*http.Response, error) {
		var q struct {
			Method string
			Params json.RawMessage
		}
		if err := json.NewDecoder(r.Body).Decode(&q); err != nil {
			t.Fatal(err)
		}
		if q.Method != "user.login" && r.Header.Get("Authorization") != "Bearer upstream-private" {
			t.Fatal("missing user credentials")
		}
		var out any
		switch q.Method {
		case "user.login":
			out = params{"userid": "42", "sessionid": "upstream-private", "mfaid": mfa}
		case "user.logout":
			loggedOut = true
			out = true
		case "user.get":
			out = []params{{"userid": "42", "username": "operator", "roleid": "2"}}
		case "role.get":
			actions := []params{}
			if allowView {
				actions = append(actions, params{"name": "remote_desktop_view", "status": "1"})
			}
			if allowControl {
				actions = append(actions, params{"name": "remote_desktop_control", "status": 1})
			}
			out = []params{{"roleid": "2", "rules": params{"actions": actions, "actions.default_access": "1"}}}
		case "host.get":
			var query params
			if err := json.Unmarshal(q.Params, &query); err != nil {
				t.Fatal(err)
			}
			tags := []params{}
			if tagged {
				filters, _ := query["tags"].([]any)
				if len(filters) > 1 && query["evaltype"] != float64(2) {
					t.Fatal("tag filters must be OR-ed")
				}
				for _, f := range filters {
					if value, _ := f.(map[string]any)["value"].(string); value == hostKind || hostKind == "both" {
						tags = append(tags, params{"tag": "device", "value": value})
					}
				}
			}
			out = []params{{"hostid": "7", "host": "office", "name": "ПК", "tags": tags}}
			if query["editable"] == true && !writable {
				out = []params{}
			}
		default:
			t.Fatal("unexpected method", q.Method)
		}
		data, _ := json.Marshal(params{"jsonrpc": "2.0", "id": 1, "result": out})
		return &http.Response{StatusCode: 200, Body: io.NopCloser(bytes.NewReader(data))}, nil
	})
	p := portal{api: api{"https://example.org/api_jsonrpc.php", &http.Client{Transport: transport}}, sessions: map[string]entry{}, origin: origin, secret: bytes.Repeat([]byte{1}, 32), gateway: "rd.example.org:10060"}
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
		if strings.Contains(w.Body.String(), "upstream-private") {
			t.Fatal("session leak")
		}
		return w
	}
	const login = `{"username":"operator","password":"test"}`
	const view = `{"hostid":"7","mode":"view","host":"other","userid":"1"}`
	const control = `{"hostid":"7","mode":"control"}`
	post("login", login, "https://other.example.org", 403)
	post("computers", "{}", origin, 401)
	mfa = 1
	post("login", login, origin, 401)
	mfa = 0
	cookie = post("login", login, origin, 204).Result().Cookies()[0]
	if !cookie.Secure || !cookie.HttpOnly || cookie.SameSite != http.SameSiteStrictMode || cookie.Value == "upstream-private" {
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
	allowControl = true
	post("connect", control, origin, 403)
	writable = true
	post("connect", control, origin, 200)
	tagged = false
	post("connect", control, origin, 403)
	tagged = true
	allowView = false
	post("connect", view, origin, 403)
	allowControl = false
	post("connect", control, origin, 403)
	// Mobile enrollment: needs a mobile-tagged host and the control right on it.
	allowView, allowControl, writable = true, true, true
	post("mobile/enroll", `{"hostid":"7"}`, origin, 403)
	hostKind = "mobile"
	post("mobile/enroll", `{"hostid":"x"}`, origin, 400)
	post("mobile/enroll", `{"hostid":"7"}`, "https://other.example.org", 403)
	writable = false
	post("mobile/enroll", `{"hostid":"7"}`, origin, 403)
	writable = true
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
	writable = false
	post("connect", control, origin, 403) // control needs write permission on the mobile host as well
	post("connect", view, origin, 200)
	allowView = false
	post("connect", view, origin, 403)
	allowView, writable = true, true
	// A host tagged both ways is one computer, never two entries.
	hostKind = "both"
	list.Computers = nil
	if err := json.Unmarshal(post("computers", "{}", origin, 200).Body.Bytes(), &list); err != nil || len(list.Computers) != 1 || list.Computers[0].Kind != "computer" {
		t.Fatal("host with both tags must be one computer", err, list)
	}
	post("mobile/enroll", `{"hostid":"7"}`, origin, 403) // tagged both ways = computer: no enrollment
	hostKind = "mobile"
	p.gateway = ""
	post("mobile/enroll", `{"hostid":"7"}`, origin, 500)
	post("logout", "{}", origin, 204)
	if !loggedOut {
		t.Fatal("upstream session still active")
	}
	post("computers", "{}", origin, 401)
}
