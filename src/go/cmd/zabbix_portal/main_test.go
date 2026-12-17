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
				tags = append(tags, params{"tag": "device", "value": "computer"})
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
	p := portal{api: api{"https://example.org/api_jsonrpc.php", &http.Client{Transport: transport}}, sessions: map[string]entry{}, origin: origin, secret: bytes.Repeat([]byte{1}, 32)}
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
	post("logout", "{}", origin, 204)
	if !loggedOut {
		t.Fatal("upstream session still active")
	}
	post("computers", "{}", origin, 401)
}
