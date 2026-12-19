//go:build cgo

// SPDX-License-Identifier: AGPL-3.0-only
package main

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	_ "github.com/mattn/go-sqlite3"
)

func testStore(t *testing.T) (*store, session, identity) {
	t.Helper()
	db, err := sql.Open("sqlite3", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	db.SetMaxOpenConns(1)
	fixture := `
 CREATE TABLE portal_identity(session_digest TEXT,userid INTEGER,username TEXT,roleid INTEGER,role_type INTEGER);
 CREATE TABLE hosts(hostid INTEGER,name TEXT,host TEXT,status INTEGER,maintenance_status INTEGER,flags INTEGER);
 CREATE TABLE host_hgset(hostid INTEGER,hgsetid INTEGER);
 CREATE TABLE permission(ugsetid INTEGER,hgsetid INTEGER,permission INTEGER);
 CREATE TABLE user_ugset(userid INTEGER,ugsetid INTEGER);
 CREATE TABLE host_tag(hostid INTEGER,tag TEXT,value TEXT);
 CREATE TABLE host_rtdata(hostid INTEGER,active_available INTEGER);
 CREATE TABLE interface(interfaceid INTEGER,hostid INTEGER,type INTEGER,available INTEGER);
 CREATE TABLE items(itemid INTEGER,hostid INTEGER,name TEXT,units TEXT,status INTEGER,flags INTEGER,type INTEGER,value_type INTEGER);
 CREATE TABLE item_rtdata(itemid INTEGER,state INTEGER);
 CREATE TABLE item_rtname(itemid INTEGER,name_resolved TEXT);
 CREATE TABLE settings(name TEXT,value_str TEXT);
 CREATE TABLE history(itemid INTEGER,clock INTEGER,ns INTEGER,value REAL);
 CREATE TABLE history_uint(itemid INTEGER,clock INTEGER,ns INTEGER,value TEXT);
 CREATE TABLE functions(itemid INTEGER,triggerid INTEGER);
 CREATE TABLE problem(eventid INTEGER,objectid INTEGER,source INTEGER,object INTEGER,clock INTEGER,name TEXT,acknowledged INTEGER,severity INTEGER,r_eventid INTEGER);
 CREATE TABLE events(eventid INTEGER,objectid INTEGER,source INTEGER,object INTEGER,clock INTEGER,name TEXT,acknowledged INTEGER,severity INTEGER,value INTEGER);
 CREATE TABLE event_recovery(eventid INTEGER,r_eventid INTEGER);
 CREATE TABLE event_suppress(eventid INTEGER);
 CREATE TABLE hosts_groups(hostid INTEGER, groupid INTEGER);
 CREATE TABLE users_groups(userid INTEGER,usrgrpid INTEGER);
 CREATE TABLE tag_filter(usrgrpid INTEGER,groupid INTEGER,tag TEXT,value TEXT);
 CREATE TABLE problem_tag(eventid INTEGER,tag TEXT,value TEXT);
 CREATE TABLE event_tag(eventid INTEGER,tag TEXT,value TEXT);
 INSERT INTO hosts VALUES(1,'A%','pc1',0,0,0),(2,'B','pc2',0,1,4),(3,'Secret','pc3',0,0,0),(4,'Template','t',3,0,0);
 INSERT INTO host_hgset VALUES(1,11),(2,12),(3,13),(4,11);
 INSERT INTO permission VALUES(99,11,2),(99,12,3),(100,13,3);
 INSERT INTO user_ugset VALUES(5,99);
 INSERT INTO host_tag VALUES(1,'device','computer'),(2,'device','computer'),(3,'device','computer');
 INSERT INTO interface VALUES(1,1,1,2);
 INSERT INTO settings VALUES('history_period','24h');
 CREATE VIEW portal_history_period AS SELECT value_str FROM settings WHERE name='history_period';
 INSERT INTO items VALUES(1,1,'CPU','%',0,0,0,0),(2,1,'Hits','',0,0,0,3),(3,3,'Private','',0,0,0,0),(4,1,'Logs','',0,0,0,2);
 INSERT INTO history VALUES(1,unixepoch(),0,1),(1,unixepoch(),1,7.5),(3,unixepoch(),1,99);
 INSERT INTO history_uint VALUES(2,unixepoch(),0,'18446744073709551615');
 INSERT INTO functions VALUES(1,15),(1,16),(3,16);
 INSERT INTO problem VALUES(1,15,0,0,unixepoch(),'Allowed',0,4,NULL),(2,16,0,0,unixepoch(),'Mixed',0,4,NULL),(3,15,0,0,unixepoch(),'Resolved',0,4,4);
 INSERT INTO events VALUES(3,15,0,0,unixepoch(),'Down',0,3,1),(4,15,0,0,unixepoch(),'Up',0,0,0),(5,16,0,0,unixepoch(),'Mixed',0,4,1);
 INSERT INTO event_recovery VALUES(3,4);
 INSERT INTO event_suppress VALUES(1);
 INSERT INTO hosts_groups VALUES(1,55);
 INSERT INTO users_groups VALUES(5,88);
 `
	if _, err = db.Exec(fixture); err != nil {
		t.Fatal(err)
	}
	if _, err = db.Exec("INSERT INTO portal_identity VALUES(?,5,'alice',4,1)", fmt.Sprintf("%x", sha256.Sum256([]byte("session")))); err != nil {
		t.Fatal(err)
	}
	return &store{db: db, driver: "sqlite3"}, session{ID: "session", User: "5"}, identity{ID: "5", Username: "alice", Role: "4", Policy: policy{Access: "1", Mode: "0", Methods: []string{}}}
}

func TestStoreAccess(t *testing.T) {
	st, s, u := testStore(t)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	read := func(q filter, n int) []params {
		t.Helper()
		rows, err := st.monitor(ctx, s, u, q)
		if err != nil || len(rows) != n {
			t.Fatalf("%s: %v, got %v want %d", q.Page, err, rows, n)
		}
		return rows
	}
	change := func(statement string) {
		t.Helper()
		if _, err := st.db.Exec(statement); err != nil {
			t.Fatal(err)
		}
	}
	hosts := read(filter{Page: "hosts"}, 2)
	if hosts[0]["interfaces"].([]params)[0]["available"] != "2" {
		t.Fatal(hosts)
	}
	read(filter{Page: "hosts", Search: "%"}, 1)
	read(filter{Page: "hosts", Search: "' OR 1=1 --"}, 0)
	read(filter{Page: "hosts", Host: "3"}, 0)
	_, pcs, err := st.computers(ctx, s, u, "", "computer", true, true)
	if err != nil || len(pcs) != 2 || pcs[0].Control || !pcs[1].Control {
		t.Fatal(pcs, err)
	}
	_, pcs, err = st.computers(ctx, s, u, "1", "computer", false, true)
	if err != nil || len(pcs) != 0 {
		t.Fatal("read-only host allowed control")
	}
	change("INSERT INTO hosts VALUES(5,'Phone','phone',0,0,0); INSERT INTO host_hgset VALUES(5,12); INSERT INTO host_tag VALUES(5,'device','mobile'),(1,'device','mobile')")
	// Mobile devices: listed with their kind, permissions as for computers, host tagged both ways is a computer.
	_, all, err := st.computers(ctx, s, u, "", "", true, true)
	if err != nil || len(all) != 3 || all[0].Kind != "computer" || all[1].Kind != "computer" || all[2].Kind != "mobile" || all[2].Host != "phone" || !all[2].Control {
		t.Fatal(all, err)
	}
	_, phones, err := st.computers(ctx, s, u, "", "mobile", true, true)
	if err != nil || len(phones) != 2 {
		t.Fatal("mobile filter", phones, err)
	}
	_, phones, err = st.computers(ctx, s, u, "5", "mobile", true, false)
	if err != nil || len(phones) != 1 || phones[0].Control || !phones[0].View {
		t.Fatal("mobile view-only", phones, err)
	}
	_, phones, err = st.computers(ctx, s, u, "3", "mobile", true, true)
	if err != nil || len(phones) != 0 {
		t.Fatal("computer returned as mobile", phones, err)
	}
	_, none, err := st.computers(ctx, s, u, "5", "", false, false)
	if err != nil || len(none) != 0 {
		t.Fatal("no rights must give no hosts", none, err)
	}
	change("DELETE FROM hosts WHERE hostid=5; DELETE FROM host_hgset WHERE hostid=5; DELETE FROM host_tag WHERE tag='device' AND value='mobile'")
	metrics := read(filter{Page: "latest", Host: "1"}, 2)
	if metrics[0]["lastvalue"] != "7.5" || metrics[1]["lastvalue"] != "18446744073709551615" {
		t.Fatal(metrics)
	}
	read(filter{Page: "latest", Host: "3"}, 0)
	change("UPDATE history SET clock=0")
	if read(filter{Page: "latest", Host: "1"}, 2)[0]["lastclock"] != "" {
		t.Fatal("history window ignored")
	}
	problems := filter{Page: "problems", Host: "1"}
	if read(problems, 1)[0]["suppressed"] != "1" {
		t.Fatal("incorrect suppression")
	}
	events := filter{Page: "events", Hours: 1}
	read(events, 2)
	change("INSERT INTO tag_filter VALUES(88,55,'team','blue'); INSERT INTO event_tag VALUES(4,'team','blue')")
	read(problems, 0)
	read(events, 0)
	change("INSERT INTO event_tag VALUES(3,'team','blue'); INSERT INTO problem_tag VALUES(1,'team','blue')")
	read(problems, 1)
	if read(events, 2)[0]["value"] != "0" {
		t.Fatal("recovery did not inherit tags")
	}
	change("DELETE FROM permission WHERE hgsetid=11")
	read(problems, 0)
	read(events, 0)
	read(filter{Page: "hosts"}, 1)
	change("UPDATE portal_identity SET role_type=3")
	read(filter{Page: "hosts"}, 3)
	read(problems, 2)
	change("DELETE FROM portal_identity")
	if _, err := st.monitor(ctx, s, u, problems); !errors.Is(err, errDenied) {
		t.Fatal("stale login accepted", err)
	}
}

func TestMethodPolicy(t *testing.T) {
	for _, test := range []struct {
		mode, mask string
		allowed    bool
	}{
		{"0", "event.get", true}, {"0", "host.*", false}, {"0", "*.get", false}, {"0", "*", false}, {"0", "*.*", false},
		{"1", "host.get", true}, {"1", "item.get", false}, {"1", "*.get", true}, {"2", "*", false},
	} {
		p := policy{Access: "1", Mode: json.Number(test.mode), Methods: []string{test.mask}}
		if p.allows("host.get") != test.allowed {
			t.Fatal(test)
		}
	}
	if (policy{}).allows("host.get") {
		t.Fatal("missing policy allowed")
	}
	client := api{"https://test", &http.Client{Transport: roundTrip(func(req *http.Request) (*http.Response, error) {
		var q struct{ Method string }
		if err := json.NewDecoder(req.Body).Decode(&q); err != nil {
			t.Fatal(err)
		}
		reply := `{"result":[{"userid":"5","roleid":"4","username":"alice"}]}`
		if q.Method == "role.get" {
			reply = `{"result":[{"roleid":"4","rules":{"api.access":"1","api.mode":1,"api":["host.get"]}}]}`
		}
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(reply))}, nil
	})}}
	user, err := client.access(context.Background(), session{ID: "session", User: "5"})
	if err != nil || !user.Policy.allows("host.get") || user.Policy.allows("event.get") {
		t.Fatal("invalid decoded ACL", err)
	}
	pg := reader{driver: "postgres"}
	if pg.bind("a=? AND b IN (?,?)") != "a=$1 AND b IN ($2,$3)" {
		t.Fatal("placeholder mismatch")
	}
}
