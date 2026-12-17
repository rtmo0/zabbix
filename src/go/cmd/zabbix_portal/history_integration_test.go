//go:build cgo

// SPDX-License-Identifier: AGPL-3.0-only
package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
)

func TestHistoryParityAndIsolation(t *testing.T) {
	st, s, u := testStore(t)
	ctx := context.Background()
	q := filter{Page: "latest", Host: "1"}
	sqlRows, err := st.monitor(ctx, s, u, q)
	if err != nil {
		t.Fatal(err)
	}
	var calls int
	down := false
	st.history = &clickHouse{URL: "http://clickhouse:8123", User: "reader", Password: "private", Database: "zabbix", client: &http.Client{Transport: roundTrip(func(req *http.Request) (*http.Response, error) {
		calls++
		if down {
			return &http.Response{StatusCode: 503, Body: http.NoBody}, nil
		}
		if req.Header.Get("X-ClickHouse-Key") != "private" || strings.Contains(req.URL.String(), "private") || req.URL.Query().Get("database") != "zabbix" {
			t.Fatal("credentials")
		}
		query, _ := io.ReadAll(req.Body)
		id := "1"
		value := "7.5"
		if strings.Contains(string(query), "FROM history_uint ") {
			id = "2"
			value = "18446744073709551615"
		}
		if req.URL.Query().Get("param_ids") != "["+id+"]" || !strings.Contains(string(query), "argMax(value,clock_ns)") {
			t.Fatal("incorrect authorized scope")
		}
		clock := sqlRows[0]["lastclock"]
		if id == "2" {
			clock = sqlRows[1]["lastclock"]
		}
		text := fmt.Sprintf(`{"data":[{"id":"%s","ts":"%s","sample":"%s"}],"rows":1}`, id, clock, value)
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(text))}, nil
	})}}
	q.Host = "3"
	if rows, err := st.monitor(ctx, s, u, q); err != nil || len(rows) != 0 || calls != 0 {
		t.Fatal("queried unauthorized host")
	}
	q.Host = "1"
	rows, err := st.monitor(ctx, s, u, q)
	if err != nil || len(rows) != 2 || calls != 2 {
		t.Fatal(err, rows)
	}
	for i, row := range rows {
		if row["lastvalue"] != sqlRows[i]["lastvalue"] || row["lastclock"] != sqlRows[i]["lastclock"] {
			t.Fatal("precision lost", row)
		}
	}
	down = true
	if _, err = st.monitor(ctx, s, u, q); !errors.Is(err, errHistory) {
		t.Fatal("silent SQL fallback", err)
	}
}
