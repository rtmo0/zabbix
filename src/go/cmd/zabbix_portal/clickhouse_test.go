// SPDX-License-Identifier: AGPL-3.0-only
package main

import (
	"context"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestHistoryConfig(t *testing.T) {
	path := filepath.Join(t.TempDir(), "history.json")
	for _, endpoint := range []string{"http://evil.example", "https://user@example.com", "https://example.com?secret=x", "http://clickhouse:8123", "https://db.example.org:8443"} {
		if err := os.WriteFile(path, []byte(`{"url":"`+endpoint+`","database":"zabbix","user":"reader","password":"test"}`), 0600); err != nil {
			t.Fatal(err)
		}
		_, err := openHistory(path)
		if ok := endpoint == "http://clickhouse:8123" || endpoint == "https://db.example.org:8443"; ok != (err == nil) {
			t.Fatal(endpoint, err)
		}
	}
}

func TestClickHouseErrors(t *testing.T) {
	var body string
	ch := clickHouse{URL: "https://test", client: &http.Client{Transport: roundTrip(func(req *http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(body))}, nil
	})}}
	for _, body = range []string{`{"data":[]}`, `{"rows":1,"data":[]}`, `{"rows":0,"data":[],"exception":"failure"}`, `{"rows":1,"data":[{"id":"2","ts":"2","sample":"3"}]}`, `{"rows":1,"data":[{"id":"1","ts":"0","sample":"3"}]}`, `{"rows":1,"data":[{"id":"1","ts":"2","sample":"-1"}]}`, "invalid"} {
		if !errors.Is(ch.latest(context.Background(), "history_uint", []any{"1"}, 1, map[any]params{"1": {}}), errHistory) {
			t.Fatal("accepted invalid history", body)
		}
	}
}

type roundTrip func(*http.Request) (*http.Response, error)

func (f roundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }
