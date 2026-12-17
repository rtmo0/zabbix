// SPDX-License-Identifier: AGPL-3.0-only
package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"
)

var errHistory = errors.New("ClickHouse history unavailable")

type clickHouse struct {
	URL, Database, User, Password string
	client                        *http.Client
}

func openHistory(path string) (*clickHouse, error) {
	data, err := os.ReadFile(path)
	var ch clickHouse
	if err != nil || json.Unmarshal(data, &ch) != nil || ch.User == "" || ch.Password == "" || !regexp.MustCompile("^[A-Za-z_][A-Za-z0-9_]*$").MatchString(ch.Database) {
		return nil, errHistory
	}
	u, err := url.Parse(ch.URL)
	if err != nil || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || (u.Scheme != "https" && ch.URL != "http://clickhouse:8123") {
		return nil, errHistory
	}
	ch.client = &http.Client{Timeout: 6 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	return &ch, nil
}

// IDs come only from the authorized SQL result. Keep UInt64 values as strings through JSON.
func (ch *clickHouse) latest(ctx context.Context, table string, ids []any, since int64, items map[any]params) error {
	if table != "history" && table != "history_uint" || len(ids) == 0 || len(ids) > pageSize+1 {
		return errHistory
	}
	list := make([]string, len(ids))
	for i, value := range ids {
		id, ok := value.(string)
		if !ok || !validID.MatchString(id) || items[id] == nil {
			return errHistory
		}
		list[i] = id
	}
	query := "SELECT toString(itemid) AS id, toString(toUnixTimestamp(max(clock_ns))) AS ts, " +
		"toString(argMax(value,clock_ns)) AS sample FROM " + table +
		" WHERE itemid IN {ids:Array(UInt64)} AND clock_ns >= toDateTime64({since:Int64},9) GROUP BY itemid FORMAT JSON"
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, ch.URL, strings.NewReader(query))
	if err != nil {
		return errHistory
	}
	req.URL.RawQuery = url.Values{"database": {ch.Database}, "param_ids": {"[" + strings.Join(list, ",") + "]"}, "param_since": {strconv.FormatInt(since, 10)}, "wait_end_of_query": {"1"}, "readonly": {"1"}}.Encode()
	req.Header.Set("X-ClickHouse-User", ch.User)
	req.Header.Set("X-ClickHouse-Key", ch.Password)
	res, err := ch.client.Do(req)
	if err != nil {
		return errHistory
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return errHistory
	}
	var reply struct {
		Data      []struct{ ID, TS, Sample string }
		Rows      *int
		Exception string
	}
	body, err := io.ReadAll(io.LimitReader(res.Body, 1<<20))
	if err != nil || len(body) >= 1<<20 || json.Unmarshal(body, &reply) != nil || reply.Exception != "" || reply.Rows == nil || reply.Data == nil || *reply.Rows != len(reply.Data) || len(reply.Data) > len(ids) {
		return errHistory
	}
	seen := map[string]bool{}
	for _, v := range reply.Data {
		ts, err := strconv.ParseInt(v.TS, 10, 64)
		if err != nil || ts < since || items[v.ID] == nil || seen[v.ID] {
			return errHistory
		}
		if table == "history_uint" {
			_, err = strconv.ParseUint(v.Sample, 10, 64)
		} else {
			_, err = strconv.ParseFloat(v.Sample, 64)
		}
		if err != nil {
			return errHistory
		}
		items[v.ID]["lastclock"] = v.TS
		items[v.ID]["lastvalue"] = v.Sample
		seen[v.ID] = true
	}
	return nil
}
