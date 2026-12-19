// SPDX-License-Identifier: AGPL-3.0-only
package main

import (
	"encoding/json"
	"errors"
	"net/http"
	"time"
)

const pageSize = 100

type filter struct {
	Page   string `json:"page"`
	Host   string `json:"hostid"`
	Search string `json:"search"`
	Hours  int    `json:"hours"`
}

func (p *portal) monitor(w http.ResponseWriter, r *http.Request, key string, e entry) {
	var q filter
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	if decoder.Decode(&q) != nil || (q.Host != "" && !validID.MatchString(q.Host)) || len(q.Search) > 255 {
		w.WriteHeader(400)
		return
	}
	page := map[string]string{"hosts": "monitoring.hosts", "problems": "monitoring.problems", "events": "monitoring.problems", "latest": "monitoring.latest_data"}[q.Page]
	if page == "" || q.Page == "latest" && q.Host == "" || q.Page == "events" && q.Hours != 1 && q.Hours != 24 && q.Hours != 168 {
		w.WriteHeader(400)
		return
	}
	user, err := p.store.access(r.Context(), e.session)
	if err == nil && !user.Pages[page] {
		err = errDenied
	}
	var rows []params
	if err == nil {
		rows, err = p.store.monitor(r.Context(), user, q)
	}
	if err != nil {
		if errors.Is(err, errHistory) {
			w.WriteHeader(http.StatusServiceUnavailable)
		} else if errors.Is(err, errDenied) {
			w.WriteHeader(403)
		} else {
			w.WriteHeader(502)
		}
		return
	}
	p.mu.Lock()
	_, active := p.sessions[key]
	p.mu.Unlock()
	if !active || !time.Now().Before(e.expires) {
		w.WriteHeader(401)
		return
	}
	more := len(rows) > pageSize
	if more {
		rows = rows[:pageSize]
	}
	source := map[string]string{"postgres": "PostgreSQL", "mysql": "MySQL"}[p.store.driver]
	if q.Page == "latest" && p.store.history != nil {
		source = "PostgreSQL + ClickHouse"
	}
	json.NewEncoder(w).Encode(params{"rows": rows, "more": more, "updated": time.Now().Unix(), "source": source})
}
