// SPDX-License-Identifier: AGPL-3.0-only
package main

import (
	"context"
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
	user, err := p.api.access(r.Context(), e.session)
	if err == nil && !user.Pages[page] {
		err = errDenied
	}
	var rows []params
	if err == nil {
		if p.store != nil {
			rows, err = p.store.monitor(r.Context(), e.session, user, q)
		} else {
			rows, err = p.api.monitorRows(r.Context(), e.session, q)
		}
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
	source := "Zabbix API"
	if p.store != nil {
		source = map[string]string{"postgres": "PostgreSQL", "mysql": "MySQL"}[p.store.driver]
		if q.Page == "latest" && p.store.history != nil {
			source = "PostgreSQL + ClickHouse"
		}
	}
	json.NewEncoder(w).Encode(params{"rows": rows, "more": more, "updated": time.Now().Unix(), "source": source})
}

// Keep filters and output fields server-side. The API applies host group and tag restrictions
// using the operator's own session for each request.
func (a api) monitorRows(ctx context.Context, s session, q filter) ([]params, error) {
	in := params{"limit": pageSize + 1, "sortfield": "name", "sortorder": "ASC"}
	if q.Host != "" {
		in["hostids"] = []string{q.Host}
	}
	if q.Search != "" {
		in["search"] = params{"name": q.Search}
	}
	var method string
	switch q.Page {
	case "hosts":
		method = "host.get"
		in["output"] = []string{"hostid", "host", "name", "status", "maintenance_status", "active_available"}
		in["selectInterfaces"] = []string{"type", "available"}
		if q.Search != "" {
			in["search"] = params{"name": q.Search, "host": q.Search}
			in["searchByAny"] = true
		}
	case "latest":
		method = "item.get"
		in["monitored"] = true
		in["output"] = []string{"itemid", "name", "name_resolved", "units", "lastclock", "lastvalue", "state", "value_type"}
		// Only numeric items: no raw log lines, text data or binary values.
		in["filter"] = params{"value_type": []int{0, 3}}
	case "events", "problems":
		fields := []string{"eventid", "clock", "name", "severity", "acknowledged"}
		in["source"] = 0
		in["object"] = 0
		in["sortfield"] = "eventid"
		in["sortorder"] = "DESC"
		if q.Page == "events" {
			method = "event.get"
			in["time_from"] = time.Now().Add(-time.Duration(q.Hours) * time.Hour).Unix()
			in["selectHosts"] = []string{"hostid", "name"}
			in["output"] = append(fields, "value")
		} else {
			method = "problem.get"
			in["recent"] = false
			in["output"] = append(fields, "suppressed")
		}
	default:
		return nil, errDenied
	}
	rows := []params{}
	if err := a.call(ctx, s.ID, method, in, &rows); err != nil {
		return nil, err
	}
	if q.Page == "problems" && len(rows) > 0 {
		// problem.get has no selectHosts. Resolve names in one permissions-filtered request.
		ids := make([]string, 0, len(rows))
		for _, row := range rows {
			if id, ok := row["eventid"].(string); ok && validID.MatchString(id) {
				ids = append(ids, id)
			}
		}
		if len(ids) != 0 {
			var events []struct {
				ID    string `json:"eventid"`
				Hosts []struct {
					Name string `json:"name"`
				}
			}
			query := params{"eventids": ids, "output": []string{"eventid"}, "selectHosts": []string{"name"}}
			// Operators may have problem.get without event.get. Keep the primary results usable.
			if a.call(ctx, s.ID, "event.get", query, &events) == nil {
				names := make(map[string]any, len(events))
				for _, event := range events {
					names[event.ID] = event.Hosts
				}
				for _, row := range rows {
					if id, ok := row["eventid"].(string); ok {
						row["hosts"] = names[id]
					}
				}
			}
		}
	}
	return rows, nil
}
