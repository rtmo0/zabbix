// SPDX-License-Identifier: AGPL-3.0-only
package main

import (
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"time"
)

var id = regexp.MustCompile("^[1-9][0-9]{0,19}$")
var hostname = regexp.MustCompile("^[A-Za-z0-9_. -]{1,128}$")
var dnsLabel = regexp.MustCompile("^[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$")

type query struct {
	Host   string `json:"hostid,omitempty" jsonschema:"ID хоста для проблем, ошибок или списка устройств"`
	Search string `json:"search,omitempty" jsonschema:"Подстрока названия"`
	Limit  int    `json:"limit,omitempty" jsonschema:"Количество записей от 1 до 100 (обычно 50)"`
}

func (a *api) list(ctx context.Context, kind string, q query) (fields, error) {
	if q.Limit == 0 {
		q.Limit = 50
	}
	if q.Limit < 1 || q.Limit > 100 || len(q.Search) > 255 {
		return nil, errors.New("invalid limit or search")
	}
	p := fields{"limit": q.Limit + 1, "sortfield": "name", "sortorder": "ASC"}
	if q.Host != "" {
		if !id.MatchString(q.Host) || kind == "groups" || kind == "templates" {
			return nil, errors.New("invalid or unsupported hostid")
		}
		p["hostids"] = []string{q.Host}
	}
	if q.Search != "" {
		p["search"] = fields{"name": q.Search}
	}
	var method string
	switch kind {
	case "groups":
		method = "hostgroup.get"
		p["output"] = []string{"groupid", "name"}
	case "templates":
		method = "template.get"
		p["output"] = []string{"templateid", "name", "host"}
	case "hosts":
		method = "host.get"
		p["output"] = []string{"hostid", "host", "name", "status"}
	case "errors":
		method = "item.get"
		p["monitored"] = true
		p["filter"] = fields{"state": 1}
		p["selectHosts"] = []string{"hostid", "name"}
		p["output"] = []string{"itemid", "hostid", "name", "error", "state"}
	case "problems":
		method = "problem.get"
		p["sortfield"] = "eventid"
		p["sortorder"] = "DESC"
		p["output"] = []string{"eventid", "objectid", "clock", "name", "severity", "acknowledged"}
	default:
		return nil, errors.New("unknown list")
	}
	var rows []fields
	if err := a.call(ctx, method, p, &rows); err != nil {
		return nil, err
	}
	more := len(rows) > q.Limit
	if more {
		rows = rows[:q.Limit]
	}
	return fields{"rows": rows, "more": more}, nil
}

type period struct {
	Host  string `json:"hostid,omitempty"`
	Hours int    `json:"hours,omitempty" jsonschema:"Период от 1 до 720 часов, по умолчанию 24"`
}

func (q period) window() (fields, error) {
	if q.Hours == 0 {
		q.Hours = 24
	}
	if q.Hours < 1 || q.Hours > 720 || q.Host != "" && !id.MatchString(q.Host) {
		return nil, errors.New("invalid period or hostid")
	}
	end := time.Now().Unix()
	start := end - int64(q.Hours)*3600
	return fields{"from": start, "to": end, "hours": q.Hours}, nil
}

func (a *api) incidents(ctx context.Context, q period) (fields, error) {
	out, err := q.window()
	if err != nil {
		return nil, err
	}
	p := fields{"source": 0, "object": 0, "value": []int{1}, "time_from": out["from"], "time_till": out["to"],
		"sortfield": "eventid", "sortorder": "DESC", "limit": 101,
		"output":      []string{"eventid", "name", "severity", "clock", "r_eventid", "acknowledged"},
		"selectHosts": []string{"hostid", "name"}}
	if q.Host != "" {
		p["hostids"] = []string{q.Host}
	}
	var rows []fields
	if err := a.call(ctx, "event.get", p, &rows); err != nil {
		return nil, err
	}
	out["more"] = len(rows) > 100
	out["rows"] = rows[:min(len(rows), 100)]
	return out, nil
}

func (a *api) report(ctx context.Context, q period) (fields, error) {
	out, err := q.window()
	if err != nil {
		return nil, err
	}
	for _, part := range []struct {
		key, method string
		p           fields
	}{
		{"new_incidents", "event.get", fields{"time_from": out["from"], "time_till": out["to"], "value": []int{1}, "source": 0, "object": 0}},
		{"open_problems", "problem.get", fields{}},
		{"unsupported_items", "item.get", fields{"monitored": true, "filter": fields{"state": 1}}},
	} {
		part.p["countOutput"] = true
		if q.Host != "" {
			part.p["hostids"] = []string{q.Host}
			out["hostid"] = q.Host
		}
		var n json.Number
		if err := a.call(ctx, part.method, part.p, &n); err != nil {
			return nil, err
		}
		count, err := n.Int64()
		if err != nil {
			return nil, errors.New("invalid count")
		}
		out[part.key] = count
	}
	return out, nil
}

type device struct {
	Host     string `json:"host" jsonschema:"Техническое имя хоста, совпадающее с Hostname агента"`
	Address  string `json:"address" jsonschema:"IP или DNS без схемы и порта"`
	Group    string `json:"groupid" jsonschema:"ID одной группы хостов"`
	Template string `json:"templateid,omitempty" jsonschema:"ID шаблона мониторинга"`
	Port     int    `json:"port,omitempty" jsonschema:"Порт агента по умолчанию 10050"`
}

func (a *api) create(ctx context.Context, d device) (fields, error) {
	if d.Port == 0 {
		d.Port = 10050
	}
	if !hostname.MatchString(d.Host) || strings.TrimSpace(d.Host) != d.Host || !id.MatchString(d.Group) || d.Template != "" && !id.MatchString(d.Template) || d.Port < 1 || d.Port > 65535 {
		return nil, errors.New("invalid host, groupid, templateid or port")
	}
	iface := fields{"type": 1, "main": 1, "port": strconv.Itoa(d.Port), "useip": 1, "ip": d.Address, "dns": ""}
	if ip, err := netip.ParseAddr(d.Address); err != nil || ip.Zone() != "" {
		if len(d.Address) > 253 || strings.Trim(d.Address, "0123456789.") == "" {
			return nil, errors.New("invalid address")
		}
		for _, label := range strings.Split(d.Address, ".") {
			if !dnsLabel.MatchString(label) {
				return nil, errors.New("invalid DNS name")
			}
		}
		iface["useip"], iface["ip"], iface["dns"] = 0, "", d.Address
	}
	p := fields{"host": d.Host, "groups": []fields{{"groupid": d.Group}}, "interfaces": []fields{iface}}
	if d.Template != "" {
		p["templates"] = []fields{{"templateid": d.Template}}
	}
	var result struct {
		IDs []string `json:"hostids"`
	}
	if err := a.call(ctx, "host.create", p, &result); err != nil {
		return nil, err
	}
	if len(result.IDs) != 1 || !id.MatchString(result.IDs[0]) {
		return nil, errors.New("creation unconfirmed; verify host before retrying")
	}
	return fields{"hostid": result.IDs[0], "host": d.Host}, nil
}
