// SPDX-License-Identifier: AGPL-3.0-only
package main

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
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

// lists holds static SQL: the base query, the host filter, the name column and the order.
var lists = map[string]struct{ base, host, name, order string }{
	"groups":    {"SELECT groupid,name FROM hstgrp WHERE type=0", "", "name", "name"},
	"templates": {"SELECT hostid AS templateid,name,host FROM hosts WHERE status=3", "", "name", "name"},
	"hosts":     {"SELECT hostid,host,name,status FROM hosts WHERE status IN (0,1) AND flags IN (0,4)", " AND hostid=?", "name", "name"},
	"errors": {"SELECT i.itemid,i.hostid,h.name AS host,i.name,r.error FROM items i JOIN item_rtdata r ON r.itemid=i.itemid" +
		" JOIN hosts h ON h.hostid=i.hostid WHERE r.state=1 AND i.status=0 AND h.status=0", " AND i.hostid=?", "i.name", "i.name"},
	"problems": {"SELECT p.eventid,p.objectid,p.clock,p.name,p.severity,p.acknowledged FROM problem p" +
		" WHERE p.source=0 AND p.object=0 AND p.r_eventid IS NULL",
		" AND EXISTS (SELECT 1 FROM functions f JOIN items i ON i.itemid=f.itemid WHERE f.triggerid=p.objectid AND i.hostid=?)",
		"p.name", "p.eventid DESC"},
}

func like(s string) string {
	return "%" + strings.NewReplacer(`\`, `\\`, "%", `\%`, "_", `\_`).Replace(strings.ToLower(s)) + "%"
}

func (z *zbx) list(ctx context.Context, kind string, q query) (fields, error) {
	l, ok := lists[kind]
	if !ok {
		return nil, errors.New("unknown list")
	}
	if q.Limit == 0 {
		q.Limit = 50
	}
	if q.Limit < 1 || q.Limit > 100 || len(q.Search) > 255 {
		return nil, errors.New("invalid limit or search")
	}
	sqlText, args := l.base, []any{}
	if q.Host != "" {
		if !id.MatchString(q.Host) || l.host == "" {
			return nil, errors.New("invalid or unsupported hostid")
		}
		sqlText += l.host
		args = append(args, q.Host)
	}
	if q.Search != "" {
		sqlText += " AND LOWER(" + l.name + ") LIKE ?"
		args = append(args, like(q.Search))
	}
	sqlText += " ORDER BY " + l.order + " LIMIT " + strconv.Itoa(q.Limit+1)
	rows, err := z.rows(ctx, sqlText, args...)
	if err != nil {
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

const onHost = " AND EXISTS (SELECT 1 FROM functions f JOIN items i ON i.itemid=f.itemid WHERE f.triggerid=e.objectid AND i.hostid=?)"

func (z *zbx) incidents(ctx context.Context, q period) (fields, error) {
	out, err := q.window()
	if err != nil {
		return nil, err
	}
	sqlText := "SELECT e.eventid,e.objectid,e.name,e.severity,e.clock,r.r_eventid,e.acknowledged FROM events e" +
		" LEFT JOIN event_recovery r ON r.eventid=e.eventid WHERE e.source=0 AND e.object=0 AND e.value=1 AND e.clock BETWEEN ? AND ?"
	args := []any{out["from"], out["to"]}
	if q.Host != "" {
		sqlText += onHost
		args = append(args, q.Host)
	}
	rows, err := z.rows(ctx, sqlText+" ORDER BY e.eventid DESC LIMIT 101", args...)
	if err != nil {
		return nil, err
	}
	out["more"] = len(rows) > 100
	rows = rows[:min(len(rows), 100)]
	if err = z.hosts(ctx, rows); err != nil {
		return nil, err
	}
	out["rows"] = rows
	return out, nil
}

// hosts attaches the hosts of each event's trigger, like selectHosts in the API.
func (z *zbx) hosts(ctx context.Context, rows []fields) error {
	if len(rows) == 0 {
		return nil
	}
	args := make([]any, len(rows))
	for i, r := range rows {
		args[i] = r["objectid"]
		r["hosts"] = []fields{}
	}
	found, err := z.rows(ctx, "SELECT DISTINCT f.triggerid,h.hostid,h.name FROM functions f JOIN items i ON i.itemid=f.itemid"+
		" JOIN hosts h ON h.hostid=i.hostid WHERE f.triggerid IN (?"+strings.Repeat(",?", len(rows)-1)+") ORDER BY h.name", args...)
	if err != nil {
		return err
	}
	for _, r := range rows {
		for _, h := range found {
			if h["triggerid"] == r["objectid"] {
				r["hosts"] = append(r["hosts"].([]fields), fields{"hostid": h["hostid"], "name": h["name"]})
			}
		}
	}
	return nil
}

func (z *zbx) report(ctx context.Context, q period) (fields, error) {
	out, err := q.window()
	if err != nil {
		return nil, err
	}
	for _, part := range []struct {
		key, sql, host string
		args           []any
	}{
		{"new_incidents", "SELECT COUNT(*) FROM events e WHERE e.source=0 AND e.object=0 AND e.value=1 AND e.clock BETWEEN ? AND ?", onHost, []any{out["from"], out["to"]}},
		{"open_problems", "SELECT COUNT(*) FROM problem e WHERE e.source=0 AND e.object=0 AND e.r_eventid IS NULL", onHost, nil},
		{"unsupported_items", "SELECT COUNT(*) FROM items i JOIN item_rtdata r ON r.itemid=i.itemid JOIN hosts h ON h.hostid=i.hostid" +
			" WHERE r.state=1 AND i.status=0 AND h.status=0", " AND i.hostid=?", nil},
	} {
		sqlText, args := part.sql, part.args
		if q.Host != "" {
			sqlText += part.host
			args = append(args, q.Host)
			out["hostid"] = q.Host
		}
		var n int64
		if err := z.db.QueryRowContext(ctx, z.bind(sqlText), args...).Scan(&n); err != nil {
			return nil, errors.New("database query failed")
		}
		out[part.key] = n
	}
	return out, nil
}

type device struct {
	Host    string `json:"host" jsonschema:"Техническое имя хоста, совпадающее с Hostname агента"`
	Address string `json:"address" jsonschema:"IP или DNS без схемы и порта"`
	Group   string `json:"groupid" jsonschema:"ID одной группы хостов"`
	Port    int    `json:"port,omitempty" jsonschema:"Порт агента по умолчанию 10050"`
}

func (d *device) check() (useip int, ip, dns string, err error) {
	if d.Port == 0 {
		d.Port = 10050
	}
	if !hostname.MatchString(d.Host) || strings.TrimSpace(d.Host) != d.Host || !id.MatchString(d.Group) || d.Port < 1 || d.Port > 65535 {
		return 0, "", "", errors.New("invalid host, groupid or port")
	}
	if addr, err := netip.ParseAddr(d.Address); err == nil && addr.Zone() == "" {
		return 1, d.Address, "", nil
	}
	if len(d.Address) > 253 || strings.Trim(d.Address, "0123456789.") == "" {
		return 0, "", "", errors.New("invalid address")
	}
	for _, label := range strings.Split(d.Address, ".") {
		if !dnsLabel.MatchString(label) {
			return 0, "", "", errors.New("invalid DNS name")
		}
	}
	return 0, "", d.Address, nil
}

// create inserts a host the way the frontend did: host, runtime row, agent interface, group link and the
// host group set that the server uses for user permissions. Everything happens in one transaction.
func (z *zbx) create(ctx context.Context, d device) (fields, error) {
	useip, ip, dns, err := d.check()
	if err != nil {
		return nil, err
	}
	tx, err := z.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, errors.New("database unavailable")
	}
	defer tx.Rollback()
	var n int
	if err = tx.QueryRowContext(ctx, z.bind("SELECT COUNT(*) FROM hstgrp WHERE groupid=? AND type=0"), d.Group).Scan(&n); err != nil || n != 1 {
		return nil, errors.New("host group not found")
	}
	if err = tx.QueryRowContext(ctx, z.bind("SELECT COUNT(*) FROM hosts WHERE host=? AND status IN (0,1,3)"), d.Host).Scan(&n); err != nil || n != 0 {
		return nil, errors.New("host or template with this name already exists")
	}
	ids := map[string]uint64{}
	for _, t := range []string{"hosts", "interface", "hosts_groups"} {
		if ids[t], err = z.nextid(ctx, tx, t); err != nil {
			return nil, errors.New("cannot allocate ids")
		}
	}
	hostid := ids["hosts"]
	sum := sha256.Sum256([]byte(d.Group))
	hash := hex.EncodeToString(sum[:])
	steps := []struct {
		sql  string
		args []any
	}{
		{"INSERT INTO hosts (hostid,host,name,status,flags) VALUES (?,?,?,0,0)", []any{hostid, d.Host, d.Host}},
		{"INSERT INTO host_rtdata (hostid) VALUES (?)", []any{hostid}},
		{"INSERT INTO interface (interfaceid,hostid,main,type,useip,ip,dns,port) VALUES (?,?,1,1,?,?,?,?)",
			[]any{ids["interface"], hostid, useip, ip, dns, strconv.Itoa(d.Port)}},
		{"INSERT INTO hosts_groups (hostgroupid,hostid,groupid) VALUES (?,?,?)", []any{ids["hosts_groups"], hostid, d.Group}},
	}
	for _, s := range steps {
		if _, err = tx.ExecContext(ctx, z.bind(s.sql), s.args...); err != nil {
			return nil, errors.New("cannot create host")
		}
	}
	var hgset uint64
	err = tx.QueryRowContext(ctx, z.bind("SELECT hgsetid FROM hgset WHERE hash=?"), hash).Scan(&hgset)
	if errors.Is(err, sql.ErrNoRows) {
		if hgset, err = z.nextid(ctx, tx, "hgset"); err == nil {
			err = z.newSet(ctx, tx, hgset, hash, d.Group)
		}
	}
	if err != nil {
		return nil, errors.New("cannot update host permissions")
	}
	if _, err = tx.ExecContext(ctx, z.bind("INSERT INTO host_hgset (hostid,hgsetid) VALUES (?,?)"), hostid, hgset); err != nil {
		return nil, errors.New("cannot update host permissions")
	}
	if err = tx.Commit(); err != nil {
		return nil, errors.New("creation unconfirmed; verify host before retrying")
	}
	return fields{"hostid": strconv.FormatUint(hostid, 10), "host": d.Host}, nil
}

// newSet mirrors permission_hgset_add in the server: a set of one group gets, for every user group set,
// the strongest right its user groups hold on that group; a deny (0) wins and stores nothing.
func (z *zbx) newSet(ctx context.Context, tx *sql.Tx, hgset uint64, hash, group string) error {
	if _, err := tx.ExecContext(ctx, z.bind("INSERT INTO hgset (hgsetid,hash) VALUES (?,?)"), hgset, hash); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, z.bind("INSERT INTO hgset_group (hgsetid,groupid) VALUES (?,?)"), hgset, group); err != nil {
		return err
	}
	rights, err := tx.QueryContext(ctx, z.bind("SELECT u.ugsetid,MAX(r.permission) FROM ugset_group u JOIN rights r ON r.groupid=u.usrgrpid"+
		" WHERE r.id=? GROUP BY u.ugsetid HAVING MIN(r.permission)>0"), group)
	if err != nil {
		return err
	}
	var grants [][2]int64
	for rights.Next() {
		var g [2]int64
		if err = rights.Scan(&g[0], &g[1]); err != nil {
			rights.Close()
			return err
		}
		grants = append(grants, g)
	}
	rights.Close()
	if err = rights.Err(); err != nil {
		return err
	}
	for _, g := range grants {
		if _, err = tx.ExecContext(ctx, z.bind("INSERT INTO permission (ugsetid,hgsetid,permission) VALUES (?,?,?)"), g[0], hgset, g[1]); err != nil {
			return err
		}
	}
	return nil
}
