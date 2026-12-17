// SPDX-License-Identifier: AGPL-3.0-only
package main

import (
	"strconv"
	"strings"
	"time"
)

// Avoid a case-insensitive MySQL collation expanding the scope of a tag grant.
func (r *reader) equal(a, b string) string {
	if r.driver == "mysql" {
		return "CAST(" + a + " AS BINARY)=CAST(" + b + " AS BINARY)"
	}
	return a + "=" + b
}

func (r *reader) incidents(q filter) ([]params, error) {
	query, args := r.scope()
	if !r.super {
		query += `, filters AS (SELECT t.groupid,t.tag,t.value FROM tag_filter t
 JOIN users_groups g ON g.usrgrpid=t.usrgrpid WHERE g.userid=?) `
		args = append(args, r.user.ID)
	}
	query += "SELECT e.eventid,e.objectid,e.clock,e.name,e.severity,e.acknowledged,"
	if q.Page == "events" {
		query += "e.value FROM events e WHERE e.source=0 AND e.object=0 AND e.clock>=?"
		args = append(args, time.Now().Add(-time.Duration(q.Hours)*time.Hour).Unix())
	} else {
		query += `CASE WHEN EXISTS (SELECT 1 FROM event_suppress x WHERE x.eventid=e.eventid)
 THEN 1 ELSE 0 END AS suppressed FROM problem e WHERE e.source=0 AND e.object=0 AND e.r_eventid IS NULL`
	}
	if q.Search != "" {
		query += " AND LOWER(e.name) LIKE LOWER(?) ESCAPE '!'"
		args = append(args, pattern(q.Search))
	}
	if q.Host != "" {
		query += " AND EXISTS (SELECT 1 FROM functions f JOIN items i ON i.itemid=f.itemid WHERE f.triggerid=e.objectid AND i.hostid=?)"
		args = append(args, q.Host)
	}
	if !r.super {
		// Every item of a multi-host trigger must be readable, even when the request filters one host.
		query += ` AND EXISTS (SELECT 1 FROM functions f WHERE f.triggerid=e.objectid)
 AND NOT EXISTS (SELECT 1 FROM functions f LEFT JOIN items i ON i.itemid=f.itemid
 LEFT JOIN visible v ON v.hostid=i.hostid WHERE f.triggerid=e.objectid AND v.hostid IS NULL)
 AND (NOT EXISTS (SELECT 1 FROM filters) OR EXISTS (
 SELECT 1 FROM functions f JOIN items i ON i.itemid=f.itemid
 JOIN hosts_groups hg ON hg.hostid=i.hostid JOIN filters tf ON tf.groupid=hg.groupid
 WHERE f.triggerid=e.objectid AND (` + r.equal("tf.tag", "''") + " OR EXISTS (SELECT 1 FROM "
		if q.Page == "events" {
			// Recovery events inherit the access tags of their original problem.
			query += `event_tag t WHERE ((e.value=1 AND t.eventid=e.eventid)
 OR (e.value=0 AND EXISTS (SELECT 1 FROM event_recovery er WHERE er.r_eventid=e.eventid AND er.eventid=t.eventid)))`
		} else {
			query += "problem_tag t WHERE t.eventid=e.eventid"
		}
		query += " AND " + r.equal("t.tag", "tf.tag") + " AND (" + r.equal("tf.value", "''") + " OR " + r.equal("t.value", "tf.value") + ")))))"
	}
	rows, err := r.query(query+" ORDER BY e.eventid DESC LIMIT ?", append(args, pageSize+1)...)
	if err != nil || len(rows) == 0 {
		return rows, err
	}
	ids := []any{}
	for _, event := range rows {
		ids = append(ids, event["objectid"])
		delete(event, "objectid")
	}
	if !r.user.Policy.allows("event.get") {
		return rows, nil
	}
	names, err := r.query(`SELECT DISTINCT f.triggerid,h.hostid,h.name FROM functions f JOIN items i ON i.itemid=f.itemid
 JOIN hosts h ON h.hostid=i.hostid WHERE f.triggerid IN (`+placeholders(len(ids))+") ORDER BY h.name,h.hostid", ids...)
	if err != nil {
		return nil, err
	}
	byTrigger := map[any][]params{}
	for _, h := range names {
		id := h["triggerid"]
		delete(h, "triggerid")
		byTrigger[id] = append(byTrigger[id], h)
	}
	for i, event := range rows {
		event["hosts"] = byTrigger[ids[i]]
	}
	return rows, nil
}

func historySeconds(value string) (int64, error) {
	multiplier := int64(1)
	for suffix, scale := range map[string]int64{"s": 1, "m": 60, "h": 3600, "d": 86400, "w": 604800} {
		if strings.HasSuffix(value, suffix) {
			multiplier = scale
			value = strings.TrimSuffix(value, suffix)
			break
		}
	}
	n, err := strconv.ParseInt(value, 10, 32)
	if err != nil || n <= 0 {
		return 0, errAPI
	}
	return n * multiplier, nil
}

func (r *reader) latest(q filter) ([]params, error) {
	settings, err := r.query("SELECT value_str FROM portal_history_period")
	if err != nil || len(settings) != 1 {
		return nil, errAPI
	}
	seconds, err := historySeconds(settings[0]["value_str"].(string))
	if err != nil {
		return nil, err
	}
	since := time.Now().Unix() - seconds
	query, args := r.scope()
	query += `SELECT i.itemid,i.name,n.name_resolved,i.units,i.value_type,COALESCE(rt.state,0) AS state
 FROM items i JOIN visible h ON h.hostid=i.hostid
 LEFT JOIN item_rtdata rt ON rt.itemid=i.itemid LEFT JOIN item_rtname n ON n.itemid=i.itemid
 WHERE h.hostid=? AND h.status=0 AND i.status=0 AND i.flags IN (0,4)
 AND i.type<>9 AND i.value_type IN (0,3)`
	args = append(args, q.Host)
	if q.Search != "" {
		query += " AND LOWER(i.name) LIKE LOWER(?) ESCAPE '!'"
		args = append(args, pattern(q.Search))
	}
	rows, err := r.query(query+" ORDER BY i.name,i.itemid LIMIT ?", append(args, pageSize+1)...)
	if err != nil {
		return nil, err
	}
	// Read only already authorized numeric IDs. Two index lookups per item in a single
	// repeatable-read snapshot avoid scanning and sorting all history for a host.
	for kind, table := range map[string]string{"0": "history", "3": "history_uint"} {
		var ids []any
		byID := map[any]params{}
		for _, item := range rows {
			if item["value_type"] != kind {
				continue
			}
			ids = append(ids, item["itemid"])
			byID[item["itemid"]] = item
		}
		if len(ids) == 0 {
			continue
		}
		if r.history != nil {
			if err := r.history.latest(r.ctx, table, ids, since, byID); err != nil {
				return nil, err
			}
			continue
		}
		clause := " FROM " + table + " v WHERE v.itemid=i.itemid AND v.clock>=? ORDER BY v.clock DESC,v.ns DESC LIMIT 1)"
		values, err := r.query("SELECT i.itemid,(SELECT v.clock"+clause+" AS lastclock,(SELECT v.value"+clause+" AS lastvalue FROM items i WHERE i.itemid IN ("+placeholders(len(ids))+")", append([]any{since, since}, ids...)...)
		if err != nil {
			return nil, err
		}
		for _, v := range values {
			row := byID[v["itemid"]]
			row["lastclock"] = v["lastclock"]
			row["lastvalue"] = v["lastvalue"]
		}
	}
	return rows, nil
}
