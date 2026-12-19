// SPDX-License-Identifier: AGPL-3.0-only
package main

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/go-sql-driver/mysql"
	_ "github.com/lib/pq"
)

// The direct reader must honor the same method ACLs as the JSON-RPC client.
type policy struct {
	Access  json.Number `json:"api.access"`
	Mode    json.Number `json:"api.mode"`
	Methods []string    `json:"api"`
}

func (p policy) allows(method string) bool {
	if p.Access != "1" || p.Methods == nil || p.Mode != "0" && p.Mode != "1" {
		return false
	}
	service, verb, ok := strings.Cut(method, ".")
	if !ok {
		return false
	}
	for _, mask := range p.Methods {
		if mask == "*" || mask == "*.*" || mask == method || mask == service+".*" || mask == "*."+verb {
			return p.Mode == "1"
		}
	}
	return p.Mode == "0"
}

type store struct {
	history *clickHouse
	db      *sql.DB
	driver  string
}
type reader struct {
	history *clickHouse
	tx      *sql.Tx
	ctx     context.Context
	driver  string
	user    identity
	super   bool
}

type databaseConfig struct {
	Driver, Host, Database, User, Password string
	BundledCA                              bool
	Port                                   int
}

func openStore(path string) (*store, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var c databaseConfig
	if json.Unmarshal(data, &c) != nil || c.Host == "" || c.Port < 1 || c.Port > 65535 || c.Database == "" || c.User == "" || c.Password == "" {
		return nil, errors.New("invalid database configuration")
	}
	addr := net.JoinHostPort(c.Host, strconv.Itoa(c.Port))
	var dsn string
	switch c.Driver {
	case "mysql":
		cfg := mysql.NewConfig()
		cfg.Net = "tcp"
		cfg.Addr = addr
		cfg.User = c.User
		cfg.Passwd = c.Password
		cfg.DBName = c.Database
		cfg.TLSConfig = "true"
		cfg.Timeout = 5 * time.Second
		cfg.ReadTimeout = 12 * time.Second
		dsn = cfg.FormatDSN()
	case "postgres":
		endpoint := url.URL{Scheme: "postgres", Host: addr, User: url.UserPassword(c.User, c.Password), Path: "/" + c.Database, RawQuery: "sslmode=verify-full&connect_timeout=5&sslrootcert=/etc/ssl/certs/ca-certificates.crt"}
		if c.BundledCA {
			values := endpoint.Query()
			values.Set("sslrootcert", "/run/secrets/postgres.crt")
			endpoint.RawQuery = values.Encode()
		}
		dsn = endpoint.String()
	default:
		return nil, errors.New("unsupported database")
	}
	db, err := sql.Open(c.Driver, dsn)
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(8)
	db.SetMaxIdleConns(2)
	db.SetConnMaxLifetime(5 * time.Minute)
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
	defer cancel()
	var count int
	if err = db.QueryRowContext(ctx, "SELECT COUNT(*) FROM portal_identity WHERE 1=0").Scan(&count); err != nil {
		db.Close()
		return nil, err
	}
	return &store{db: db, driver: c.Driver}, nil
}

// All statements are static SQL with positional parameters. No values are interpolated.
func (r *reader) bind(query string) string {
	if r.driver != "postgres" {
		return query
	}
	parts := strings.Split(query, "?")
	var buf strings.Builder
	for i, v := range parts {
		if i > 0 {
			buf.WriteString("$" + strconv.Itoa(i))
		}
		buf.WriteString(v)
	}
	return buf.String()
}

func (r *reader) query(query string, args ...any) ([]params, error) {
	rows, err := r.tx.QueryContext(r.ctx, r.bind(query), args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	columns, err := rows.Columns()
	if err != nil {
		return nil, err
	}
	result := []params{}
	values := make([]sql.NullString, len(columns))
	dest := make([]any, len(columns))
	for i := range values {
		dest[i] = &values[i]
	}
	for rows.Next() {
		if err = rows.Scan(dest...); err != nil {
			return nil, err
		}
		row := params{}
		for i, name := range columns {
			row[name] = values[i].String
		}
		result = append(result, row)
	}
	return result, rows.Err()
}

// Match the upstream login to this database, even if a deployment points to the wrong instance.
// The database account sees only a digest of the session identifier through portal_identity.
func (st *store) begin(ctx context.Context, s session, user identity, method string) (*reader, error) {
	if !user.Policy.allows(method) || s.User != user.ID || s.ID == "" {
		return nil, errDenied
	}
	tx, err := st.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true, Isolation: sql.LevelRepeatableRead})
	if err != nil {
		return nil, err
	}
	r := &reader{tx: tx, ctx: ctx, driver: st.driver, user: user, history: st.history}
	hash := sha256.Sum256([]byte(s.ID))
	rows, err := r.query("SELECT username,role_type FROM portal_identity WHERE session_digest=? AND userid=? AND roleid=?", hex.EncodeToString(hash[:]), user.ID, user.Role)
	if err != nil || len(rows) != 1 || rows[0]["username"] != user.Username {
		tx.Rollback()
		if err != nil {
			return nil, err
		}
		return nil, errDenied
	}
	r.super = rows[0]["role_type"] == "3"
	return r, nil
}

func (st *store) monitor(ctx context.Context, s session, user identity, q filter) ([]params, error) {
	method := map[string]string{"hosts": "host.get", "latest": "item.get", "events": "event.get", "problems": "problem.get"}[q.Page]
	r, err := st.begin(ctx, s, user, method)
	if err != nil {
		return nil, err
	}
	defer r.tx.Rollback()
	switch q.Page {
	case "hosts":
		return r.hosts(q)
	case "latest":
		return r.latest(q)
	case "events", "problems":
		return r.incidents(q)
	default:
		return nil, errDenied
	}
}

// A missing permission row denies access. Host prototypes and templates are excluded.
func (r *reader) scope() (string, []any) {
	if r.super {
		return "WITH visible AS (SELECT hostid,host,name,status,maintenance_status,3 AS perm FROM hosts WHERE status IN (0,1) AND flags IN (0,4)) ", nil
	}
	return `WITH visible AS (
 SELECT h.hostid,h.host,h.name,h.status,h.maintenance_status,p.permission AS perm
 FROM hosts h JOIN host_hgset hh ON hh.hostid=h.hostid
 JOIN permission p ON p.hgsetid=hh.hgsetid
 JOIN user_ugset ug ON ug.ugsetid=p.ugsetid
 WHERE ug.userid=? AND p.permission IN (2,3) AND h.status IN (0,1) AND h.flags IN (0,4)) `, []any{r.user.ID}
}

func (st *store) computers(ctx context.Context, s session, user identity, only, kind string, view, control bool) (identity, []computer, error) {
	r, err := st.begin(ctx, s, user, "host.get")
	if err != nil {
		return user, nil, err
	}
	defer r.tx.Rollback()
	query, args := r.scope()
	query += `SELECT DISTINCT v.hostid,v.host,v.name,v.perm,t.tag,t.value FROM visible v JOIN host_tag t ON t.hostid=v.hostid WHERE t.tag='device' AND t.value IN (?,?)`
	want := kinds(kind)
	args = append(args, want[0], want[len(want)-1])
	if only != "" {
		query += " AND v.hostid=?"
		args = append(args, only)
	}
	rows, err := r.query(query+" ORDER BY v.name,v.hostid,t.value", args...)
	if err != nil {
		return user, nil, err
	}
	out := []computer{}
	seen := map[string]bool{}
	for _, row := range rows {
		value, _ := row["value"].(string)
		id, _ := row["hostid"].(string)
		if row["tag"] != "device" || (value != want[0] && value != want[len(want)-1]) || seen[id] {
			continue
		}
		// Rows are sorted by tag value, so a host tagged with both kinds is a computer.
		seen[id] = true
		write := control && row["perm"] == "3"
		if view || write {
			out = append(out, computer{ID: id, Name: row["name"].(string), Host: row["host"].(string), View: view, Control: write, Kind: value})
		}
	}
	return user, out, nil
}

func pattern(value string) string {
	return "%" + strings.NewReplacer("!", "!!", "%", "!%", "_", "!_").Replace(value) + "%"
}

func (r *reader) hosts(q filter) ([]params, error) {
	query, args := r.scope()
	query += "SELECT v.hostid,v.name,v.host,v.status,v.maintenance_status,COALESCE(rt.active_available,0) AS active_available FROM visible v LEFT JOIN host_rtdata rt ON rt.hostid=v.hostid WHERE 1=1"
	if q.Host != "" {
		query += " AND v.hostid=?"
		args = append(args, q.Host)
	}
	if q.Search != "" {
		query += " AND (LOWER(v.name) LIKE LOWER(?) ESCAPE '!' OR LOWER(v.host) LIKE LOWER(?) ESCAPE '!')"
		args = append(args, pattern(q.Search), pattern(q.Search))
	}
	rows, err := r.query(query+" ORDER BY v.name,v.hostid LIMIT ?", append(args, pageSize+1)...)
	if err != nil || len(rows) == 0 {
		return rows, err
	}
	ids := make([]any, 0, len(rows))
	byID := map[any]params{}
	for _, h := range rows {
		ids = append(ids, h["hostid"])
		byID[h["hostid"]] = h
		h["interfaces"] = []params{}
	}
	interfaces, err := r.query("SELECT hostid,type,available FROM interface WHERE hostid IN ("+placeholders(len(ids))+") ORDER BY interfaceid", ids...)
	if err != nil {
		return nil, err
	}
	for _, i := range interfaces {
		h := byID[i["hostid"]]
		delete(i, "hostid")
		h["interfaces"] = append(h["interfaces"].([]params), i)
	}
	return rows, nil
}

func placeholders(n int) string { return strings.TrimSuffix(strings.Repeat("?,", n), ",") }
