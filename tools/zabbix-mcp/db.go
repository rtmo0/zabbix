// SPDX-License-Identifier: AGPL-3.0-only
package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/go-sql-driver/mysql"
	_ "github.com/lib/pq"
)

// config is the private JSON file named by ZABBIX_MCP_DB_FILE.
type config struct {
	Driver   string `json:"driver"`
	Host     string `json:"host"`
	Port     int    `json:"port"`
	Database string `json:"database"`
	User     string `json:"user"`
	Password string `json:"password"`
	CA       string `json:"ca,omitempty"`
	Insecure bool   `json:"insecure,omitempty"`
}

type zbx struct {
	db     *sql.DB
	driver string
}

func loopback(host string) bool {
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func readConfig(path string) (config, error) {
	var c config
	f, err := os.Open(path)
	if err != nil {
		return c, errors.New("cannot open ZABBIX_MCP_DB_FILE")
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 {
		return c, errors.New("database file must be a private regular file (chmod 600)")
	}
	data, err := io.ReadAll(io.LimitReader(f, 8193))
	if err != nil || len(data) > 8192 || json.Unmarshal(data, &c) != nil {
		return c, errors.New("invalid database file")
	}
	if c.Driver != "postgres" && c.Driver != "mysql" || c.Host == "" || c.Port < 1 || c.Port > 65535 || c.Database == "" || c.User == "" {
		return c, errors.New("database file needs driver (postgres or mysql), host, port, database and user")
	}
	if c.Insecure && !loopback(c.Host) {
		return c, errors.New("insecure connections are allowed only on loopback")
	}
	return c, nil
}

func dsn(c config) (string, error) {
	addr := net.JoinHostPort(c.Host, strconv.Itoa(c.Port))
	if c.Driver == "mysql" {
		cfg := mysql.NewConfig()
		cfg.Net, cfg.Addr, cfg.User, cfg.Passwd, cfg.DBName = "tcp", addr, c.User, c.Password, c.Database
		cfg.Timeout, cfg.ReadTimeout = 5*time.Second, 20*time.Second
		if !c.Insecure {
			cfg.TLSConfig = "true"
		}
		if c.CA != "" {
			return "", errors.New("ca is supported only for postgres; add the CA to the system store for mysql")
		}
		return cfg.FormatDSN(), nil
	}
	q := url.Values{"connect_timeout": {"5"}, "sslmode": {"verify-full"}}
	if c.Insecure {
		q.Set("sslmode", "disable")
	} else if c.CA != "" {
		q.Set("sslrootcert", c.CA)
	}
	u := url.URL{Scheme: "postgres", Host: addr, User: url.UserPassword(c.User, c.Password), Path: "/" + c.Database, RawQuery: q.Encode()}
	return u.String(), nil
}

func open(path string) (*zbx, error) {
	c, err := readConfig(path)
	if err != nil {
		return nil, err
	}
	source, err := dsn(c)
	if err != nil {
		return nil, err
	}
	db, err := sql.Open(c.Driver, source)
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(4)
	db.SetConnMaxLifetime(5 * time.Minute)
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
	defer cancel()
	if err = db.PingContext(ctx); err != nil {
		db.Close()
		return nil, errors.New("cannot connect to the Zabbix database")
	}
	return &zbx{db, c.Driver}, nil
}

// bind turns ? placeholders into $N for PostgreSQL. Queries are static; values never go into the text.
func (z *zbx) bind(query string) string {
	if z.driver != "postgres" {
		return query
	}
	var b strings.Builder
	n := 0
	for _, r := range query {
		if r == '?' {
			n++
			b.WriteString("$" + strconv.Itoa(n))
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}

func (z *zbx) rows(ctx context.Context, query string, args ...any) ([]fields, error) {
	rs, err := z.db.QueryContext(ctx, z.bind(query), args...)
	if err != nil {
		return nil, errors.New("database query failed")
	}
	defer rs.Close()
	cols, err := rs.Columns()
	if err != nil {
		return nil, err
	}
	out := []fields{}
	for rs.Next() {
		vals := make([]sql.NullString, len(cols))
		ptrs := make([]any, len(cols))
		for i := range vals {
			ptrs[i] = &vals[i]
		}
		if err := rs.Scan(ptrs...); err != nil {
			return nil, err
		}
		row := fields{}
		for i, c := range cols {
			if vals[i].Valid {
				row[c] = vals[i].String
			} else {
				row[c] = nil
			}
		}
		out = append(out, row)
	}
	return out, rs.Err()
}

// tables lists the id columns create may allocate; nextid never sees other names.
var tables = map[string]string{"hosts": "hostid", "interface": "interfaceid", "hosts_groups": "hostgroupid", "hgset": "hgsetid"}

// nextid allocates one id the way the Zabbix server does: through the shared ids table, locked for the transaction.
func (z *zbx) nextid(ctx context.Context, tx *sql.Tx, table string) (uint64, error) {
	field, ok := tables[table]
	if !ok {
		return 0, errors.New("unknown table")
	}
	var next uint64
	err := tx.QueryRowContext(ctx, z.bind("SELECT nextid FROM ids WHERE table_name=? AND field_name=? FOR UPDATE"), table, field).Scan(&next)
	if errors.Is(err, sql.ErrNoRows) {
		if err = tx.QueryRowContext(ctx, fmt.Sprintf("SELECT COALESCE(MAX(%s),0) FROM %s", field, table)).Scan(&next); err != nil {
			return 0, err
		}
		_, err = tx.ExecContext(ctx, z.bind("INSERT INTO ids (table_name,field_name,nextid) VALUES (?,?,?)"), table, field, next+1)
		return next + 1, err
	}
	if err != nil {
		return 0, err
	}
	_, err = tx.ExecContext(ctx, z.bind("UPDATE ids SET nextid=? WHERE table_name=? AND field_name=?"), next+1, table, field)
	return next + 1, err
}
