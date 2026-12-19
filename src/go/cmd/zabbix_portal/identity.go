// SPDX-License-Identifier: AGPL-3.0-only
package main

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/bcrypt"
)

// session is the portal's own login. The portal never holds a Zabbix frontend or API session.
type params map[string]any

type session struct {
	User string
}
type computer struct {
	ID      string `json:"hostid"`
	Host    string `json:"host"`
	Name    string `json:"name"`
	View    bool   `json:"view"`
	Control bool   `json:"control"`
	Kind    string `json:"kind"`
}

type identity struct {
	Pages    map[string]bool `json:"-"`
	View     bool            `json:"-"` // actions.remote_desktop_view
	Control  bool            `json:"-"` // actions.remote_desktop_control
	ID       string          `json:"userid"`
	Username string          `json:"username"`
	Role     string          `json:"roleid"`
}

var errAPI = errors.New("database unavailable")
var errDenied = errors.New("access denied")

// A bcrypt hash of a random password: unknown users cost the same time as wrong passwords.
var dummyHash, _ = bcrypt.GenerateFromPassword([]byte(random()), bcrypt.DefaultCost)

// The portal pages map to the "ui.*" rules of the Zabbix role.
var portalPages = []string{"monitoring.hosts", "monitoring.problems", "monitoring.latest_data"}

// authenticate checks a password against the Zabbix user table. portal_user lists only users that
// may sign in with an internal password: no disabled group, no LDAP-only or frontend-disabled group,
// no group that requires MFA.
func (st *store) authenticate(ctx context.Context, username, password string) (string, error) {
	var id, hash string
	err := st.db.QueryRowContext(ctx, st.bind("SELECT userid,passwd FROM portal_user WHERE username=?"), username).Scan(&id, &hash)
	if errors.Is(err, sql.ErrNoRows) {
		bcrypt.CompareHashAndPassword(dummyHash, []byte(password))
		return "", errDenied
	}
	if err != nil {
		return "", errAPI
	}
	// Legacy MD5 hashes are upgraded by the Zabbix frontend only; refuse them instead of accepting MD5.
	if !strings.HasPrefix(hash, "$2") || bcrypt.CompareHashAndPassword([]byte(hash), []byte(password)) != nil || !validID.MatchString(id) {
		return "", errDenied
	}
	return id, nil
}

// access reads the current user and role on every request. Never accept role or user IDs from the browser.
func (st *store) access(ctx context.Context, s session) (identity, error) {
	user := identity{ID: s.User, Pages: map[string]bool{}}
	err := st.db.QueryRowContext(ctx, st.bind("SELECT username,roleid FROM portal_user WHERE userid=?"), s.User).Scan(&user.Username, &user.Role)
	if errors.Is(err, sql.ErrNoRows) {
		return user, errDenied
	}
	if err != nil {
		return user, errAPI
	}
	rows, err := st.db.QueryContext(ctx, st.bind("SELECT name,value_int FROM portal_role_rule WHERE roleid=? ORDER BY name"), user.Role)
	if err != nil {
		return user, errAPI
	}
	defer rows.Close()
	ui := map[string]string{}
	uiDefault := "1"
	for rows.Next() {
		var name string
		var number sql.NullString
		if rows.Scan(&name, &number) != nil {
			return user, errAPI
		}
		switch {
		case name == "ui.default_access":
			uiDefault = number.String
		case strings.HasPrefix(name, "ui."):
			ui[strings.TrimPrefix(name, "ui.")] = number.String
		// Remote desktop rights are opt-in: they are granted only by an explicit rule.
		case name == "actions.remote_desktop_view":
			user.View = number.String == "1"
		case name == "actions.remote_desktop_control":
			user.Control = number.String == "1"
		}
	}
	if rows.Err() != nil {
		return user, errAPI
	}
	for _, page := range portalPages {
		status, ok := ui[page]
		if !ok {
			status = uiDefault
		}
		user.Pages[page] = status == "1"
	}
	return user, nil
}

// limiter slows down password guessing per user name. The portal database account is read-only,
// so failures are counted in memory instead of users.attempt_failed.
type limiter struct {
	mu    sync.Mutex
	fails map[string]attempts
}
type attempts struct {
	count int
	until time.Time
}

const maxFailures = 5
const blockTime = 30 * time.Second

func (l *limiter) blocked(name string, now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	a := l.fails[name]
	return a.count >= maxFailures && now.Before(a.until)
}

func (l *limiter) record(name string, ok bool, now time.Time) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.fails == nil {
		l.fails = map[string]attempts{}
	}
	if ok {
		delete(l.fails, name)
		return
	}
	if len(l.fails) >= 65536 {
		for k, a := range l.fails {
			if !now.Before(a.until) {
				delete(l.fails, k)
			}
		}
	}
	a := l.fails[name]
	if !now.Before(a.until) && a.count >= maxFailures {
		a.count = 0
	}
	a.count++
	a.until = now.Add(blockTime)
	l.fails[name] = a
}

// Device kinds a remote session can target (the value of the host tag device=...).
const (
	kindComputer = "computer"
	kindMobile   = "mobile"
)

// kinds returns the device kinds selected by kind: "" means every remote-capable kind.
func kinds(kind string) []string {
	if kind == "" {
		return []string{kindComputer, kindMobile}
	}
	return []string{kind}
}

// computers lists remote-capable hosts of the given kind ("" = computers and mobile devices) that the
// user may view or control. Each result carries its kind.
func (p *portal) computers(ctx context.Context, s session, only, kind string) (identity, []computer, error) {
	user, err := p.store.access(ctx, s)
	if err != nil {
		return user, nil, err
	}
	if !user.View && !user.Control {
		return user, []computer{}, nil
	}
	return p.store.computers(ctx, user, only, kind, user.View, user.Control)
}
