// SPDX-License-Identifier: AGPL-3.0-only
// Command zabbix_portal serves the desktop console behind a trusted TLS proxy.
package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"log"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strings"
	"sync"
	"time"

	rd "golang.zabbix.com/agent2/pkg/remotedesktop"
)

const cookieName = "__Host-zabbix-portal"
const lifetime = 30 * time.Minute
const enrollLifetime = 15 * time.Minute

var validID = regexp.MustCompile("^[1-9][0-9]{0,19}$")

type entry struct {
	session
	expires time.Time
}
type portal struct {
	api      api
	store    *store
	origin   string
	secret   []byte
	gateway  string // host:port of the gateway agent listener, given to mobile devices
	mu       sync.Mutex
	sessions map[string]entry
}

func random() string {
	var buf [16]byte
	rand.Read(buf[:])
	return hex.EncodeToString(buf[:])
}
func (p *portal) revoke(s session) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	var ok bool
	if p.api.call(ctx, s.ID, "user.logout", []string{}, &ok) != nil || !ok {
		slog.Warn("upstream logout failed", "userid", s.User)
	}
}
func (p *portal) cleanup() {
	for now := range time.Tick(time.Minute) {
		var expired []session
		p.mu.Lock()
		for key, e := range p.sessions {
			if !now.Before(e.expires) {
				delete(p.sessions, key)
				expired = append(expired, e.session)
			}
		}
		p.mu.Unlock()
		for _, s := range expired {
			p.revoke(s)
		}
	}
}
func (p *portal) handler(root string) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /api/login", p.login)
	mux.HandleFunc("POST /api/logout", p.authenticated)
	mux.HandleFunc("POST /api/computers", p.authenticated)
	mux.HandleFunc("POST /api/monitor", p.authenticated)
	mux.HandleFunc("POST /api/connect", p.authenticated)
	mux.HandleFunc("POST /api/mobile/enroll", p.authenticated)
	mux.Handle("GET /", http.FileServer(http.Dir(root)))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("Content-Security-Policy", "default-src 'self'; connect-src 'self' "+strings.Replace(p.origin, "https://", "wss://", 1)+"; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; frame-ancestors 'none'; base-uri 'none'; object-src 'none'; form-action 'self'")
		if strings.HasPrefix(r.URL.Path, "/api/") {
			if r.Method != "POST" || r.Header.Get("Origin") != p.origin || r.Header.Get("Content-Type") != "application/json" {
				w.WriteHeader(http.StatusForbidden)
				return
			}
			r.Body = http.MaxBytesReader(w, r.Body, 4096)
			w.Header().Set("Content-Type", "application/json")
		}
		ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
		defer cancel()
		mux.ServeHTTP(w, r.WithContext(ctx))
	})
}
func (p *portal) login(w http.ResponseWriter, r *http.Request) {
	var credentials struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if json.NewDecoder(r.Body).Decode(&credentials) != nil || credentials.Username == "" || credentials.Password == "" {
		w.WriteHeader(400)
		return
	}
	var s session
	err := p.api.call(r.Context(), "", "user.login", params{"username": credentials.Username, "password": credentials.Password, "userData": true}, &s)
	if errors.Is(err, errAPI) {
		w.WriteHeader(502)
		return
	}
	if err != nil || s.ID == "" || !validID.MatchString(s.User) || s.MFA != "0" {
		w.WriteHeader(401)
		return
	}
	if _, err = p.api.access(r.Context(), s); err != nil {
		p.revoke(s)
		if errors.Is(err, errAPI) {
			w.WriteHeader(502)
		} else {
			w.WriteHeader(403)
		}
		return
	}
	key := random()
	old, _ := r.Cookie(cookieName)
	var previous entry
	p.mu.Lock()
	if len(p.sessions) >= 4096 {
		p.mu.Unlock()
		p.revoke(s)
		w.WriteHeader(503)
		return
	}
	if old != nil {
		previous = p.sessions[old.Value]
		delete(p.sessions, old.Value)
	}
	p.sessions[key] = entry{s, time.Now().Add(lifetime)}
	p.mu.Unlock()
	if previous.ID != "" {
		p.revoke(previous.session)
	}
	setCookie(w, key, int(lifetime.Seconds()))
	w.WriteHeader(204)
}
func setCookie(w http.ResponseWriter, key string, age int) {
	http.SetCookie(w, &http.Cookie{Name: cookieName, Value: key, Path: "/", MaxAge: age, Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode})
}
func (p *portal) authenticated(w http.ResponseWriter, r *http.Request) {
	c, err := r.Cookie(cookieName)
	if err != nil {
		w.WriteHeader(401)
		return
	}
	p.mu.Lock()
	e, found := p.sessions[c.Value]
	logout := r.URL.Path == "/api/logout"
	if logout {
		delete(p.sessions, c.Value)
	}
	p.mu.Unlock()
	if logout {
		setCookie(w, "", -1)
		if found {
			p.revoke(e.session)
		}
		w.WriteHeader(204)
		return
	}
	if !found || !time.Now().Before(e.expires) {
		w.WriteHeader(401)
		return
	}
	if r.URL.Path == "/api/monitor" {
		p.monitor(w, r, c.Value, e)
		return
	}
	var in struct {
		HostID  string
		Mode    string
		Replace bool
	}
	connect := r.URL.Path == "/api/connect"
	enroll := r.URL.Path == "/api/mobile/enroll"
	if (connect || enroll) && (json.NewDecoder(r.Body).Decode(&in) != nil || !validID.MatchString(in.HostID) || (connect && in.Mode != rd.ModeView && in.Mode != rd.ModeControl)) {
		w.WriteHeader(400)
		return
	}
	// The kind is resolved from all of the host's tags, so a host tagged with both kinds stays a
	// computer everywhere; enrollment then insists on a mobile one.
	if enroll {
		in.Mode = rd.ModeControl
	}
	user, hosts, err := p.computers(r.Context(), e.session, in.HostID, "")
	if err != nil {
		if errors.Is(err, errDenied) {
			w.WriteHeader(403)
		} else {
			w.WriteHeader(502)
		}
		return
	}
	p.mu.Lock()
	_, active := p.sessions[c.Value]
	p.mu.Unlock()
	if !active || !time.Now().Before(e.expires) {
		w.WriteHeader(401)
		return
	}
	if !connect && !enroll {
		json.NewEncoder(w).Encode(params{"username": user.Username, "computers": hosts, "pages": user.Pages, "expires": e.expires.Unix()})
		return
	}
	allowed := len(hosts) == 1 && (!enroll || hosts[0].Kind == kindMobile) && ((in.Mode == rd.ModeView && hosts[0].View) || (in.Mode == rd.ModeControl && hosts[0].Control))
	slog.Info("remote desktop request", "userid", user.ID, "username", user.Username, "hostid", in.HostID, "mode", in.Mode, "allowed", allowed)
	if !allowed {
		w.WriteHeader(403)
		return
	}
	if enroll {
		p.enroll(w, user, hosts[0], in.Replace)
		return
	}
	token, err := rd.Sign(&rd.TokenPayload{HostID: in.HostID, Host: hosts[0].Host, UserID: user.ID, Username: user.Username, Mode: in.Mode, Exp: time.Now().Add(30 * time.Second).Unix(), Nonce: random()}, p.secret)
	if err != nil {
		w.WriteHeader(500)
		return
	}
	json.NewEncoder(w).Encode(params{"token": token})
}

// Enrollment hands a mobile device a one-time token to exchange for its own key at the gateway.
// It needs the control right on the host, as it lets a device act as that host.
func (p *portal) enroll(w http.ResponseWriter, user identity, h computer, replace bool) {
	if p.gateway == "" {
		http.Error(w, "enrollment is not configured: PORTAL_GATEWAY_AGENTS is empty", 500)
		return
	}
	exp := time.Now().Add(enrollLifetime)
	token, err := rd.SignEnroll(&rd.EnrollPayload{HostID: h.ID, Host: h.Host, UserID: user.ID, Username: user.Username, Exp: exp.Unix(), Nonce: random(), Replace: replace}, p.secret)
	if err != nil {
		w.WriteHeader(500)
		return
	}
	q := url.Values{"gw": {p.gateway}, "host": {h.Host}, "token": {token}}
	json.NewEncoder(w).Encode(params{"token": token, "gateway": p.gateway, "expires": exp.Unix(), "payload": "zabbix-mobile://enroll?" + q.Encode()})
}

func main() {
	origin := os.Getenv("PORTAL_ORIGIN")
	endpoint := os.Getenv("ZABBIX_API")
	for _, raw := range []string{origin, endpoint} {
		u, err := url.Parse(raw)
		if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
			log.Fatal("invalid HTTPS endpoint")
		}
		if raw == origin && u.Path != "" {
			log.Fatal("PORTAL_ORIGIN must not include a path")
		}
	}
	secret, err := os.ReadFile("/run/secrets/portal-token")
	if err != nil || len(strings.TrimSpace(string(secret))) < 32 {
		log.Fatal("missing or short token secret")
	}
	gateway := os.Getenv("PORTAL_GATEWAY_AGENTS")
	if _, port, err := net.SplitHostPort(gateway); gateway != "" && (err != nil || port == "" || strings.ContainsAny(gateway, "/?#@ ")) {
		log.Fatal("PORTAL_GATEWAY_AGENTS must be host:port")
	}
	p := &portal{gateway: gateway, api: api{endpoint, &http.Client{Timeout: 8 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}, origin: origin, secret: []byte(strings.TrimSpace(string(secret))), sessions: make(map[string]entry)}
	if path := os.Getenv("PORTAL_DB_FILE"); path != "" {
		p.store, err = openStore(path)
		if err != nil {
			log.Fatal("cannot initialize read-only monitoring database, check configuration and TLS")
		}
		defer p.store.db.Close()
	}
	if path := os.Getenv("PORTAL_CLICKHOUSE_FILE"); path != "" {
		if p.store == nil || p.store.driver != "postgres" {
			log.Fatal("ClickHouse requires the PostgreSQL reader")
		}
		p.store.history, err = openHistory(path)
		if err != nil {
			log.Fatal("invalid ClickHouse configuration")
		}
	}
	go p.cleanup()
	server := &http.Server{Addr: ":8080", Handler: p.handler("/srv"), ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 10 * time.Second, WriteTimeout: 25 * time.Second, IdleTimeout: 60 * time.Second}
	log.Fatal(server.ListenAndServe())
}
