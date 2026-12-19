/*
** Copyright (C) 2001-2026 Zabbix SIA
**
** This program is free software: you can redistribute it and/or modify it under the terms of
** the GNU Affero General Public License as published by the Free Software Foundation, version 3.
**
** This program is distributed in the hope that it will be useful, but WITHOUT ANY WARRANTY;
** without even the implied warranty of MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.
** See the GNU Affero General Public License for more details.
**
** You should have received a copy of the GNU Affero General Public License along with this program.
** If not, see <https://www.gnu.org/licenses/>.
**/

package remotegw

import (
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/hashicorp/yamux"
)

// agentConn is a connected agent.
type agentConn struct {
	host        string
	version     int
	kind        string // remotedesktop.ClientAgent or ClientAndroid
	addr        string
	connectedAt time.Time
	session     *yamux.Session
	sessions    atomic.Int32
}

// agentStatus is an agent entry of GET /status.
type agentStatus struct {
	Host        string    `json:"host"`
	Version     int       `json:"version"`
	Kind        string    `json:"kind"`
	Address     string    `json:"address"`
	ConnectedAt time.Time `json:"connected_at"`
	Sessions    int32     `json:"sessions"`
}

// registry holds connected agents by host name.
type registry struct {
	mu     sync.Mutex
	agents map[string]*agentConn
}

func newRegistry() *registry {
	return &registry{agents: make(map[string]*agentConn)}
}

// register adds the agent and returns the agent it replaced with the same host, if any.
func (r *registry) register(a *agentConn) *agentConn {
	r.mu.Lock()
	defer r.mu.Unlock()

	old := r.agents[a.host]
	r.agents[a.host] = a

	return old
}

// unregister removes the agent unless it has already been replaced by a newer connection.
func (r *registry) unregister(a *agentConn) {
	r.mu.Lock()
	defer r.mu.Unlock()

	if r.agents[a.host] == a {
		delete(r.agents, a.host)
	}
}

func (r *registry) get(host string) *agentConn {
	r.mu.Lock()
	defer r.mu.Unlock()

	return r.agents[host]
}

func (r *registry) list() []agentStatus {
	r.mu.Lock()
	defer r.mu.Unlock()

	out := make([]agentStatus, 0, len(r.agents))
	for _, a := range r.agents {
		out = append(out, agentStatus{
			Host:        a.host,
			Version:     a.version,
			Kind:        a.kind,
			Address:     a.addr,
			ConnectedAt: a.connectedAt,
			Sessions:    a.sessions.Load(),
		})
	}

	slices.SortFunc(out, func(a, b agentStatus) int { return strings.Compare(a.Host, b.Host) })

	return out
}

func (r *registry) closeAll() {
	r.mu.Lock()
	defer r.mu.Unlock()

	for _, a := range r.agents {
		a.session.Close() //nolint:errcheck,gosec // shutting down
	}
}

// nonceStore remembers used token nonces until their tokens expire.
type nonceStore struct {
	mu     sync.Mutex
	nonces map[string]int64 // nonce -> token exp
}

func newNonceStore() *nonceStore {
	return &nonceStore{nonces: make(map[string]int64)}
}

// use marks the nonce as used. It returns false if the nonce has been used before.
func (s *nonceStore) use(nonce string, exp int64, now time.Time) bool {
	s.mu.Lock()
	defer s.mu.Unlock()

	unix := now.Unix()

	for n, e := range s.nonces {
		if unix >= e {
			delete(s.nonces, n)
		}
	}

	if _, ok := s.nonces[nonce]; ok {
		return false
	}

	s.nonces[nonce] = exp

	return true
}
