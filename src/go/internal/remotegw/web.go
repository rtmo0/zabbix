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
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gorilla/websocket"
	"golang.zabbix.com/agent2/pkg/remotedesktop"
	"golang.zabbix.com/sdk/errs"
	"golang.zabbix.com/sdk/log"
)

const (
	wsWriteTimeout = 10 * time.Second
	wsReadLimit    = 4 * 1024 * 1024
	streamBufSize  = 64 * 1024

	// maxCloseReasonLen keeps the close frame within the 125-byte control frame limit.
	maxCloseReasonLen = 123
)

// Handler returns the web listener handler: GET /ws and GET /status.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /ws", s.handleWS)
	mux.HandleFunc("GET /status", s.handleStatus)

	return mux
}

type statusResponse struct {
	Agents      []agentStatus `json:"agents"`
	Sessions    int           `json:"sessions"`
	MaxSessions int           `json:"max_sessions"`
}

func (s *Server) handleStatus(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "application/json")

	err := json.NewEncoder(w).Encode(statusResponse{
		Agents:      s.agents.list(),
		Sessions:    len(s.slots),
		MaxSessions: cap(s.slots),
	})
	if err != nil {
		log.Debugf("failed to write status response: %s", err)
	}
}

func (s *Server) handleWS(w http.ResponseWriter, r *http.Request) {
	// Added before the connection is hijacked, while http.Server.Shutdown still waits for it,
	// so it cannot race with wg.Wait in Run.
	s.wg.Add(1)
	defer s.wg.Done()

	client := clientAddr(r)
	now := s.now()

	// Select only "binary" in the response. Never echo the credential or put it in the request URI.
	var token string
	if protocols := websocket.Subprotocols(r); len(protocols) == 2 && protocols[0] == "binary" {
		if value, ok := strings.CutPrefix(protocols[1], "zabbix."); ok {
			token = value
		}
	}

	p, err := remotedesktop.Verify(token, s.secret, now)
	if err != nil {
		log.Warningf("rejected web session from %s: %s", client, err)
		http.Error(w, "invalid token", http.StatusUnauthorized)

		return
	}

	agent := s.agents.get(p.Host)
	if agent == nil {
		log.Warningf("rejected web session from %s, user %q: host %q is not connected", client, p.Username, p.Host)
		http.Error(w, "host is not connected", http.StatusNotFound)

		return
	}

	select {
	case s.slots <- struct{}{}:
		defer func() { <-s.slots }()
	default:
		log.Warningf("rejected web session from %s for host %q, user %q: MaxSessions (%d) reached",
			client, p.Host, p.Username, cap(s.slots))
		http.Error(w, "too many sessions", http.StatusServiceUnavailable)

		return
	}

	// The nonce is consumed only once the session can start, so a token rejected for a missing
	// host or MaxSessions can be retried. use() is atomic, so a replayed token still loses.
	if !s.nonces.use(p.Nonce, p.Exp, now) {
		log.Warningf("rejected web session from %s for host %q, user %q: token already used", client, p.Host, p.Username)
		http.Error(w, "token already used", http.StatusForbidden)

		return
	}

	sessionID := newSessionID()

	stream, err := openSession(agent, sessionID, p.Mode)
	if err != nil {
		log.Warningf("cannot open session %s to host %q for user %q: %s", sessionID, p.Host, p.Username, err)
		http.Error(w, "cannot connect to host", http.StatusBadGateway)

		return
	}

	defer stream.Close() //nolint:errcheck // closed by bridge as well

	upgrader := websocket.Upgrader{
		Subprotocols: []string{"binary"},
		// Access is authorized by the one-time token in the handshake, not by cookies, so a
		// cross-origin page gains nothing from opening the socket.
		CheckOrigin: func(*http.Request) bool { return true },
	}

	ws, err := upgrader.Upgrade(w, r, nil)
	if err != nil {
		// Upgrade has already replied with an HTTP error.
		log.Warningf("session %s: websocket upgrade failed: %s", sessionID, err)

		return
	}

	agent.sessions.Add(1)
	defer agent.sessions.Add(-1)

	start := s.now()

	log.Infof("session %s opened: host %q, user %q, mode %s, from %s", sessionID, p.Host, p.Username, p.Mode, client)

	var filter *rfbViewFilter
	if p.Mode == remotedesktop.ModeView {
		filter = newRFBViewFilter()
	}

	reason := s.bridge(ws, stream, filter)

	log.Infof("session %s closed: host %q, user %q, mode %s, duration %s, reason: %s",
		sessionID, p.Host, p.Username, p.Mode, s.now().Sub(start).Round(time.Second), reason)
}

// openSession opens a stream to the agent and requests a VNC session on it.
func openSession(agent *agentConn, sessionID, mode string) (net.Conn, error) {
	stream, err := agent.session.Open()
	if err != nil {
		return nil, errs.Wrap(err, "failed to open stream")
	}

	err = requestSession(stream, sessionID, mode)
	if err != nil {
		stream.Close() //nolint:errcheck,gosec // failed

		return nil, err
	}

	return stream, nil
}

func requestSession(stream net.Conn, sessionID, mode string) error {
	err := stream.SetDeadline(time.Now().Add(handshakeTimeout))
	if err != nil {
		return errs.Wrap(err, "failed to set deadline")
	}

	err = remotedesktop.WriteFrame(stream, remotedesktop.SessionRequest{
		SessionID: sessionID,
		Target:    remotedesktop.TargetVNC,
		Mode:      mode,
	})
	if err != nil {
		return err
	}

	var resp remotedesktop.Response

	err = remotedesktop.ReadFrame(stream, &resp)
	if err != nil {
		return err
	}

	if resp.Status != remotedesktop.StatusOK {
		return errs.Errorf("agent refused: %s", resp.Error)
	}

	err = stream.SetDeadline(time.Time{})
	if err != nil {
		return errs.Wrap(err, "failed to clear deadline")
	}

	return nil
}

// bridge copies binary WebSocket messages to the stream and stream data to binary messages until
// either side closes, a timeout expires or the gateway shuts down. It returns the close reason.
func (s *Server) bridge(ws *websocket.Conn, stream net.Conn, filter *rfbViewFilter) string {
	var (
		lastActivity atomic.Int64
		wg           sync.WaitGroup
	)

	touch := func() { lastActivity.Store(s.now().UnixNano()) }
	touch()

	done := make(chan string, 2)
	pongWait := 2*s.pingInterval + wsWriteTimeout

	ws.SetReadLimit(wsReadLimit)
	ws.SetReadDeadline(s.now().Add(pongWait)) //nolint:errcheck,gosec // error repeats on read
	ws.SetPongHandler(func(string) error { return ws.SetReadDeadline(s.now().Add(pongWait)) })

	wg.Add(2)

	go func() {
		defer wg.Done()

		done <- s.browserToAgent(ws, stream, filter, touch, pongWait)
	}()

	go func() {
		defer wg.Done()

		done <- agentToBrowser(ws, stream, filter, touch)
	}()

	var sessionTimeout <-chan time.Time

	if s.opts.SessionTimeout > 0 {
		t := time.NewTimer(time.Duration(s.opts.SessionTimeout) * time.Second)
		defer t.Stop()

		sessionTimeout = t.C
	}

	ticker := time.NewTicker(s.pingInterval)
	defer ticker.Stop()

	// The idle timer fires when the session could have been idle for IdleTimeout and is re-armed
	// for the rest of it if there was activity meanwhile, independently of the ping interval.
	idle := time.Duration(s.opts.IdleTimeout) * time.Second

	var (
		idleTimer   *time.Timer
		idleTimeout <-chan time.Time
	)

	if idle > 0 {
		idleTimer = time.NewTimer(idle)
		defer idleTimer.Stop()

		idleTimeout = idleTimer.C
	}

	var (
		reason    string
		closeCode = websocket.CloseNormalClosure
	)

loop:
	for {
		select {
		case reason = <-done:
			break loop
		case <-sessionTimeout:
			reason = "session timeout"

			break loop
		case <-s.closing:
			reason = "gateway shutdown"
			closeCode = websocket.CloseGoingAway

			break loop
		case <-idleTimeout:
			left := idle - s.now().Sub(time.Unix(0, lastActivity.Load()))
			if left <= 0 {
				reason = "idle timeout"

				break loop
			}

			idleTimer.Reset(left)
		case <-ticker.C:
			err := ws.WriteControl(websocket.PingMessage, nil, s.now().Add(wsWriteTimeout))
			if err != nil {
				reason = "browser: " + err.Error()

				break loop
			}
		}
	}

	closeText := reason
	if len(closeText) > maxCloseReasonLen {
		closeText = closeText[:maxCloseReasonLen]
	}

	_ = ws.WriteControl(websocket.CloseMessage, websocket.FormatCloseMessage(closeCode, closeText),
		s.now().Add(time.Second))
	ws.Close() //nolint:errcheck,gosec // ends browserToAgent
	// yamux Close only half-closes the stream: Read keeps waiting for the agent's FIN, and a Write
	// may wait for window. An expired deadline ends both at once, so the session slot is not held
	// by an agent that does not answer.
	stream.SetDeadline(time.Now()) //nolint:errcheck,gosec // yamux streams never fail it
	stream.Close()                 //nolint:errcheck,gosec // tells the agent the session is over
	wg.Wait()

	return reason
}

func (s *Server) browserToAgent(
	ws *websocket.Conn, stream net.Conn, filter *rfbViewFilter, touch func(), pongWait time.Duration,
) string {
	for {
		mt, data, err := ws.ReadMessage()
		if err != nil {
			if websocket.IsCloseError(err, websocket.CloseNormalClosure, websocket.CloseGoingAway) {
				return "closed by browser"
			}

			return "browser: " + err.Error()
		}

		if mt != websocket.BinaryMessage {
			return "browser sent a non-binary message"
		}

		touch()
		ws.SetReadDeadline(s.now().Add(pongWait)) //nolint:errcheck,gosec // error repeats on read

		if filter != nil {
			data, err = filter.filterClient(data)
			if err != nil {
				return "view filter: " + err.Error()
			}
		}

		if len(data) == 0 {
			continue
		}

		_, err = stream.Write(data)
		if err != nil {
			return "agent: " + err.Error()
		}
	}
}

func agentToBrowser(ws *websocket.Conn, stream net.Conn, filter *rfbViewFilter, touch func()) string {
	buf := make([]byte, streamBufSize)

	for {
		n, err := stream.Read(buf)
		if n > 0 {
			touch()

			if filter != nil {
				filter.observeServer(buf[:n])
			}

			ws.SetWriteDeadline(time.Now().Add(wsWriteTimeout)) //nolint:errcheck,gosec // error repeats on write

			werr := ws.WriteMessage(websocket.BinaryMessage, buf[:n])
			if werr != nil {
				return "browser: " + werr.Error()
			}
		}

		if err != nil {
			if errors.Is(err, io.EOF) {
				return "closed by agent"
			}

			return "agent: " + err.Error()
		}
	}
}

func newSessionID() string {
	b := make([]byte, 16)
	rand.Read(b) //nolint:errcheck,gosec // crypto/rand.Read never fails

	return hex.EncodeToString(b)
}

// clientAddr returns the browser address for logging, including the address forwarded by nginx.
func clientAddr(r *http.Request) string {
	if fwd := r.Header.Get("X-Forwarded-For"); fwd != "" {
		return fwd + " via " + r.RemoteAddr
	}

	return r.RemoteAddr
}
