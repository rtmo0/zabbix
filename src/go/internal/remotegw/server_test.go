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
	"bytes"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"regexp"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gorilla/websocket"
	"github.com/hashicorp/yamux"
	"golang.zabbix.com/agent2/pkg/remotedesktop"
	"golang.zabbix.com/sdk/conf"
	"golang.zabbix.com/sdk/log"
)

const (
	testAgentKey = "agent-key-0123456789"
	testSecret   = "token-secret-0123456789abcdef0123456789"
	waitTimeout  = 5 * time.Second
)

var nonceCounter atomic.Int64

func TestMain(m *testing.M) {
	err := log.Open(log.Console, log.Warning, "", 0)
	if err != nil {
		panic(err)
	}

	os.Exit(m.Run())
}

type testEnv struct {
	s   *Server
	web *httptest.Server
}

func newTestEnv(t *testing.T, tweak func(*Options)) *testEnv {
	t.Helper()

	opts := Options{
		ListenAgents: ":0", ListenWeb: "127.0.0.1:0", TLSCertFile: "x", TLSKeyFile: "x",
		AgentKey: []string{"host1:" + testAgentKey, "host2:" + testAgentKey + "2"}, TokenSecret: testSecret, MaxSessions: 10, LogType: "console",
	}
	if tweak != nil {
		tweak(&opts)
	}

	if err := opts.Validate(); err != nil {
		t.Fatal(err)
	}

	s := newServer(opts)
	web := httptest.NewServer(s.Handler())

	t.Cleanup(func() {
		s.close()
		web.Close()
		s.wg.Wait()
	})

	return &testEnv{s: s, web: web}
}

func (e *testEnv) token(t *testing.T, host, mode string, exp time.Time) string {
	t.Helper()

	tok, err := remotedesktop.Sign(&remotedesktop.TokenPayload{
		HostID: "10084", Host: host, UserID: "1", Username: "Admin", Mode: mode,
		Exp: exp.Unix(), Nonce: fmt.Sprintf("%032x", nonceCounter.Add(1)),
	}, []byte(testSecret))
	if err != nil {
		t.Fatal(err)
	}

	return tok
}

func (e *testEnv) dial(token string) (*websocket.Conn, *http.Response, error) {
	url := "ws" + strings.TrimPrefix(e.web.URL, "http") + "/ws"

	dialer := *websocket.DefaultDialer
	dialer.Subprotocols = []string{"binary", "zabbix." + token}
	return dialer.Dial(url, nil)
}

// fakeAgent is an agent 2 RemoteDesktop plugin connected over net.Pipe.
type fakeAgent struct {
	session  *yamux.Session
	requests chan remotedesktop.SessionRequest
	done     chan struct{}
}

// connectAgent connects a fake agent; vnc serves each requested session stream.
func (e *testEnv) connectAgent(t *testing.T, host, key string, vnc func(net.Conn)) (*fakeAgent, remotedesktop.Response) {
	t.Helper()

	return e.connectHello(t, remotedesktop.Hello{Host: host, AgentKey: key, Version: remotedesktop.ProtocolVersion}, vnc)
}

func (e *testEnv) connectHello(t *testing.T, hello remotedesktop.Hello, vnc func(net.Conn)) (*fakeAgent, remotedesktop.Response) {
	t.Helper()

	host := hello.Host

	gwSide, agentSide := net.Pipe()
	done := make(chan struct{})

	e.s.wg.Add(1)

	go func() {
		defer e.s.wg.Done()
		defer close(done)

		e.s.serveAgent(gwSide)
	}()

	err := remotedesktop.WriteFrame(agentSide, hello)
	if err != nil {
		t.Fatal(err)
	}

	var resp remotedesktop.Response
	if err = remotedesktop.ReadFrame(agentSide, &resp); err != nil {
		t.Fatal(err)
	}

	if resp.Status != remotedesktop.StatusOK {
		agentSide.Close()

		return nil, resp
	}

	session, err := yamux.Client(agentSide, remotedesktop.NewYamuxConfig(nil))
	if err != nil {
		t.Fatal(err)
	}

	a := &fakeAgent{session: session, requests: make(chan remotedesktop.SessionRequest, 10), done: done}
	t.Cleanup(func() { session.Close() })

	go func() {
		for {
			stream, err := session.AcceptStream()
			if err != nil {
				return
			}

			var req remotedesktop.SessionRequest
			if err := remotedesktop.ReadFrame(stream, &req); err != nil {
				stream.Close()

				continue
			}

			a.requests <- req

			if err := remotedesktop.WriteFrame(stream, remotedesktop.Response{Status: remotedesktop.StatusOK}); err != nil {
				stream.Close()

				continue
			}

			go func() {
				defer stream.Close()

				vnc(stream)
			}()
		}
	}()

	waitFor(t, "agent registered", func() bool {
		r := e.s.agents.get(host)

		return r != nil && r.session.RemoteAddr() == gwSide.RemoteAddr() && r.session.IsClosed() == false
	})

	return a, resp
}

func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()

	deadline := time.Now().Add(waitTimeout)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}

		time.Sleep(10 * time.Millisecond)
	}
}

func echoVNC(c net.Conn) { io.Copy(c, c) } //nolint:errcheck

func TestBridgeControl(t *testing.T) {
	t.Parallel()

	e := newTestEnv(t, nil)
	agent, _ := e.connectAgent(t, "host1", testAgentKey, echoVNC)

	ws, _, err := e.dial(e.token(t, "host1", remotedesktop.ModeControl, time.Now().Add(time.Minute)))
	if err != nil {
		t.Fatal(err)
	}

	defer ws.Close()

	req := <-agent.requests
	if req.Target != remotedesktop.TargetVNC || !regexp.MustCompile(`^[0-9a-f]{32}$`).MatchString(req.SessionID) {
		t.Fatalf("unexpected session request %+v", req)
	}

	// control mode passes input untouched
	for _, msg := range [][]byte{[]byte("RFB 003.008\n"), msgKey, msgPointer, bytes.Repeat([]byte{0x55}, 200000)} {
		if err := ws.WriteMessage(websocket.BinaryMessage, msg); err != nil {
			t.Fatal(err)
		}

		var got []byte
		for len(got) < len(msg) {
			mt, data, err := ws.ReadMessage()
			if err != nil {
				t.Fatal(err)
			}

			if mt != websocket.BinaryMessage {
				t.Fatalf("message type %d, want binary", mt)
			}

			got = append(got, data...)
		}

		if !bytes.Equal(got, msg) {
			t.Fatalf("echo mismatch for message of %d bytes", len(msg))
		}
	}

	waitFor(t, "session counted", func() bool { return e.s.agents.get("host1").sessions.Load() == 1 })

	ws.WriteControl(websocket.CloseMessage, websocket.FormatCloseMessage(websocket.CloseNormalClosure, ""),
		time.Now().Add(time.Second))

	waitFor(t, "session released", func() bool {
		return e.s.agents.get("host1").sessions.Load() == 0 && len(e.s.slots) == 0
	})
}

func TestBridgeView(t *testing.T) {
	t.Parallel()

	e := newTestEnv(t, nil)
	received := make(chan []byte, 1)

	want := cat(rfbV38, []byte{1}, []byte{1}, msgFBUR, msgFBUR)

	e.connectAgent(t, "host1", testAgentKey, func(c net.Conn) {
		c.Write([]byte("RFB 003.008\n")) //nolint:errcheck

		buf := make([]byte, len(want))
		_, err := io.ReadFull(c, buf)
		if err != nil {
			buf = nil
		}
		received <- buf
	})

	ws, _, err := e.dial(e.token(t, "host1", remotedesktop.ModeView, time.Now().Add(time.Minute)))
	if err != nil {
		t.Fatal(err)
	}

	defer ws.Close()

	if _, data, err := ws.ReadMessage(); err != nil || string(data) != "RFB 003.008\n" {
		t.Fatalf("server version: %q, %v", data, err)
	}

	// exclusive ClientInit, input and a cut text split across messages
	for _, msg := range [][]byte{
		rfbV38, {1}, {0}, msgKey, cat(msgPointer, msgFBUR), msgCut[:5], cat(msgCut[5:], msgKey[:3]), msgKey[3:], msgFBUR,
	} {
		if err := ws.WriteMessage(websocket.BinaryMessage, msg); err != nil {
			t.Fatal(err)
		}
	}

	select {
	case got := <-received:
		if !bytes.Equal(got, want) {
			t.Fatalf("VNC server received %v, want %v", got, want)
		}
	case <-time.After(waitTimeout):
		t.Fatal("timed out")
	}
}

func TestBridgeViewUnsupportedClosesSession(t *testing.T) {
	t.Parallel()

	e := newTestEnv(t, nil)
	e.connectAgent(t, "host1", testAgentKey, func(c net.Conn) {
		c.Write([]byte("RFB 003.008\n")) //nolint:errcheck
		io.Copy(io.Discard, c)           //nolint:errcheck
	})

	ws, _, err := e.dial(e.token(t, "host1", remotedesktop.ModeView, time.Now().Add(time.Minute)))
	if err != nil {
		t.Fatal(err)
	}

	defer ws.Close()

	ws.WriteMessage(websocket.BinaryMessage, cat(rfbV38, []byte{1, 1, 99, 0, 0, 0})) //nolint:errcheck

	ws.SetReadDeadline(time.Now().Add(waitTimeout)) //nolint:errcheck

	for {
		_, _, err = ws.ReadMessage()
		if err != nil {
			break
		}
	}

	if !websocket.IsCloseError(err, websocket.CloseNormalClosure) || !strings.Contains(err.Error(), "view filter") {
		t.Fatalf("read error = %v, want close with view filter reason", err)
	}
}

func TestWebRejects(t *testing.T) {
	t.Parallel()

	e := newTestEnv(t, func(o *Options) { o.MaxSessions = 2 })
	e.connectAgent(t, "host1", testAgentKey, echoVNC)

	future := time.Now().Add(time.Minute)

	check := func(name, token string, want int) {
		t.Helper()

		ws, resp, err := e.dial(token)
		if err == nil {
			ws.Close()
			t.Fatalf("%s: connected, want HTTP %d", name, want)
		}

		if resp == nil || resp.StatusCode != want {
			t.Fatalf("%s: response %v, err %v, want HTTP %d", name, resp, err, want)
		}
	}

	legacy := e.token(t, "host1", remotedesktop.ModeControl, future)
	resp, err := http.Get(e.web.URL + "/ws?token=" + legacy)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatal("query string credentials should be ignored")
	}

	check("no token", "", http.StatusUnauthorized)
	check("expired", e.token(t, "host1", remotedesktop.ModeControl, time.Now().Add(-time.Second)), http.StatusUnauthorized)

	forged, _ := remotedesktop.Sign(&remotedesktop.TokenPayload{
		Host: "host1", Mode: "control", Exp: future.Unix(), Nonce: strings.Repeat("ab", 16),
	}, []byte("another secret"))
	check("forged", forged, http.StatusUnauthorized)

	// a token rejected because the host is not connected is not consumed
	tok2 := e.token(t, "host2", remotedesktop.ModeControl, future)
	check("unknown host", tok2, http.StatusNotFound)
	e.connectAgent(t, "host2", testAgentKey+"2", echoVNC)

	ws2, _, err := e.dial(tok2)
	if err != nil {
		t.Fatalf("retry after host connected: %v", err)
	}

	defer ws2.Close()

	tok := e.token(t, "host1", remotedesktop.ModeControl, future)

	ws, _, err := e.dial(tok)
	if err != nil {
		t.Fatal(err)
	}

	defer ws.Close()

	// both slots are taken now
	check("max sessions", e.token(t, "host1", remotedesktop.ModeControl, future), http.StatusServiceUnavailable)

	ws2.Close()
	waitFor(t, "slot released", func() bool { return len(e.s.slots) == 1 })

	check("nonce replay", tok, http.StatusForbidden)
	check("nonce replay of the first token", tok2, http.StatusForbidden)
}

func TestAgentAuth(t *testing.T) {
	t.Parallel()

	e := newTestEnv(t, nil)

	_, resp := e.connectAgent(t, "host1", "wrong-key-0123456789", echoVNC)
	if resp.Status != remotedesktop.StatusError || resp.Error != "authentication failed" {
		t.Fatalf("unexpected response %+v", resp)
	}

	if e.s.agents.get("host1") != nil {
		t.Fatal("agent with a wrong key registered")
	}
}

func TestHostKeys(t *testing.T) {
	var opts Options
	config := "TLSCertFile=x\nTLSKeyFile=y\nTokenSecret=" + testSecret +
		"\nAgentKey=host1:" + testAgentKey + "\nAgentKey=host2:" + testAgentKey + "2\n"
	if err := conf.UnmarshalStrict([]byte(config), &opts); err != nil {
		t.Fatal(err)
	}
	if err := opts.Validate(); err != nil || len(opts.AgentKey) != 2 {
		t.Fatalf("valid multi-host configuration rejected: %v", err)
	}
	for _, entry := range []string{testAgentKey, "host1:" + testAgentKey + "3", "host3:" + testAgentKey, "host3:short", "host3:" + testSecret} {
		opts.AgentKey[1] = entry
		if opts.Validate() == nil {
			t.Fatal("invalid host key configuration accepted")
		}
	}
}

func TestAgentReplaced(t *testing.T) {
	t.Parallel()

	e := newTestEnv(t, nil)
	first, _ := e.connectAgent(t, "host1", testAgentKey, echoVNC)
	current := e.s.agents.get("host1")
	for _, host := range []string{"host1", "unknown"} {
		_, resp := e.connectAgent(t, host, testAgentKey+"2", echoVNC)
		if resp.Status != remotedesktop.StatusError || e.s.agents.get("host1") != current || current.session.IsClosed() {
			t.Fatal("foreign key accepted or existing connection displaced")
		}
	}
	second, _ := e.connectAgent(t, "host1", testAgentKey, echoVNC)

	select {
	case <-first.done:
	case <-time.After(waitTimeout):
		t.Fatal("first agent connection was not closed")
	}

	if got := e.s.agents.get("host1"); got == nil || got.session.IsClosed() {
		t.Fatal("second agent is not registered")
	}

	second.session.Close()
	waitFor(t, "agent unregistered", func() bool { return e.s.agents.get("host1") == nil })
}

func TestStatus(t *testing.T) {
	t.Parallel()

	e := newTestEnv(t, nil)
	e.connectAgent(t, "host1", testAgentKey, echoVNC)

	resp, err := http.Get(e.web.URL + "/status")
	if err != nil {
		t.Fatal(err)
	}

	defer resp.Body.Close()

	var st statusResponse
	if err := json.NewDecoder(resp.Body).Decode(&st); err != nil {
		t.Fatal(err)
	}

	if len(st.Agents) != 1 || st.Agents[0].Host != "host1" || st.MaxSessions != 10 {
		t.Fatalf("unexpected status %+v", st)
	}
}

func TestSessionTimeouts(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name   string
		tweak  func(*Options)
		reason string
	}{
		{"idle", func(o *Options) { o.IdleTimeout = 1 }, "idle timeout"},
		{"session", func(o *Options) { o.SessionTimeout = 1 }, "session timeout"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			// the default 30 s ping interval is kept: the timeouts must not depend on it
			e := newTestEnv(t, tc.tweak)
			e.connectAgent(t, "host1", testAgentKey, echoVNC)
			start := time.Now()

			ws, _, err := e.dial(e.token(t, "host1", remotedesktop.ModeControl, time.Now().Add(time.Minute)))
			if err != nil {
				t.Fatal(err)
			}

			defer ws.Close()

			// keep the session busy for the session timeout case
			stop := make(chan struct{})
			defer close(stop)

			if tc.name == "session" {
				go func() {
					for {
						select {
						case <-stop:
							return
						case <-time.After(200 * time.Millisecond):
							ws.WriteMessage(websocket.BinaryMessage, []byte{1}) //nolint:errcheck
						}
					}
				}()
			}

			ws.SetReadDeadline(time.Now().Add(waitTimeout)) //nolint:errcheck

			for {
				_, _, err = ws.ReadMessage()
				if err != nil {
					break
				}
			}

			if !strings.Contains(err.Error(), tc.reason) {
				t.Fatalf("close error = %v, want %q", err, tc.reason)
			}

			if d := time.Since(start); d < time.Second || d > 3*time.Second {
				t.Fatalf("closed after %v, want about 1s", d)
			}
		})
	}
}

// TestSilentAgentReleasesSlot checks that a session ends, and frees its slot, when the browser
// leaves and the agent neither answers the stream close nor sends anything.
func TestSilentAgentReleasesSlot(t *testing.T) {
	t.Parallel()

	e := newTestEnv(t, func(o *Options) { o.MaxSessions = 1 })

	release := make(chan struct{})
	t.Cleanup(func() { close(release) })

	e.connectAgent(t, "host1", testAgentKey, func(net.Conn) { <-release })

	future := time.Now().Add(time.Minute)

	ws, _, err := e.dial(e.token(t, "host1", remotedesktop.ModeControl, future))
	if err != nil {
		t.Fatal(err)
	}

	ws.Close()

	start := time.Now()

	waitFor(t, "slot taken again", func() bool {
		ws2, _, err := e.dial(e.token(t, "host1", remotedesktop.ModeControl, future))
		if err != nil {
			return false
		}

		ws2.Close()

		return true
	})

	if d := time.Since(start); d > 2*time.Second {
		t.Fatalf("slot freed after %v", d)
	}
}

func TestShutdownClosesSessions(t *testing.T) {
	t.Parallel()

	e := newTestEnv(t, nil)
	agent, _ := e.connectAgent(t, "host1", testAgentKey, echoVNC)

	ws, _, err := e.dial(e.token(t, "host1", remotedesktop.ModeControl, time.Now().Add(time.Minute)))
	if err != nil {
		t.Fatal(err)
	}

	defer ws.Close()

	<-agent.requests
	e.s.close()

	ws.SetReadDeadline(time.Now().Add(waitTimeout)) //nolint:errcheck

	_, _, err = ws.ReadMessage()
	if !websocket.IsCloseError(err, websocket.CloseGoingAway) {
		t.Fatalf("read error = %v, want going away", err)
	}

	select {
	case <-agent.done:
	case <-time.After(waitTimeout):
		t.Fatal("agent connection was not closed")
	}
}

func TestNonceStore(t *testing.T) {
	t.Parallel()

	s := newNonceStore()
	now := time.Unix(1000, 0)
	n := hex.EncodeToString(make([]byte, 16))

	if !s.use(n, 1010, now) {
		t.Fatal("first use rejected")
	}

	if s.use(n, 1010, now.Add(5*time.Second)) {
		t.Fatal("replay accepted")
	}

	// after exp the entry is purged; the token itself is rejected by Verify by then
	if !s.use("other", 2000, now.Add(10*time.Second)) || len(s.nonces) != 1 {
		t.Fatalf("expired nonce not purged: %v", s.nonces)
	}
}
