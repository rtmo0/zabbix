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

package remotedesktop

// End-to-end tests: browser WebSocket -> real zabbix_remote_gateway -> plugin -> fake VNC server.

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gorilla/websocket"
	"golang.zabbix.com/agent2/internal/remotegw"
	"golang.zabbix.com/agent2/pkg/remotedesktop"
)

const testSecret = "token-secret-0123456789abcdef0123456789"

var (
	nonceCounter atomic.Int64

	rfbV38   = []byte("RFB 003.008\n")
	msgKey   = []byte{4, 1, 0, 0, 0, 0, 0xff, 0x0d}                    // KeyEvent: Enter down
	msgPtr   = []byte{5, 1, 0, 10, 0, 20}                              // PointerEvent: button 1 at 10,20
	msgFBUR  = []byte{3, 1, 0, 0, 0, 0, 0, 100, 0, 100}                // FramebufferUpdateRequest
	msgCut   = []byte{6, 0, 0, 0, 0, 0, 0, 5, 'h', 'e', 'l', 'l', 'o'} // ClientCutText
	httpTest = &http.Client{Timeout: waitTimeout}
)

type realGateway struct {
	agentAddr string
	webAddr   string
	cancel    context.CancelFunc
	done      chan error
}

// startGateway runs zabbix_remote_gateway on the given addresses.
func startGateway(t *testing.T, cert *testCert, agentAddr, webAddr string) *realGateway {
	t.Helper()

	s, err := remotegw.New(remotegw.Options{
		ListenAgents: agentAddr,
		ListenWeb:    webAddr,
		TLSCertFile:  cert.certFile,
		TLSKeyFile:   cert.keyFile,
		AgentKey:     []string{testHost + ":" + testAgentKey},
		TokenSecret:  testSecret,
		MaxSessions:  10,
		LogType:      "console",
	})
	if err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	g := &realGateway{agentAddr: agentAddr, webAddr: webAddr, cancel: cancel, done: make(chan error, 1)}

	go func() { g.done <- s.Run(ctx) }()

	t.Cleanup(g.stop)

	waitFor(t, "gateway listening", func() bool {
		_, err := g.agents()

		return err == nil
	})

	return g
}

// stop shuts the gateway down and waits for Run to return.
func (g *realGateway) stop() {
	if g.cancel == nil {
		return
	}

	g.cancel()
	<-g.done

	g.cancel = nil
}

// agents returns the host names of the connected agents from GET /status.
func (g *realGateway) agents() ([]string, error) {
	resp, err := httpTest.Get("http://" + g.webAddr + "/status")
	if err != nil {
		return nil, err
	}

	defer resp.Body.Close()

	var status struct {
		Agents []struct {
			Host string `json:"host"`
		} `json:"agents"`
	}

	if err = json.NewDecoder(resp.Body).Decode(&status); err != nil {
		return nil, err
	}

	hosts := make([]string, 0, len(status.Agents))
	for _, a := range status.Agents {
		hosts = append(hosts, a.Host)
	}

	return hosts, nil
}

func (g *realGateway) waitAgent(t *testing.T) {
	t.Helper()

	waitFor(t, "agent registered at the gateway", func() bool {
		hosts, err := g.agents()

		return err == nil && len(hosts) == 1 && hosts[0] == testHost
	})
}

// dial opens a browser session for testHost in the given mode.
func (g *realGateway) dial(t *testing.T, mode string) *websocket.Conn {
	t.Helper()

	tok, err := remotedesktop.Sign(&remotedesktop.TokenPayload{
		HostID: "10084", Host: testHost, UserID: "1", Username: "Admin", Mode: mode,
		Exp: time.Now().Add(time.Minute).Unix(), Nonce: fmt.Sprintf("%032x", nonceCounter.Add(1)),
	}, []byte(testSecret))
	if err != nil {
		t.Fatal(err)
	}

	dialer := *websocket.DefaultDialer
	dialer.Subprotocols = []string{"binary", "zabbix." + tok}
	ws, resp, err := dialer.Dial("ws://"+g.webAddr+"/ws", nil)
	if err != nil {
		status := 0
		if resp != nil {
			status = resp.StatusCode
		}

		t.Fatalf("websocket dial: %v, HTTP status %d", err, status)
	}

	t.Cleanup(func() { ws.Close() })

	return ws
}

// freeAddr returns a 127.0.0.1 address nothing listens on, to restart a gateway on the same address.
func freeAddr(t *testing.T) string {
	t.Helper()

	return net.JoinHostPort("127.0.0.1", fmt.Sprint(closedPort(t)))
}

// readWS reads binary messages until n bytes are received.
func readWS(t *testing.T, ws *websocket.Conn, n int) []byte {
	t.Helper()

	ws.SetReadDeadline(time.Now().Add(waitTimeout))

	var got []byte

	for len(got) < n {
		mt, data, err := ws.ReadMessage()
		if err != nil {
			t.Fatalf("read after %d of %d bytes: %v", len(got), n, err)
		}

		if mt != websocket.BinaryMessage {
			t.Fatalf("message type %d, want binary", mt)
		}

		got = append(got, data...)
	}

	return got
}

func writeWS(t *testing.T, ws *websocket.Conn, msgs ...[]byte) {
	t.Helper()

	for _, msg := range msgs {
		if err := ws.WriteMessage(websocket.BinaryMessage, msg); err != nil {
			t.Fatal(err)
		}
	}
}

// greetingEcho is a VNC server that sends its protocol version and echoes everything back.
func greetingEcho(c net.Conn) {
	if _, err := c.Write(rfbV38); err != nil {
		return
	}

	io.Copy(c, c) //nolint:errcheck
}

// checkControlSession checks that bytes pass from the browser to VNC and back.
func checkControlSession(t *testing.T, ws *websocket.Conn) {
	t.Helper()

	if got := readWS(t, ws, len(rfbV38)); !bytes.Equal(got, rfbV38) {
		t.Fatalf("server version %q", got)
	}

	// in control mode input reaches the VNC server unchanged
	for _, msg := range [][]byte{rfbV38, msgKey, msgPtr, msgCut, bytes.Repeat([]byte{0x5a}, 500000)} {
		writeWS(t, ws, msg)

		if got := readWS(t, ws, len(msg)); !bytes.Equal(got, msg) {
			t.Fatalf("echo mismatch for a message of %d bytes", len(msg))
		}
	}
}

func TestIntegrationControl(t *testing.T) {
	t.Parallel()

	cert := newTestCert(t)
	gw := startGateway(t, cert, freeAddr(t), freeAddr(t))
	vncDone := make(chan struct{})
	vnc := newFakeVNC(t, func(c net.Conn) {
		defer close(vncDone)

		greetingEcho(c)
	})
	p := newTestPlugin(t, gw.agentAddr, cert.certFile, vnc.port())

	p.Start()
	gw.waitAgent(t)

	if p.status(t) != 1 {
		t.Fatal("status 0 while registered at the gateway")
	}

	ws := gw.dial(t, remotedesktop.ModeControl)
	checkControlSession(t, ws)

	// closing the browser closes the VNC connection: the echo server sees EOF
	ws.Close()

	select {
	case <-vncDone:
	case <-time.After(waitTimeout):
		t.Fatal("VNC connection not closed after the browser left")
	}
}

func TestIntegrationView(t *testing.T) {
	t.Run("None", func(t *testing.T) { checkView(t, []byte{1}) })
	t.Run("VNCAuth", func(t *testing.T) {
		// Security type 2 followed by the 16-byte challenge response.
		checkView(t, append([]byte{2}, bytes.Repeat([]byte{0xab}, 16)...))
	})
}

func checkView(t *testing.T, auth []byte) {
	t.Parallel()

	// What the VNC server must receive: input removed, ClientInit forced to shared.
	want := bytes.Join([][]byte{rfbV38, auth, {1}, msgFBUR, msgFBUR}, nil)
	received := make(chan []byte, 1)

	cert := newTestCert(t)
	gw := startGateway(t, cert, freeAddr(t), freeAddr(t))
	vnc := newFakeVNC(t, func(c net.Conn) {
		if _, err := c.Write(rfbV38); err != nil {
			return
		}

		// read everything until the browser leaves
		data, _ := io.ReadAll(c)
		received <- data
	})
	p := newTestPlugin(t, gw.agentAddr, cert.certFile, vnc.port())

	p.Start()
	gw.waitAgent(t)

	ws := gw.dial(t, remotedesktop.ModeView)

	if got := readWS(t, ws, len(rfbV38)); !bytes.Equal(got, rfbV38) {
		t.Fatalf("server version %q", got)
	}

	// version, security response, exclusive ClientInit, then input mixed with update requests and
	// split across messages
	writeWS(t, ws,
		rfbV38, auth, []byte{0},
		msgKey, append(append([]byte{}, msgPtr...), msgFBUR...),
		msgCut[:5], append(append([]byte{}, msgCut[5:]...), msgKey[:3]...), msgKey[3:],
		msgFBUR,
	)

	// all messages are in the gateway; closing the browser ends the VNC connection
	time.Sleep(200 * time.Millisecond)
	ws.WriteControl(websocket.CloseMessage, websocket.FormatCloseMessage(websocket.CloseNormalClosure, ""),
		time.Now().Add(time.Second))

	select {
	case got := <-received:
		if !bytes.Equal(got, want) {
			t.Fatalf("VNC server received %v, want %v", got, want)
		}
	case <-time.After(waitTimeout):
		t.Fatal("timed out waiting for the VNC connection to close")
	}
}

func TestIntegrationGatewayRestart(t *testing.T) {
	t.Parallel()

	cert := newTestCert(t)
	agentAddr, webAddr := freeAddr(t), freeAddr(t)
	gw := startGateway(t, cert, agentAddr, webAddr)
	vnc := newFakeVNC(t, greetingEcho)
	p := newTestPlugin(t, gw.agentAddr, cert.certFile, vnc.port())

	p.Start()
	gw.waitAgent(t)

	ws := gw.dial(t, remotedesktop.ModeControl)
	checkControlSession(t, ws)

	gw.stop()

	waitFor(t, "status 0 after the gateway stopped", func() bool { return p.status(t) == 0 })

	ws.SetReadDeadline(time.Now().Add(waitTimeout))

	if _, _, err := ws.ReadMessage(); err == nil {
		t.Fatal("browser session survived the gateway shutdown")
	}

	// the plugin keeps retrying while the gateway is down
	time.Sleep(3 * p.maxDelay)

	if p.status(t) != 0 {
		t.Fatal("status 1 while the gateway is down")
	}

	gw = startGateway(t, cert, agentAddr, webAddr)
	gw.waitAgent(t)

	waitFor(t, "status 1 after the gateway restarted", func() bool { return p.status(t) == 1 })

	checkControlSession(t, gw.dial(t, remotedesktop.ModeControl))
}
